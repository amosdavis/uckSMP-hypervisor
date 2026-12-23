// SPDX-License-Identifier: GPL-2.0
/*
 * uck_exec.c - Distributed execution engine for UCK
 *
 * Provides transparent CPU sharing across the cluster:
 *   - Submit a command, it runs on the least-loaded node
 *   - Job tracking with status, exit codes, and PID reporting
 *   - Remote nodes receive exec requests and run them locally
 *   - Results are sent back to the submitting node
 *
 * This gives the effect of a unified CPU pool: you submit work
 * and it runs on whichever node has spare capacity.
 */

#include <linux/slab.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/umh.h>
#include <linux/cred.h>

#include "uck_internal.h"

void uck_exec_init(void)
{
	mutex_init(&uck_state.jobs_lock);
	uck_state.next_job_id = 1;
	memset(uck_state.jobs, 0, sizeof(uck_state.jobs));
	uck_state.execd_registered = false;
	uck_state.execd_file = NULL;
}

/*
 * Userspace execution daemon (uck_execd) support.
 *
 * When the daemon is registered (first successful EXECD_POLL), local
 * jobs are queued for it instead of being run via
 * call_usermodehelper. The daemon polls, drops privileges, execs,
 * and reports exit codes — moving job execution out of the kernel
 * TCB with proper privilege separation.
 */
struct uck_execd_pending {
	struct list_head list;
	u32 job_id;
	int slot;
	u32 src_node;
	u32 uid;
	u32 gid;
	char command[512];
	char workdir[256];
};

static DEFINE_MUTEX(uck_execd_queue_lock);
static LIST_HEAD(uck_execd_queue);

static void uck_exec_send_done(u32 dest_node, u32 job_id, s32 exit_code)
{
	struct uck_msg_hdr hdr;
	struct uck_exec_result result;

	if (dest_node == uck_state.local_node.node_id)
		return;

	memset(&hdr, 0, sizeof(hdr));
	hdr.type = UCK_MSG_EXEC_DONE;
	hdr.src_node = uck_state.local_node.node_id;
	hdr.payload_len = sizeof(result);
	hdr.epoch = uck_state.cluster_epoch;

	memset(&result, 0, sizeof(result));
	result.job_id = job_id;
	result.exit_code = exit_code;

	uck_net_send_msg_to_node(dest_node, &hdr, &result, sizeof(result));
}

static void uck_execd_drain_orphans(struct list_head *orphans)
{
	struct uck_execd_pending *pend, *tmp;

	list_for_each_entry_safe(pend, tmp, orphans, list) {
		list_del(&pend->list);
		mutex_lock(&uck_state.jobs_lock);
		if (pend->slot >= 0 && pend->slot < UCK_MAX_JOBS &&
		    uck_state.jobs[pend->slot].job_id == pend->job_id) {
			uck_state.jobs[pend->slot].state = UCK_JOB_FAILED;
			uck_state.jobs[pend->slot].exit_code = -EPIPE;
		}
		mutex_unlock(&uck_state.jobs_lock);
		uck_exec_send_done(pend->src_node, pend->job_id, -EPIPE);
		kfree(pend);
	}
}

void uck_exec_exit(void)
{
	LIST_HEAD(orphans);

	mutex_lock(&uck_execd_queue_lock);
	uck_state.execd_registered = false;
	uck_state.execd_file = NULL;
	list_splice_init(&uck_execd_queue, &orphans);
	mutex_unlock(&uck_execd_queue_lock);

	uck_execd_drain_orphans(&orphans);
}

void uck_execd_release(struct file *filp)
{
	LIST_HEAD(orphans);
	bool unregistered = false;

	mutex_lock(&uck_execd_queue_lock);
	if (uck_state.execd_registered && uck_state.execd_file == filp) {
		uck_state.execd_registered = false;
		uck_state.execd_file = NULL;
		list_splice_init(&uck_execd_queue, &orphans);
		unregistered = true;
	}
	mutex_unlock(&uck_execd_queue_lock);

	if (unregistered) {
		pr_info("uck: uck_execd unregistered — falling back to "
			"kernel execution path\n");
		uck_execd_drain_orphans(&orphans);
	}
}

int uck_execd_poll(struct uck_execd_req *req, struct file *filp)
{
	struct uck_execd_pending *pend = NULL;

	mutex_lock(&uck_execd_queue_lock);

	/* First successful poll registers the daemon */
	if (!uck_state.execd_registered) {
		uck_state.execd_registered = true;
		uck_state.execd_file = filp;
		pr_info("uck: uck_execd registered — local jobs will be "
			"handed to the userspace daemon\n");
	} else if (uck_state.execd_file == NULL) {
		uck_state.execd_file = filp;
	}

	if (req->report) {
		/*
		 * Exit code report from the daemon: find the job and
		 * complete it.
		 */
		int i;
		u32 src_node = 0;
		bool notify_remote = false;

		mutex_unlock(&uck_execd_queue_lock);
		mutex_lock(&uck_state.jobs_lock);
		for (i = 0; i < UCK_MAX_JOBS; i++) {
			if (uck_state.jobs[i].job_id == req->job_id &&
			    (uck_state.jobs[i].state == UCK_JOB_RUNNING ||
			     uck_state.jobs[i].state == UCK_JOB_PENDING)) {
				uck_state.jobs[i].exit_code = req->exit_code;
				uck_state.jobs[i].state =
					(req->exit_code == 0) ?
					UCK_JOB_DONE : UCK_JOB_FAILED;
				src_node = uck_state.jobs[i].src_node;
				notify_remote = true;
				break;
			}
		}
		mutex_unlock(&uck_state.jobs_lock);

		if (notify_remote)
			uck_exec_send_done(src_node, req->job_id,
					   req->exit_code);
		return 0;
	}

	/* Dequeue the next pending job, if any */
	if (!list_empty(&uck_execd_queue)) {
		pend = list_first_entry(&uck_execd_queue,
					struct uck_execd_pending, list);
		list_del(&pend->list);
	}
	mutex_unlock(&uck_execd_queue_lock);

	if (!pend) {
		req->job_id = 0;
		return 0;
	}

	mutex_lock(&uck_state.jobs_lock);
	if (pend->slot >= 0 && pend->slot < UCK_MAX_JOBS &&
	    uck_state.jobs[pend->slot].job_id == pend->job_id &&
	    uck_state.jobs[pend->slot].state == UCK_JOB_PENDING) {
		uck_state.jobs[pend->slot].state = UCK_JOB_RUNNING;
	}
	mutex_unlock(&uck_state.jobs_lock);

	req->job_id = pend->job_id;
	req->uid = pend->uid;
	req->gid = pend->gid;
	strscpy(req->command, pend->command, sizeof(req->command));
	strscpy(req->workdir, pend->workdir, sizeof(req->workdir));
	kfree(pend);
	return 0;
}

/*
 * Queue a local job for the userspace daemon. Returns 0 if queued,
 * -ENOENT if the daemon is not registered (caller falls back to
 * call_usermodehelper).
 */
static int uck_exec_queue_for_daemon(int slot, u32 job_id,
				     const char *command, u32 src_node,
				     kuid_t uid, kgid_t gid,
				     const char *workdir)
{
	struct uck_execd_pending *pend;

	pend = kzalloc(sizeof(*pend), GFP_KERNEL);
	if (!pend)
		return -ENOMEM;

	pend->job_id = job_id;
	pend->slot = slot;
	pend->src_node = src_node;
	pend->uid = __kuid_val(uid);
	pend->gid = __kgid_val(gid);
	strscpy(pend->command, command, sizeof(pend->command));
	if (workdir && workdir[0])
		strscpy(pend->workdir, workdir, sizeof(pend->workdir));

	mutex_lock(&uck_execd_queue_lock);
	if (!uck_state.execd_registered) {
		mutex_unlock(&uck_execd_queue_lock);
		kfree(pend);
		return -ENOENT;
	}
	list_add_tail(&pend->list, &uck_execd_queue);
	mutex_unlock(&uck_execd_queue_lock);
	return 0;
}

/* Find the least-loaded alive node (including local) */
u32 uck_pick_exec_node(void)
{
	struct uck_remote_node *best_remote = NULL;
	u32 best_load = UINT_MAX;
	u32 local_load;
	int i;

	uck_update_local_stats();
	local_load = uck_state.local_stats.load_avg;

	for (i = 0; i < uck_state.num_nodes; i++) {
		struct uck_remote_node *node = &uck_state.nodes[i];
		if (!node->alive || node->draining)
			continue;
		if (node->stats.load_avg < best_load) {
			best_load = node->stats.load_avg;
			best_remote = node;
		}
	}

	/* If no remote node is less loaded, run locally */
	if (!best_remote || local_load <= best_load)
		return uck_state.local_node.node_id;

	return best_remote->info.node_id;
}

static int uck_alloc_job_slot(void)
{
	int i;
	for (i = 0; i < UCK_MAX_JOBS; i++) {
		if (uck_state.jobs[i].state == UCK_JOB_EMPTY ||
		    uck_state.jobs[i].state == UCK_JOB_DONE ||
		    uck_state.jobs[i].state == UCK_JOB_FAILED)
			return i;
	}
	return -1;
}

/*
 * Execute a command locally using call_usermodehelper.
 * Runs: /bin/sh -c "<command>"
 * This is a kthread that waits for completion and updates job state.
 */
struct uck_local_exec_ctx {
	u32 job_id;
	int slot;
	char command[512];
	char workdir[256];
	u32 src_node;       /* Node that submitted the job */
	kuid_t uid;
	kgid_t gid;
};

/*
 * Execute a job via argv elements without ever interpolating command or
 * workdir into a shell string. For non-root jobs, /usr/bin/setpriv drops
 * numeric UID/GID and clears supplementary groups directly before execing
 * /bin/sh, avoiding both single-quote injection in `runuser ... sh -c '...'`
 * and username/permission failures from root-owned temp scripts.
 */
static int uck_local_exec_thread(void *data)
{
	struct uck_local_exec_ctx *ctx = data;
	char uid_str[16], gid_str[16];
	char *argv[16];
	char *envp[] = { "HOME=/", "PATH=/sbin:/usr/sbin:/bin:/usr/bin",
			 "TERM=linux", NULL };
	int ret;
	int argc = 0;

	if (__kuid_val(ctx->uid) != 0) {
		snprintf(uid_str, sizeof(uid_str), "%u",
			 __kuid_val(ctx->uid));
		snprintf(gid_str, sizeof(gid_str), "%u",
			 __kgid_val(ctx->gid));

		argv[argc++] = "/usr/bin/setpriv";
		argv[argc++] = "--reuid";
		argv[argc++] = uid_str;
		argv[argc++] = "--regid";
		argv[argc++] = gid_str;
		argv[argc++] = "--clear-groups";
		argv[argc++] = "--";
	}

	argv[argc++] = "/bin/sh";
	argv[argc++] = "-c";
	if (ctx->workdir[0] != '\0') {
		argv[argc++] = "cd -- \"$1\" || exit 125; exec /bin/sh -c \"$2\" sh";
		argv[argc++] = "sh";
		argv[argc++] = ctx->workdir;
		argv[argc++] = ctx->command;
	} else {
		argv[argc++] = ctx->command;
	}
	argv[argc] = NULL;

	pr_info("uck: exec job %u: running '%s'\n", ctx->job_id, ctx->command);

	mutex_lock(&uck_state.jobs_lock);
	uck_state.jobs[ctx->slot].state = UCK_JOB_RUNNING;
	mutex_unlock(&uck_state.jobs_lock);

	/* UMH_WAIT_PROC returns wait status: real exit = (ret >> 8) & 0xff */
	ret = call_usermodehelper(argv[0], argv, envp, UMH_WAIT_PROC);
	if (ret >= 0)
		ret = (ret >> 8) & 0xff;

	pr_info("uck: exec job %u: finished with code %d\n",
		ctx->job_id, ret);

	mutex_lock(&uck_state.jobs_lock);
	uck_state.jobs[ctx->slot].exit_code = ret;
	uck_state.jobs[ctx->slot].state =
		(ret == 0) ? UCK_JOB_DONE : UCK_JOB_FAILED;
	mutex_unlock(&uck_state.jobs_lock);

	/* If this job was submitted from a remote node, send result back */
	uck_exec_send_done(ctx->src_node, ctx->job_id, ret);

	kfree(ctx);
	return 0;
}

static int uck_exec_local(int slot, u32 job_id, const char *command,
			   u32 src_node, kuid_t uid, kgid_t gid,
			   const char *workdir)
{
	struct uck_local_exec_ctx *ctx;
	struct task_struct *t;

	/*
	 * Prefer the userspace execution daemon: it drops privileges
	 * properly (setgid/setuid after fork) instead of relying on
	 * call_usermodehelper, keeping job execution out of the kernel TCB.
	 */
	if (uck_exec_queue_for_daemon(slot, job_id, command, src_node,
				       uid, gid, workdir) == 0)
		return 0;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	ctx->job_id = job_id;
	ctx->slot = slot;
	ctx->src_node = src_node;
	ctx->uid = uid;
	ctx->gid = gid;
	strscpy(ctx->command, command, sizeof(ctx->command));
	if (workdir && workdir[0])
		strscpy(ctx->workdir, workdir, sizeof(ctx->workdir));

	t = kthread_run(uck_local_exec_thread, ctx, "uck_job_%u", job_id);
	if (IS_ERR(t)) {
		int err = PTR_ERR(t);

		kfree(ctx);
		return err;
	}
	return 0;
}

/*
 * Submit a remote execution request.
 * Called from ioctl handler.
 * If dest_node is 0, auto-selects the least loaded node.
 */
int uck_submit_remote_exec(struct uck_remote_exec_req *req)
{
	u32 dest_node;
	u32 job_id;
	int slot;

	/* Reject new work while in quorum-degraded (minority) mode */
	if (uck_quorum_is_degraded()) {
		pr_warn_ratelimited("uck: exec rejected — cluster degraded\n");
		return -EACCES;
	}

	mutex_lock(&uck_state.jobs_lock);
	slot = uck_alloc_job_slot();
	if (slot < 0) {
		mutex_unlock(&uck_state.jobs_lock);
		return -ENOMEM;
	}

	job_id = uck_state.next_job_id++;
	if (job_id == 0)
		job_id = uck_state.next_job_id++;  /* skip 0, reserved as "none" */
	if (job_id == 0) {  /* wrapped all the way around: refuse rather
			     * than reuse a still-PENDING job_id */
		mutex_unlock(&uck_state.jobs_lock);
		return -EAGAIN;
	}
	memset(&uck_state.jobs[slot], 0, sizeof(uck_state.jobs[slot]));
	uck_state.jobs[slot].job_id = job_id;
	uck_state.jobs[slot].state = UCK_JOB_PENDING;
	uck_state.jobs[slot].exit_code = -1;
	uck_state.jobs[slot].src_node = uck_state.local_node.node_id;
	strscpy(uck_state.jobs[slot].command, req->command,
		sizeof(uck_state.jobs[slot].command));
	mutex_unlock(&uck_state.jobs_lock);

	/* Pick destination */
	if (req->dest_node == 0)
		dest_node = uck_pick_exec_node();
	else
		dest_node = req->dest_node;

	mutex_lock(&uck_state.jobs_lock);
	uck_state.jobs[slot].node_id = dest_node;
	mutex_unlock(&uck_state.jobs_lock);

	pr_info("uck: submitting job %u '%s' to node %u\n",
		job_id, req->command, dest_node);
	uck_audit_log("exec", "submit job %u to node %u: %s",
		      job_id, dest_node, req->command);

	/* Store the job_id back into dest_node field for userspace to read */
	req->dest_node = job_id;

	if (dest_node == uck_state.local_node.node_id) {
		int ret;

		/* Run locally */
		ret = uck_exec_local(slot, job_id, req->command,
				     uck_state.local_node.node_id,
				     current_uid(), current_gid(),
				     req->workdir);
		if (ret < 0) {
			mutex_lock(&uck_state.jobs_lock);
			uck_state.jobs[slot].state = UCK_JOB_FAILED;
			uck_state.jobs[slot].exit_code = ret;
			mutex_unlock(&uck_state.jobs_lock);
		}
		return ret;
	} else {
		/* Send to remote node */
		struct uck_msg_hdr hdr;
		struct uck_exec_wire wire;
		int ret;

		memset(&hdr, 0, sizeof(hdr));
		hdr.type = UCK_MSG_EXEC_REQ;
		hdr.src_node = uck_state.local_node.node_id;
		hdr.payload_len = sizeof(wire);
		hdr.epoch = uck_state.cluster_epoch;

		memset(&wire, 0, sizeof(wire));
		wire.job_id = job_id;
		wire.src_node = uck_state.local_node.node_id;
		wire.uid = __kuid_val(current_uid());
		wire.gid = __kgid_val(current_gid());
		strscpy(wire.command, req->command, sizeof(wire.command));
		if (req->workdir[0])
			strscpy(wire.workdir, req->workdir,
				sizeof(wire.workdir));

		ret = uck_net_send_msg_to_node(dest_node, &hdr,
					       &wire, sizeof(wire));
		if (ret < 0) {
			mutex_lock(&uck_state.jobs_lock);
			uck_state.jobs[slot].state = UCK_JOB_FAILED;
			uck_state.jobs[slot].exit_code = ret;
			mutex_unlock(&uck_state.jobs_lock);
			return ret;
		}

		return 0;
	}
}

/* Query job status */
int uck_query_jobs(struct uck_job_query *query)
{
	int i, count = 0;

	mutex_lock(&uck_state.jobs_lock);
	if (query->job_id != 0) {
		/* Query specific job */
		for (i = 0; i < UCK_MAX_JOBS && count < 16; i++) {
			if (uck_state.jobs[i].job_id == query->job_id &&
			    uck_state.jobs[i].state != UCK_JOB_EMPTY) {
				query->jobs[count++] = uck_state.jobs[i];
				break;
			}
		}
	} else {
		/* List all active jobs */
		for (i = 0; i < UCK_MAX_JOBS && count < 16; i++) {
			if (uck_state.jobs[i].state != UCK_JOB_EMPTY)
				query->jobs[count++] = uck_state.jobs[i];
		}
	}
	query->count = count;
	mutex_unlock(&uck_state.jobs_lock);
	return 0;
}

/*
 * Handle incoming UCK_MSG_EXEC_REQ from a remote node.
 * We run the command locally and send the result back.
 */
void uck_handle_exec_req(struct socket *client, struct uck_msg_hdr *hdr)
{
	struct uck_exec_wire wire;
	int ret, slot;

	if (hdr->payload_len != sizeof(wire)) {
		pr_warn("uck: exec_req: bad payload len %u\n",
			hdr->payload_len);
		return;
	}

	ret = uck_sock_recv(client, &wire, sizeof(wire));
	if (ret < 0)
		return;

	wire.command[sizeof(wire.command) - 1] = '\0';
	wire.workdir[sizeof(wire.workdir) - 1] = '\0';

	if (uck_quorum_is_degraded()) {
		pr_warn_ratelimited("uck: remote exec job %u rejected — "
				    "cluster degraded\n", wire.job_id);
		uck_exec_send_done(wire.src_node, wire.job_id, -EACCES);
		return;
	}

	pr_info("uck: received exec request job %u from node %u: '%s'\n",
		wire.job_id, wire.src_node, wire.command);

	/* Create a local job entry */
	mutex_lock(&uck_state.jobs_lock);
	slot = uck_alloc_job_slot();
	if (slot < 0) {
		mutex_unlock(&uck_state.jobs_lock);
		pr_err("uck: no free job slots for remote exec\n");
		uck_exec_send_done(wire.src_node, wire.job_id, -ENOMEM);
		return;
	}

	memset(&uck_state.jobs[slot], 0, sizeof(uck_state.jobs[slot]));
	uck_state.jobs[slot].job_id = wire.job_id;
	uck_state.jobs[slot].state = UCK_JOB_PENDING;
	uck_state.jobs[slot].exit_code = -1;
	uck_state.jobs[slot].node_id = uck_state.local_node.node_id;
	uck_state.jobs[slot].src_node = wire.src_node;
	uck_state.jobs[slot].uid = wire.uid;
	uck_state.jobs[slot].gid = wire.gid;
	strscpy(uck_state.jobs[slot].command, wire.command,
		sizeof(uck_state.jobs[slot].command));
	mutex_unlock(&uck_state.jobs_lock);

	/* Execute locally, result will be sent back by the exec thread */
	ret = uck_exec_local(slot, wire.job_id, wire.command, wire.src_node,
			     make_kuid(current_user_ns(), wire.uid),
			     make_kgid(current_user_ns(), wire.gid),
			     wire.workdir);
	if (ret < 0) {
		mutex_lock(&uck_state.jobs_lock);
		uck_state.jobs[slot].state = UCK_JOB_FAILED;
		uck_state.jobs[slot].exit_code = ret;
		mutex_unlock(&uck_state.jobs_lock);
		uck_exec_send_done(wire.src_node, wire.job_id, ret);
		return;
	}
	uck_audit_log("exec", "remote exec job %u from node %u (uid=%u): %s",
		      wire.job_id, wire.src_node, wire.uid, wire.command);
}

/* Handle UCK_MSG_EXEC_STARTED from remote (ack that job started) */
void uck_handle_exec_started(struct socket *client, struct uck_msg_hdr *hdr)
{
	struct uck_exec_result result;
	int i, ret;

	if (hdr->payload_len != sizeof(result))
		return;

	ret = uck_sock_recv(client, &result, sizeof(result));
	if (ret < 0)
		return;

	mutex_lock(&uck_state.jobs_lock);
	for (i = 0; i < UCK_MAX_JOBS; i++) {
		if (uck_state.jobs[i].job_id == result.job_id) {
			uck_state.jobs[i].state = UCK_JOB_RUNNING;
			uck_state.jobs[i].pid = result.pid;
			break;
		}
	}
	mutex_unlock(&uck_state.jobs_lock);
}

/* Handle UCK_MSG_EXEC_DONE from remote (job completed) */
void uck_handle_exec_done(struct socket *client, struct uck_msg_hdr *hdr)
{
	struct uck_exec_result result;
	int i, ret;

	if (hdr->payload_len != sizeof(result))
		return;

	ret = uck_sock_recv(client, &result, sizeof(result));
	if (ret < 0)
		return;

	pr_info("uck: remote job %u completed with exit code %d\n",
		result.job_id, result.exit_code);

	mutex_lock(&uck_state.jobs_lock);
	for (i = 0; i < UCK_MAX_JOBS; i++) {
		if (uck_state.jobs[i].job_id == result.job_id) {
			uck_state.jobs[i].exit_code = result.exit_code;
			uck_state.jobs[i].state =
				(result.exit_code == 0) ? UCK_JOB_DONE
							: UCK_JOB_FAILED;
			break;
		}
	}
	mutex_unlock(&uck_state.jobs_lock);
}
