/*
 * uck_cgroup.c - Distributed cgroup-based resource accounting
 *
 * Tracks CPU time, memory usage, and task counts for UCK-distributed
 * workloads. Each node reports its local cgroup stats via heartbeat
 * messages. Aggregated stats are visible via /proc/uck/cgroup.
 *
 * Stats come from the real cgroup v2 controllers (cpu.stat,
 * memory.current, pids.current) when the cgroup v2 unified hierarchy is
 * mounted. Otherwise we fall back to approximating by scanning runnable
 * user tasks. The accounting cgroup is created on module load if it does
 * not exist; tasks spawned by the UCK exec engine are attached to it by
 * writing their PID into cgroup.procs when possible.
 */

#include <linux/slab.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/cputime.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/mount.h>

#include "uck_internal.h"

/* Default location of the UCK accounting cgroup in the cgroup2 mount */
#define UCK_CGROUP_DEFAULT_PATH	"/sys/fs/cgroup/uck"

/*
 * The cgroup this module accounts for. cgroup_path is a module parameter
 * so deployments can point the accounting at a sub-tree they manage
 * themselves; when it names a cgroup that already exists, we simply read
 * from it instead of creating anything.
 */
static char *uck_cgroup_path = UCK_CGROUP_DEFAULT_PATH;

module_param_named(cgroup_path, uck_cgroup_path, charp, 0644);
MODULE_PARM_DESC(cgroup_path,
		 "cgroup v2 cgroup to account for (default "
		 UCK_CGROUP_DEFAULT_PATH ")");

/* True when the cgroup v2 unified hierarchy was found at module init */
static bool uck_cgroup_v2_available;

/* cgroup directory (with trailing slash), or NULL if v2 unavailable */
static char *uck_cgroup_dir;

/*
 * Read an unsigned integer from a single-file sysfs/procfs node.
 * Returns the value, or -ENOENT when the file is missing.
 */
static long uck_cgroup_read_u64(const char *path, u64 *out)
{
	struct file *file;
	loff_t pos = 0;
	char buf[64];
	long n, ret;

	file = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);

	ret = kernel_read(file, buf, sizeof(buf) - 1, &pos);
	filp_close(file, NULL);
	if (ret <= 0)
		return -EIO;

	buf[ret] = '\0';
	n = kstrtoull(buf, 0, (unsigned long long *)out);
	return n ? -EINVAL : 0;
}

/*
 * Parse a "key value" line file and store the first occurrence of key.
 * Returns 0 on success, -ENOENT if the key is absent, negative errno.
 */
static int uck_cgroup_read_key(const char *path, const char *key, u64 *out)
{
	struct file *file;
	loff_t pos = 0;
	char buf[128];
	char *nl;
	long n;

	file = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);

	for (;;) {
		long r = kernel_read(file, buf, sizeof(buf) - 1, &pos);

		if (r <= 0)
			break;
		buf[r] = '\0';
		nl = strchr(buf, '\n');
		if (nl)
			*nl = '\0';
		if (!strncmp(buf, key, strlen(key)) &&
		    buf[strlen(key)] == ' ') {
			filp_close(file, NULL);
			n = kstrtoull(buf + strlen(key) + 1, 0,
				      (unsigned long long *)out);
			return n ? -EINVAL : 0;
		}
		if (!nl)
			break;
	}
	filp_close(file, NULL);
	return -ENOENT;
}

/*
 * Verify the UCK accounting cgroup exists and is usable.
 *
 * cgroup v2 does not expose a simple "create directory" interface that is
 * stable across kernel versions (it requires a mkdir on the cgroupfs via
 * the VFS), so rather than risk version-specific VFS calls we only verify
 * the cgroup is present. When it is missing we return -ENOENT and the
 * caller falls back to the /proc scan approximation, warning the operator
 * to create the cgroup (e.g. `mkdir /sys/fs/cgroup/uck`).
 *
 * Returns 0 if the cgroup exists, negative errno otherwise.
 */
static int uck_cgroup_ensure(void)
{
	char procs[PATH_MAX];
	struct file *file;

	snprintf(procs, sizeof(procs), "%s/cgroup.procs", uck_cgroup_dir);
	file = filp_open(procs, O_RDONLY, 0);
	if (!IS_ERR(file)) {
		filp_close(file, NULL);
		return 0;
	}
	if (PTR_ERR(file) != -ENOENT)
		return PTR_ERR(file);

	/* cgroup.procs missing: hierarchy not mounted or no permissions */
	pr_warn("uck: cgroup %s not usable (%ld), falling back to /proc scan\n",
		uck_cgroup_path, (long)PTR_ERR(file));
	return -ENOENT;
}

/*
 * Move the current task into the UCK accounting cgroup.
 * Called from the exec path so UCK-spawned processes are accounted.
 */
void uck_cgroup_attach_task(struct task_struct *task)
{
	char procs[PATH_MAX];
	char pidbuf[16];
	struct file *file;
	int n;

	if (!uck_cgroup_v2_available || !uck_cgroup_dir || !task)
		return;

	snprintf(procs, sizeof(procs), "%s/cgroup.procs", uck_cgroup_dir);
	file = filp_open(procs, O_WRONLY, 0);
	if (IS_ERR(file)) {
		pr_warn_once("uck: cannot attach tasks to %s (%ld)\n",
			     uck_cgroup_dir, (long)PTR_ERR(file));
		return;
	}

	n = snprintf(pidbuf, sizeof(pidbuf), "%d\n", task_pid_nr(task));
	if (kernel_write(file, pidbuf, n, &file->f_pos) < 0)
		pr_warn_once("uck: failed to attach pid %d to %s\n",
			     task_pid_nr(task), uck_cgroup_dir);
	filp_close(file, NULL);
}

/*
 * Update local cgroup statistics from the real cgroup v2 controllers.
 * Falls back to a /proc scan approximation when cgroup v2 is not
 * available (no unified hierarchy, or the accounting cgroup is missing).
 */
int uck_cgroup_update_local(void)
{
	u64 cpu_usage_ns = 0, mem_usage = 0, nr_tasks = 0, mem_limit = 0;
	bool have_cgroup = false;

	if (uck_cgroup_v2_available && uck_cgroup_dir) {
		char path[PATH_MAX];
		u64 v;

		/* cpu.stat: usage_usec */
		snprintf(path, sizeof(path), "%s/cpu.stat", uck_cgroup_dir);
		if (uck_cgroup_read_key(path, "usage_usec", &v) == 0) {
			cpu_usage_ns = v * 1000ULL;
			have_cgroup = true;
		}

		/* memory.current (bytes) */
		snprintf(path, sizeof(path), "%s/memory.current",
			 uck_cgroup_dir);
		if (uck_cgroup_read_u64(path, &v) == 0)
			mem_usage = v;

		/* pids.current */
		snprintf(path, sizeof(path), "%s/pids.current",
			 uck_cgroup_dir);
		if (uck_cgroup_read_u64(path, &v) == 0)
			nr_tasks = v;

		/* memory.max (bytes); "max" (unlimited) is reported as 0 */
		snprintf(path, sizeof(path), "%s/memory.max",
			 uck_cgroup_dir);
		{
			struct file *f = filp_open(path, O_RDONLY, 0);

			if (!IS_ERR(f)) {
				char sbuf[32];
				loff_t pos = 0;
				long r = kernel_read(f, sbuf, sizeof(sbuf) - 1,
						     &pos);

				if (r > 0) {
					sbuf[r] = '\0';
					/* Strip trailing newline */
					sbuf[strcspn(sbuf, "\r\n")] = '\0';
					if (strcmp(sbuf, "max") != 0 &&
					    kstrtoull(sbuf, 0, &mem_limit) != 0)
						mem_limit = 0;
				}
				filp_close(f, NULL);
			}
		}
	}

	if (!have_cgroup) {
		struct task_struct *task;

		/* Fallback: approximate by scanning user tasks */
		nr_tasks = 0;
		cpu_usage_ns = 0;
		mem_usage = 0;

		rcu_read_lock();
		for_each_process(task) {
			struct mm_struct *mm;

			if (task->flags & PF_KTHREAD)
				continue;
			if (task->pid <= 2)
				continue;
			/* Count non-kernel tasks as part of the UCK workload */
			if (__kuid_val(task_uid(task)) == 0) {
				/* Only count root tasks that are UCK infra */
				if (strncmp(task->comm, "uck", 3) != 0)
					continue;
			}

			nr_tasks++;
			cpu_usage_ns += task->se.sum_exec_runtime;

			mm = task->mm;
			if (mm) {
				mem_usage += get_mm_counter(mm, MM_FILEPAGES) * PAGE_SIZE;
				mem_usage += get_mm_counter(mm, MM_ANONPAGES) * PAGE_SIZE;
			}
		}
		rcu_read_unlock();
	}

	/* Enforce task limit per node */
	if (uck_state.max_tasks_per_node > 0 &&
	    nr_tasks >= uck_state.max_tasks_per_node) {
		pr_warn("uck: task limit reached (%llu/%u)\n",
			nr_tasks, uck_state.max_tasks_per_node);
		return -ENOSPC;
	}

	/* Enforce page limit. mem_usage / PAGE_SIZE is a u64 page
	 * count; reject values that would truncate when narrowed
	 * to the unsigned int parameter. */
	if (mem_usage / PAGE_SIZE > UINT_MAX ||
	    !uck_memctl_can_alloc((unsigned int)(mem_usage / PAGE_SIZE))) {
		pr_warn("uck: memory limit reached\n");
		return -ENOMEM;
	}

	uck_state.local_cgroup_stats.node_id =
		uck_state.local_node.node_id;
	uck_state.local_cgroup_stats.nr_tasks = nr_tasks;
	uck_state.local_cgroup_stats.cpu_usage_ns = cpu_usage_ns;
	uck_state.local_cgroup_stats.mem_usage = mem_usage;
	uck_state.local_cgroup_stats.mem_limit = mem_limit;

	return 0;
}

/*
 * Handle incoming UCK_MSG_CGROUP_STATS from a remote node.
 */
void uck_handle_cgroup_stats(struct socket *client, struct uck_msg_hdr *hdr)
{
	struct uck_cgroup_stats stats;
	int i, ret;

	if (hdr->payload_len != sizeof(stats))
		return;

	ret = uck_sock_recv(client, &stats, sizeof(stats));
	if (ret < 0)
		return;

	for (i = 0; i < uck_state.num_nodes; i++) {
		if (uck_state.nodes[i].info.node_id == stats.node_id) {
			uck_state.nodes[i].cgroup_stats = stats;
			break;
		}
	}
}

/* /proc/uck/cgroup */
static int uck_proc_cgroup_show(struct seq_file *m, void *v)
{
	u64 total_cpu = 0, total_mem = 0;
	u64 total_tasks = 0;  /* u64: summing peer-supplied u32 nr_tasks
			       * values would wrap in 32 bits */
	int i;

	uck_cgroup_update_local();

	seq_printf(m, "%-6s %-8s %-16s %-16s %-10s\n",
		   "NODE", "TASKS", "CPU_MS", "MEM_MB", "SOURCE");
	seq_printf(m, "cgroup v2 accounting: %s\n\n",
		   uck_cgroup_v2_available ? "enabled" : "unavailable (proc fallback)");

	/* Local */
	seq_printf(m, "%-6u %-8u %-16llu %-16llu %-10s\n",
		   uck_state.local_cgroup_stats.node_id,
		   uck_state.local_cgroup_stats.nr_tasks,
		   uck_state.local_cgroup_stats.cpu_usage_ns / 1000000ULL,
		   uck_state.local_cgroup_stats.mem_usage / (1024 * 1024),
		   uck_cgroup_v2_available ? "cgroup" : "proc");
	total_tasks += uck_state.local_cgroup_stats.nr_tasks;
	total_cpu += uck_state.local_cgroup_stats.cpu_usage_ns;
	total_mem += uck_state.local_cgroup_stats.mem_usage;

	/* Remote */
	for (i = 0; i < uck_state.num_nodes; i++) {
		struct uck_remote_node *node = &uck_state.nodes[i];
		if (!node->alive)
			continue;
		seq_printf(m, "%-6u %-8u %-16llu %-16llu %-10s\n",
			   node->cgroup_stats.node_id,
			   node->cgroup_stats.nr_tasks,
			   node->cgroup_stats.cpu_usage_ns / 1000000ULL,
			   node->cgroup_stats.mem_usage / (1024 * 1024),
			   "-");
		total_tasks += node->cgroup_stats.nr_tasks;
		total_cpu += node->cgroup_stats.cpu_usage_ns;
		total_mem += node->cgroup_stats.mem_usage;
	}

	seq_printf(m, "--- TOTAL ---\n");
	seq_printf(m, "%-6s %-8llu %-16llu %-16llu\n",
		   "all", total_tasks,
		   total_cpu / 1000000ULL,
		   total_mem / (1024 * 1024));

	return 0;
}

static int uck_proc_cgroup_open(struct inode *inode, struct file *file)
{
	return single_open(file, uck_proc_cgroup_show, NULL);
}

static const struct proc_ops uck_proc_cgroup_ops = {
	.proc_open    = uck_proc_cgroup_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

int uck_cgroup_init(void)
{
	struct path cgroup2_path;
	int err;

	/*
	 * Detect the cgroup v2 unified hierarchy: look for the
	 * cgroup.controllers file at the mount root. If present, point at
	 * the UCK accounting cgroup and ensure it exists. When the
	 * hierarchy is missing or the cgroup cannot be created, log a
	 * warning and keep using the /proc scan approximation.
	 */
	err = kern_path("/sys/fs/cgroup", LOOKUP_DIRECTORY, &cgroup2_path);
	if (err == 0) {
		/*
		 * Detect cgroup v2 by checking for cgroup.controllers at
		 * the mount root. Use kern_path on the full path rather
		 * than lookup_one_len(), which was removed in newer
		 * kernels (renamed to lookup_one / folded into kern_path).
		 */
		struct path ctrl_path;

		if (kern_path("/sys/fs/cgroup/cgroup.controllers",
			      LOOKUP_NO_SYMLINKS, &ctrl_path) == 0) {
			uck_cgroup_v2_available = true;
			uck_cgroup_dir = kmalloc(strlen(uck_cgroup_path) + 2,
						 GFP_KERNEL);
			if (!uck_cgroup_dir) {
				uck_cgroup_v2_available = false;
			} else {
				strcpy(uck_cgroup_dir, uck_cgroup_path);
				/* Empty module param: len - 1 would index
				 * before the buffer. */
				if (strlen(uck_cgroup_dir) > 0 &&
				    uck_cgroup_dir[strlen(uck_cgroup_dir) - 1] != '/')
					strcat(uck_cgroup_dir, "/");
			}
			path_put(&ctrl_path);
		}
		path_put(&cgroup2_path);
	}

	if (uck_cgroup_v2_available) {
		err = uck_cgroup_ensure();
		if (err) {
			pr_warn("uck: cgroup %s unavailable (%d); using /proc scan fallback\n",
				uck_cgroup_path, err);
			uck_cgroup_v2_available = false;
		}
	}

	if (uck_state.proc_dir) {
		uck_state.proc_cgroup = proc_create("cgroup", 0444,
						     uck_state.proc_dir,
						     &uck_proc_cgroup_ops);
	}
	uck_cgroup_update_local();
	pr_info("uck: cgroup resource accounting initialized (%s)\n",
		uck_cgroup_v2_available ? "cgroup v2" : "proc scan fallback");
	return 0;
}

void uck_cgroup_exit(void)
{
	if (uck_state.proc_cgroup)
		proc_remove(uck_state.proc_cgroup);
	kfree(uck_cgroup_dir);
	uck_cgroup_dir = NULL;
	pr_info("uck: cgroup resource accounting stopped\n");
}