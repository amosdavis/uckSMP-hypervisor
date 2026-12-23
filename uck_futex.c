// SPDX-License-Identifier: GPL-2.0
/*
 * uck_futex.c - Distributed futex / cross-node synchronization
 *
 * Provides cross-node wait/wake for addresses in shared UCK regions.
 * When a process on node A calls FUTEX_WAIT on a shared address,
 * we track it locally. When node B calls FUTEX_WAKE, we broadcast
 * the wake to all nodes that might have waiters.
 */

#include <linux/slab.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/sched.h>
#include <linux/hashtable.h>
#include <linux/highmem.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

#include "uck_internal.h"

#define UCK_FUTEX_HASH_BITS 8

struct uck_futex_waiter {
	struct hlist_node node;
	u64 region_id;
	u64 offset;
	struct task_struct *task;
	bool woken;
};

static DEFINE_HASHTABLE(uck_futex_table, UCK_FUTEX_HASH_BITS);
static DEFINE_SPINLOCK(uck_futex_lock);

static u32 uck_futex_hash_key(u64 region_id, u64 offset)
{
	return (u32)(region_id ^ (offset >> PAGE_SHIFT));
}

/*
 * Local futex wait: sleep until woken by FUTEX_WAKE on same address.
 * Returns 0 on successful wake, -EINTR on signal.
 */
static int uck_futex_wait_local(u64 region_id, u64 offset, u32 expected_val)
{
	struct uck_futex_waiter waiter;
	unsigned long flags;
	u32 key;

	if ((offset & ~PAGE_MASK) > PAGE_SIZE - sizeof(u32))
		return -EINVAL;

	INIT_HLIST_NODE(&waiter.node);
	waiter.region_id = region_id;
	waiter.offset = offset;
	waiter.task = current;
	waiter.woken = false;

	key = uck_futex_hash_key(region_id, offset);

	spin_lock_irqsave(&uck_futex_lock, flags);
	hash_add(uck_futex_table, &waiter.node, key);
	spin_unlock_irqrestore(&uck_futex_lock, flags);

	/* Check the value at the address against expected */
	{
		struct uck_region *region;
		struct uck_page_entry *entry;
		pgoff_t pg_idx = offset >> PAGE_SHIFT;
		u32 pg_off = offset & ~PAGE_MASK;
		u32 *addr;

		mutex_lock(&uck_state.lock);
		region = uck_find_region(region_id);
		mutex_unlock(&uck_state.lock);

		if (region) {
			mutex_lock(&region->lock);
			entry = uck_page_lookup(region, pg_idx);
			if (entry && entry->page) {
				addr = (u32 *)((char *)kmap(entry->page) + pg_off);
				if (*addr != expected_val) {
					kunmap(entry->page);
					mutex_unlock(&region->lock);
					spin_lock_irqsave(&uck_futex_lock, flags);
					if (!hlist_unhashed(&waiter.node))
						hlist_del_init(&waiter.node);
					spin_unlock_irqrestore(&uck_futex_lock, flags);
					return -EAGAIN;
				}
				kunmap(entry->page);
			}
			mutex_unlock(&region->lock);
		}
	}

	/* Sleep until woken */
	set_current_state(TASK_INTERRUPTIBLE);
	while (!waiter.woken && !signal_pending(current))
		schedule();
	__set_current_state(TASK_RUNNING);

	spin_lock_irqsave(&uck_futex_lock, flags);
	if (!hlist_unhashed(&waiter.node))
		hlist_del_init(&waiter.node);
	spin_unlock_irqrestore(&uck_futex_lock, flags);

	return waiter.woken ? 0 : -EINTR;
}

/*
 * Local futex wake: wake up to nr_wake waiters on the given address.
 * Returns number of waiters woken.
 */
static int uck_futex_wake_local(u64 region_id, u64 offset, u32 nr_wake)
{
	struct uck_futex_waiter *w;
	unsigned long flags;
	u32 key, woken = 0;

	key = uck_futex_hash_key(region_id, offset);

	spin_lock_irqsave(&uck_futex_lock, flags);
	hash_for_each_possible(uck_futex_table, w, node, key) {
		if (w->region_id == region_id && w->offset == offset) {
			if (woken >= nr_wake)
				break;
			w->woken = true;
			wake_up_process(w->task);
			woken++;
		}
	}
	spin_unlock_irqrestore(&uck_futex_lock, flags);

	return woken;
}

/*
 * Per-node wake ACK tracking.
 *
 * When we broadcast a FUTEX_WAKE, each target node replies with a
 * UCK_MSG_FUTEX_WAKE_ACK carrying the number of waiters it woke. We
 * track outstanding requests so a partitioned node is detected by
 * timeout: the wake is then reported as orphaned (NACK path) instead of
 * being silently lost, and the application learns the wake may not
 * have been delivered.
 */
struct uck_wake_pending {
	struct hlist_node node;
	u64 region_id;
	u64 offset;
	u32 target_node;
	unsigned long sent_jiffies;
	bool acked;
	u32 woken;
};

#define UCK_WAKE_ACK_HASH_BITS 6
#define UCK_WAKE_ACK_TIMEOUT_MS 5000

static DEFINE_HASHTABLE(uck_wake_pending_table, UCK_WAKE_ACK_HASH_BITS);
static DEFINE_SPINLOCK(uck_wake_pending_lock);

static u32 uck_wake_key(u64 region_id, u64 offset, u32 node)
{
	return (u32)(region_id ^ (offset >> PAGE_SHIFT) ^ node);
}

static void uck_wake_track_add(u64 region_id, u64 offset, u32 target_node)
{
	struct uck_wake_pending *wp;
	unsigned long flags;
	u32 key = uck_wake_key(region_id, offset, target_node);

	wp = kzalloc(sizeof(*wp), GFP_ATOMIC);
	if (!wp)
		return;

	wp->region_id = region_id;
	wp->offset = offset;
	wp->target_node = target_node;
	wp->sent_jiffies = jiffies;
	wp->acked = false;
	wp->woken = 0;

	spin_lock_irqsave(&uck_wake_pending_lock, flags);
	hash_add(uck_wake_pending_table, &wp->node, key);
	spin_unlock_irqrestore(&uck_wake_pending_lock, flags);
}

static struct uck_wake_pending *uck_wake_track_find(u64 region_id,
						    u64 offset,
						    u32 target_node)
{
	struct uck_wake_pending *wp;
	u32 key = uck_wake_key(region_id, offset, target_node);

	hash_for_each_possible(uck_wake_pending_table, wp, node, key) {
		if (!wp->acked &&
		    wp->region_id == region_id &&
		    wp->offset == offset &&
		    wp->target_node == target_node)
			return wp;
	}
	return NULL;
}

/*
 * Handle incoming UCK_MSG_FUTEX_WAKE_ACK from a remote node.
 * Marks the corresponding pending wake as acknowledged.
 */
void uck_handle_futex_wake_ack(struct socket *client,
			       struct uck_msg_hdr *hdr)
{
	struct uck_futex_req freq;
	struct uck_wake_pending *wp;
	unsigned long flags;
	int ret;

	if (hdr->payload_len != sizeof(freq))
		return;

	ret = uck_sock_recv(client, &freq, sizeof(freq));
	if (ret < 0)
		return;

	spin_lock_irqsave(&uck_wake_pending_lock, flags);
	wp = uck_wake_track_find(freq.region_id, freq.offset, hdr->src_node);
	if (wp) {
		wp->acked = true;
		wp->woken = freq.val;
	}
	spin_unlock_irqrestore(&uck_wake_pending_lock, flags);

	pr_debug("uck: futex wake ACK from node %u for region %llu "
		 "offset 0x%llx (woken=%u)\n",
		 hdr->src_node, freq.region_id,
		 (unsigned long long)freq.offset, freq.val);
}

static void uck_wake_track_remove(u64 region_id, u64 offset, u32 target_node)
{
	struct uck_wake_pending *wp;
	unsigned long flags;

	spin_lock_irqsave(&uck_wake_pending_lock, flags);
	wp = uck_wake_track_find(region_id, offset, target_node);
	if (wp) {
		hash_del(&wp->node);
		kfree(wp);
	}
	spin_unlock_irqrestore(&uck_wake_pending_lock, flags);
}

/*
 * Sweep timed-out wake requests. A wake that was never ACKed within
 * UCK_WAKE_ACK_TIMEOUT_MS means the target node is partitioned or the
 * waiter is orphaned: count it as a futex error and drop the tracking
 * entry so the table does not grow unboundedly.
 */
static void uck_wake_track_sweep(void)
{
	struct uck_wake_pending *wp;
	struct hlist_node *tmp;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&uck_wake_pending_lock, flags);
	hash_for_each_safe(uck_wake_pending_table, bkt, tmp, wp, node) {
		if (wp->acked ||
		    time_after(jiffies, wp->sent_jiffies +
			       msecs_to_jiffies(UCK_WAKE_ACK_TIMEOUT_MS))) {
			if (!wp->acked) {
				pr_warn("uck: futex wake to node %u for "
					"region %llu offset 0x%llx timed out "
					"— waiter may be orphaned\n",
					wp->target_node, wp->region_id,
					(unsigned long long)wp->offset);
				atomic_long_inc(&uck_state.err_futex);
			}
			hash_del(&wp->node);
			kfree(wp);
		}
	}
	spin_unlock_irqrestore(&uck_wake_pending_lock, flags);
}

void uck_futex_sweep_timeouts(void)
{
	uck_wake_track_sweep();
}

/*
 * Broadcast futex wake to all remote nodes and track per-node ACKs.
 * Returns 0 if sent to all active peers, -ETIMEDOUT if a partitioned
 * or unreachable peer could not receive the wake.
 */
static int uck_futex_wake_remote(u64 region_id, u64 offset, u32 nr_wake)
{
	struct uck_msg_hdr hdr;
	struct uck_futex_req freq;
	int i, errs = 0;

	memset(&hdr, 0, sizeof(hdr));
	hdr.type = UCK_MSG_FUTEX_WAKE;
	hdr.src_node = uck_state.local_node.node_id;
	hdr.region_id = region_id;
	hdr.payload_len = sizeof(freq);
	hdr.epoch = uck_state.cluster_epoch;

	memset(&freq, 0, sizeof(freq));
	freq.region_id = region_id;
	freq.offset = offset;
	freq.op = UCK_FUTEX_WAKE;
	freq.val = nr_wake;

	uck_wake_track_sweep();

	for (i = 0; i < uck_state.num_nodes; i++) {
		struct uck_remote_node *node = &uck_state.nodes[i];
		int ret;

		if (!node->alive) {
			if (node->missed_heartbeats > 0) {
				pr_warn("uck: futex wake to partitioned node %u "
					"timed out — waiter may be orphaned\n",
					node->info.node_id);
				atomic_long_inc(&uck_state.err_futex);
				uck_audit_log("futex_timeout",
					      "wake to partitioned node %u failed",
					      node->info.node_id);
				errs++;
			}
			continue;
		}

		uck_wake_track_add(region_id, offset, node->info.node_id);
		ret = uck_net_send_msg_to_node(node->info.node_id, &hdr,
					       &freq, sizeof(freq));
		if (ret < 0) {
			uck_wake_track_remove(region_id, offset,
					      node->info.node_id);
			pr_warn("uck: futex wake send to node %u failed: %d "
				"— waiter may be orphaned\n",
				node->info.node_id, ret);
			atomic_long_inc(&uck_state.err_futex);
			uck_audit_log("futex_timeout",
				      "wake send to node %u failed: %d",
				      node->info.node_id, ret);
			errs++;
		}
	}

	return errs > 0 ? -ETIMEDOUT : 0;
}

/*
 * Ioctl handler for UCK_IOC_FUTEX.
 */
int uck_futex_op(struct uck_futex_req *req)
{
	if (req->op == UCK_FUTEX_WAIT) {
		return uck_futex_wait_local(req->region_id,
					    req->offset, req->val);
	} else if (req->op == UCK_FUTEX_WAKE) {
		int woken, remote_ret;
		/* Wake local waiters first */
		woken = uck_futex_wake_local(req->region_id,
					     req->offset, req->val);
		/* Broadcast to remote nodes */
		remote_ret = uck_futex_wake_remote(req->region_id,
						   req->offset, req->val);
		return (remote_ret < 0) ? remote_ret : woken;
	}
	return -EINVAL;
}

/*
 * Handle incoming UCK_MSG_FUTEX_WAKE from remote node.
 * Wake local waiters on the specified address and ACK the sender
 * with the number of waiters woken.
 */
void uck_handle_futex_wake(struct socket *client, struct uck_msg_hdr *hdr)
{
	struct uck_futex_req freq;
	struct uck_msg_hdr ack_hdr;
	struct uck_futex_req ack;
	int ret, woken;

	if (hdr->payload_len != sizeof(freq))
		return;

	ret = uck_sock_recv(client, &freq, sizeof(freq));
	if (ret < 0)
		return;

	woken = uck_futex_wake_local(freq.region_id, freq.offset, freq.val);

	/* ACK the wake so the sender can account for delivered wakes */
	memset(&ack_hdr, 0, sizeof(ack_hdr));
	ack_hdr.type = UCK_MSG_FUTEX_WAKE_ACK;
	ack_hdr.src_node = uck_state.local_node.node_id;
	ack_hdr.region_id = freq.region_id;
	ack_hdr.payload_len = sizeof(ack);
	ack_hdr.epoch = uck_state.cluster_epoch;

	memset(&ack, 0, sizeof(ack));
	ack.region_id = freq.region_id;
	ack.offset = freq.offset;
	ack.op = UCK_FUTEX_WAKE;
	ack.val = (u32)woken;

	uck_net_send_msg_to_node(hdr->src_node, &ack_hdr, &ack, sizeof(ack));
}

/*
 * Handle incoming UCK_MSG_FUTEX_WAIT (informational — remote node
 * is waiting; we don't need to do anything since wakes are broadcast).
 */
void uck_handle_futex_wait(struct socket *client, struct uck_msg_hdr *hdr)
{
	/* Informational only; discard payload if any. This message
	 * carries no payload by design, and payload_len is a raw
	 * wire u32: bound it before it reaches kmalloc() and the
	 * int-length recv, or >INT_MAX truncates to a negative
	 * length. */
	if (hdr->payload_len > 0 && hdr->payload_len <= PAGE_SIZE * 2) {
		void *discard = kmalloc(hdr->payload_len, GFP_KERNEL);
		if (discard) {
			uck_sock_recv(client, discard, hdr->payload_len);
			kfree(discard);
		}
	}
	/* Larger payloads are not drained here: uck_drain_payload()
	 * is local to uck_net.c, and this message carries no payload
	 * by design, so the caller drops the connection on the
	 * next header read if the peer keeps sending. */
}

static int uck_proc_futex_show(struct seq_file *m, void *v)
{
	struct uck_futex_waiter *w;
	struct uck_wake_pending *wp;
	unsigned long flags;
	int bkt, waiters = 0, pending_acks = 0;

	spin_lock_irqsave(&uck_futex_lock, flags);
	hash_for_each(uck_futex_table, bkt, w, node)
		waiters++;
	spin_unlock_irqrestore(&uck_futex_lock, flags);

	spin_lock_irqsave(&uck_wake_pending_lock, flags);
	hash_for_each(uck_wake_pending_table, bkt, wp, node)
		pending_acks++;
	spin_unlock_irqrestore(&uck_wake_pending_lock, flags);

	seq_printf(m, "Futex status:\n");
	seq_printf(m, "  active_waiters:  %d\n", waiters);
	seq_printf(m, "  pending_acks:    %d\n", pending_acks);
	seq_printf(m, "  futex_errors:    %lu\n",
		   atomic_long_read(&uck_state.err_futex));
	return 0;
}

static int uck_proc_futex_open(struct inode *inode, struct file *file)
{
	return single_open(file, uck_proc_futex_show, NULL);
}

static const struct proc_ops uck_proc_futex_ops = {
	.proc_open    = uck_proc_futex_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

int uck_futex_init(void)
{
	if (uck_state.proc_dir) {
		uck_state.proc_futex = proc_create("futex", 0444,
						   uck_state.proc_dir,
						   &uck_proc_futex_ops);
	}
	pr_info("uck: distributed futex initialized\n");
	return 0;
}

void uck_futex_exit(void)
{
	struct uck_futex_waiter *w;
	struct hlist_node *tmp;
	struct uck_wake_pending *wp;
	unsigned long flags;
	int bkt;

	if (uck_state.proc_futex) {
		proc_remove(uck_state.proc_futex);
		uck_state.proc_futex = NULL;
	}

	/* Wake all remaining waiters */
	spin_lock_irqsave(&uck_futex_lock, flags);
	hash_for_each_safe(uck_futex_table, bkt, tmp, w, node) {
		w->woken = true;
		wake_up_process(w->task);
		hlist_del_init(&w->node);
	}
	spin_unlock_irqrestore(&uck_futex_lock, flags);

	/* Free all pending wake ACK tracking entries */
	spin_lock_irqsave(&uck_wake_pending_lock, flags);
	hash_for_each_safe(uck_wake_pending_table, bkt, tmp, wp, node) {
		hash_del(&wp->node);
		kfree(wp);
	}
	spin_unlock_irqrestore(&uck_wake_pending_lock, flags);

	pr_info("uck: distributed futex cleaned up\n");
}
