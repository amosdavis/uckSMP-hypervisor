// SPDX-License-Identifier: GPL-2.0
/*
 * uck_main.c - Unified Compute Kernel module
 *
 * Core module: char device registration, ioctl handling, mmap with
 * custom fault handler for transparent remote page fetching.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/highmem.h>
#include <linux/capability.h>
#include <linux/topology.h>
#include <linux/ktime.h>
#include <linux/pagemap.h>
#include <linux/math64.h>

#include "uck.h"
#include "uck_internal.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("uck");
MODULE_DESCRIPTION("UCK: Unified Compute Kernel");
MODULE_VERSION(UCK_VERSION);

static dev_t uck_devno;
static struct cdev uck_cdev;
static struct class *uck_class;
static struct device *uck_device;

/* Global UCK state */
struct uck_state uck_state;

/* Module parameters (kept separate from uck_state so memset doesn't wipe them) */
static char uck_enabled_subsys[128] = "all";
module_param_string(enabled_subsys, uck_enabled_subsys,
		    sizeof(uck_enabled_subsys), 0444);
MODULE_PARM_DESC(enabled_subsys,
		 "Comma-separated enabled subsystems or 'all'");

static bool uck_tls_enabled = true;
module_param_named(tls_enabled, uck_tls_enabled, bool, 0644);
MODULE_PARM_DESC(tls_enabled,
		 "Enable/require userspace TLS proxy (uck_netd)");

bool uck_tls_is_enabled(void)
{
	return READ_ONCE(uck_tls_enabled);
}

/*
 * encrypt_provider - Name of the in-kernel crypto provider to use when
 * encrypt_traffic is enabled. Default "xor" (built-in placeholder stub).
 * "ktls" upgrades sockets to kernel TLS; "certs" derives keys from node
 * certificate material. Selected once at module init via
 * uck_crypto_set_provider(); an unknown or failing provider logs an error
 * and the default xor provider remains active (the plain TCP path is
 * unaffected since it never dereferences the provider).
 */
static char *encrypt_provider = "xor";
module_param(encrypt_provider, charp, 0444);
MODULE_PARM_DESC(encrypt_provider,
		 "Crypto provider for encrypt_traffic (default: xor)");

static bool uck_subsys_enabled(const char *name)
{
	const char *p = uck_enabled_subsys;
	size_t nlen;

	if (!p || !*p || strcmp(p, "all") == 0)
		return true;

	nlen = strlen(name);
	while (*p) {
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);

		if (len == nlen && strncmp(p, name, len) == 0)
			return true;
		if (!comma)
			break;
		p = comma + 1;
	}
	return false;
}

static void uck_generic_notify(enum uck_event event, void *data)
{
	(void)data;
	pr_debug("uck: subsystem event %d\n", (int)event);
}

static struct uck_subsystem uck_subsys_core = {
	.name = "core", .priority = 0, .notify = uck_generic_notify,
};
static struct uck_subsystem uck_subsys_heartbeat = {
	.name = "heartbeat", .priority = 10, .notify = uck_generic_notify,
};
static struct uck_subsystem uck_subsys_quorum = {
	.name = "quorum", .priority = 20, .notify = uck_generic_notify,
};
static struct uck_subsystem uck_subsys_memctl = {
	.name = "memctl", .priority = 30, .notify = uck_generic_notify,
};
static struct uck_subsystem uck_subsys_exec = {
	.name = "exec", .priority = 40, .notify = uck_generic_notify,
};
static struct uck_subsystem uck_subsys_hyper = {
	.name = "hyper", .priority = 50, .notify = uck_generic_notify,
};
static struct uck_subsystem uck_subsys_futex = {
	.name = "futex", .priority = 60, .notify = uck_generic_notify,
};
static struct uck_subsystem uck_subsys_cgroup = {
	.name = "cgroup", .priority = 70, .notify = uck_generic_notify,
};
static struct uck_subsystem uck_subsys_loadbal = {
	.name = "loadbal", .priority = 80, .notify = uck_generic_notify,
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
static char *uck_devnode(const struct device *dev, umode_t *mode)
#else
static char *uck_devnode(struct device *dev, umode_t *mode)
#endif
{
	(void)dev;
	if (mode)
		*mode = 0666;
	return NULL;
}

/* ---- Page fault handler ---- */

/*
 * How long a faulting thread may wait for another thread to finish
 * transitioning the same page (UCK_PAGE_IN_TRANSIT).
 *
 * 2000 ms matches the synchronous invalidation ACK timeout in
 * uck_net_invalidate_on_node() (uck_net.c) — the same class of bounded
 * round trip to a peer: both wait for one remote node to answer, and
 * both use the module's 2 s budget. It is shorter than the 5 s
 * page-fetch timeout in uck_net_fetch_page() because the page we are
 * waiting on is already in flight rather than starting a new fetch.
 */
#define UCK_FAULT_WAIT_MS 2000

static void uck_invalidate_remote_copies(struct uck_region *region,
					  pgoff_t page_index);

/*
 * Wait for `entry` to leave UCK_PAGE_IN_TRANSIT.
 *
 * Bounded, interruptible and shutdown-aware, so the fault path cannot
 * block forever: an owner that never wakes us (partitioned peer, lost
 * ACK, or module unload) costs UCK_FAULT_WAIT_MS instead of the thread.
 *
 * Returns 0 on a real state change, -ETIMEDOUT if the deadline passed,
 * and -EINTR if a signal arrived or the module is going away.
 */
static int uck_wait_in_transit(struct uck_page_entry *entry)
{
	long left;

	/*
	 * wait_event_interruptible_timeout() sleeps in TASK_INTERRUPTIBLE,
	 * so a pending signal breaks the wait, and shutting_down is part of
	 * the predicate so uck_exit() never hangs on a fault.
	 */
	left = wait_event_interruptible_timeout(entry->waitq,
		uck_page_get_state(entry) != UCK_PAGE_IN_TRANSIT ||
		READ_ONCE(uck_state.shutting_down),
		msecs_to_jiffies(UCK_FAULT_WAIT_MS));

	if (left == 0)
		return -ETIMEDOUT;
	if (left < 0)
		return -EINTR;
	return 0;
}

static vm_fault_t uck_fault(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct uck_region *region = vma->vm_private_data;
	unsigned long offset;
	pgoff_t page_index;
	struct uck_page_entry *entry;
	struct page *page;
	void *kaddr;
	int ret;
	bool is_write;
	u64 start_ns;

	if (!region)
		return VM_FAULT_SIGBUS;

	offset = vmf->address - vma->vm_start;
	page_index = offset >> PAGE_SHIFT;
	is_write = (vmf->flags & FAULT_FLAG_WRITE) != 0;

	if (offset >= region->info.size) {
		pr_warn("uck: fault offset %lu >= region size %llu\n",
			offset, region->info.size);
		return VM_FAULT_SIGBUS;
	}

	pr_info_ratelimited("uck: fault region %llu page %lu %s\n",
			    region->info.region_id, page_index,
			    is_write ? "WRITE" : "READ");

	/*
	 * Degraded mode (minority partition): serve read faults from the
	 * local cache only; reject write faults so divergent copies of
	 * shared pages cannot be created while quorum is lost.
	 */
	if (is_write && uck_quorum_is_degraded()) {
		pr_warn_ratelimited("uck: write fault rejected — "
				    "cluster degraded\n");
		atomic_long_inc(&uck_state.err_page_fault);
		return VM_FAULT_SIGBUS;
	}

	start_ns = ktime_get_ns();

	mutex_lock(&region->lock);

	/* Look up page in our local cache */
	entry = uck_page_lookup(region, page_index);

	/* If another thread is currently fetching/transitioning, wait cleanly */
	if (entry && uck_page_get_state(entry) == UCK_PAGE_IN_TRANSIT) {
		int wret;

		mutex_unlock(&region->lock);
		wret = uck_wait_in_transit(entry);
		mutex_lock(&region->lock);

		/*
		 * The waiter timed out, was interrupted, or the module is
		 * unloading. Do not fall through and serve a page that may
		 * still be in flight: NOPAGE makes the fault retryable (the
		 * page map is re-faulted), and a genuine signal gets SIGBUS
		 * so the process is not spun on.
		 */
		if (wret) {
			pr_warn_ratelimited("uck: fault wait on page %lu "
					    "%s (region %llu)\n",
					    page_index,
					    wret == -ETIMEDOUT ? "timed out" :
							      "interrupted",
					    region->info.region_id);
			atomic_long_inc(&uck_state.err_page_fault);
			mutex_unlock(&region->lock);
			return (wret == -ETIMEDOUT) ? VM_FAULT_NOPAGE :
						      VM_FAULT_SIGBUS;
		}

		if (entry->page &&
		    uck_page_get_state(entry) != UCK_PAGE_INVALID) {
			if (is_write &&
			    uck_page_get_state(entry) == UCK_PAGE_SHARED) {
				atomic_set(&entry->state, UCK_PAGE_IN_TRANSIT);
				atomic_long_inc(&uck_state.pages_transit);
				mutex_unlock(&region->lock);
				uck_invalidate_remote_copies(region,
							     page_index);
				mutex_lock(&region->lock);
				atomic_long_dec(&uck_state.pages_transit);
				if (!entry->page) {
					wake_up_all(&entry->waitq);
					mutex_unlock(&region->lock);
					return VM_FAULT_NOPAGE;
				}
				atomic_long_dec(&uck_state.pages_shared);
				atomic_set(&entry->state, UCK_PAGE_EXCLUSIVE);
				atomic_long_inc(&uck_state.pages_exclusive);
				entry->owner_node =
					uck_state.local_node.node_id;
				entry->write_mapped = true;
				wake_up_all(&entry->waitq);
			}
			page = entry->page;
			get_page(page);
			mutex_unlock(&region->lock);
			vmf->page = page;
			return 0;
		}
		mutex_unlock(&region->lock);
		return VM_FAULT_SIGBUS;
	}

	if (entry && entry->page &&
	    uck_page_get_state(entry) != UCK_PAGE_INVALID) {
		if (is_write && uck_page_get_state(entry) == UCK_PAGE_SHARED) {
			/*
			 * Write fault on a SHARED page: transition to
			 * EXCLUSIVE state. Release region->lock while sending
			 * synchronous invalidations to avoid distributed
			 * deadlocks.
			 */
			atomic_set(&entry->state, UCK_PAGE_IN_TRANSIT);
			atomic_long_inc(&uck_state.pages_transit);
			mutex_unlock(&region->lock);

			uck_invalidate_remote_copies(region, page_index);

			mutex_lock(&region->lock);
			atomic_long_dec(&uck_state.pages_transit);
			if (!entry->page) {
				atomic_set(&entry->state, UCK_PAGE_INVALID);
				wake_up_all(&entry->waitq);
				mutex_unlock(&region->lock);
				return VM_FAULT_NOPAGE;
			}
			atomic_long_dec(&uck_state.pages_shared);
			atomic_set(&entry->state, UCK_PAGE_EXCLUSIVE);
			atomic_long_inc(&uck_state.pages_exclusive);
			entry->owner_node = uck_state.local_node.node_id;
			entry->write_mapped = true;

			page = entry->page;
			get_page(page);
			wake_up_all(&entry->waitq);
			mutex_unlock(&region->lock);
			vmf->page = page;
			return 0;
		}

		/* Read fault or already exclusive — serve from cache */
		page = entry->page;
		get_page(page);
		mutex_unlock(&region->lock);
		vmf->page = page;
		return 0;
	}

	/* Page not present locally - need to fetch from owner */
	if (!entry) {
		entry = uck_page_alloc_entry(region, page_index);
		if (!entry) {
			mutex_unlock(&region->lock);
			return VM_FAULT_OOM;
		}
	}

	/* Check memory overcommit limits */
	if (!uck_memctl_can_alloc(1)) {
		atomic_long_inc(&uck_state.err_page_fault);
		wake_up_all(&entry->waitq);
		mutex_unlock(&region->lock);
		return VM_FAULT_SIGBUS;
	}

	/* Allocate a NUMA-local page */
	page = alloc_pages_node(numa_node_id(), GFP_KERNEL | __GFP_ZERO, 0);
	if (!page) {
		wake_up_all(&entry->waitq);
		mutex_unlock(&region->lock);
		return VM_FAULT_OOM;
	}

	/* Mark page as in-transit before releasing lock */
	atomic_set(&entry->state, UCK_PAGE_IN_TRANSIT);
	atomic_long_inc(&uck_state.pages_transit);

	mutex_unlock(&region->lock);

	/*
	 * Try batch prefetch first, fall back to single page.
	 *
	 * uck_net_fetch_pages_batch() is the preferred path but only
	 * succeeds on a full round trip; anything short of that (error, or
	 * a partial fill) falls through to the single-page fetch, which has
	 * its own 3-attempt retry with 100/200/400 ms backoff. See
	 * uck_net_fetch_pages_batch() for why the batch is retried there.
	 */
	if (uck_rdma_available()) {
		kaddr = kmap(page);
		ret = uck_rdma_fetch_page(region, page_index, kaddr);
		kunmap(page);
	} else {
		pgoff_t prefetch[UCK_BATCH_MAX_PAGES];
		int nr_prefetch;

		mutex_lock(&region->lock);
		nr_prefetch = uck_build_prefetch_list(region, page_index,
						      prefetch,
						      UCK_BATCH_MAX_PAGES);
		mutex_unlock(&region->lock);

		if (nr_prefetch > 1) {
			ret = uck_net_fetch_pages_batch(region, prefetch,
							nr_prefetch);
			if (ret > 0) {
				if (is_write)
					uck_invalidate_remote_copies(
						region, page_index);

				mutex_lock(&region->lock);
				entry = uck_page_lookup(region, page_index);
				if (entry && entry->page) {
					__free_page(page);
					page = entry->page;
					get_page(page);
					if (is_write &&
					    uck_page_get_state(entry) ==
						    UCK_PAGE_SHARED) {
						atomic_long_dec(
							&uck_state.pages_shared);
						atomic_set(&entry->state,
							   UCK_PAGE_EXCLUSIVE);
						atomic_long_inc(
							&uck_state.pages_exclusive);
						entry->owner_node =
							uck_state.local_node.node_id;
						entry->write_mapped = true;
					}
					wake_up_all(&entry->waitq);
					mutex_unlock(&region->lock);
					{
						u64 elapsed_us = div_u64(
							ktime_get_ns() - start_ns,
							1000);
						unsigned long thresh = 16;
						int bucket = 0;
						while (bucket < 7 &&
						       elapsed_us >= thresh) {
							thresh <<= 1;
							bucket++;
						}
						atomic_long_inc(
							&uck_state.latency_hist[bucket]);
					}
					uck_subsys_notify_all(
						UCK_EVENT_PAGE_FAULT, region);
					vmf->page = page;
					return 0;
				}
				if (entry &&
				    uck_page_get_state(entry) != UCK_PAGE_IN_TRANSIT) {
					atomic_set(&entry->state, UCK_PAGE_IN_TRANSIT);
					atomic_long_inc(&uck_state.pages_transit);
				}
				mutex_unlock(&region->lock);
			}
		}

		/* Fallback: single page fetch */
		kaddr = kmap(page);
		ret = uck_net_fetch_page(region, page_index, kaddr);
		kunmap(page);
	}

	if (ret < 0) {
		pr_err("uck: fetch page %lu from owner failed: %d\n",
		       page_index, ret);
		atomic_long_inc(&uck_state.err_page_fetch);
		atomic_long_inc(&uck_state.err_page_fault);

		mutex_lock(&region->lock);
		atomic_long_dec(&uck_state.pages_transit);
		atomic_set(&entry->state, UCK_PAGE_INVALID);
		wake_up_all(&entry->waitq);
		mutex_unlock(&region->lock);

		__free_page(page);
		return VM_FAULT_SIGBUS;
	}

	if (is_write)
		uck_invalidate_remote_copies(region, page_index);

	SetPageUptodate(page);

	/* Record latency histogram bucket */
	{
		u64 elapsed_us = div_u64(ktime_get_ns() - start_ns, 1000);
		unsigned long thresh = 16;
		int bucket = 0;

		while (bucket < 7 && elapsed_us >= thresh) {
			thresh <<= 1;
			bucket++;
		}
		atomic_long_inc(&uck_state.latency_hist[bucket]);
	}

	mutex_lock(&region->lock);
	atomic_long_dec(&uck_state.pages_transit);
	entry->page = page;
	if (is_write) {
		atomic_set(&entry->state, UCK_PAGE_EXCLUSIVE);
		atomic_long_inc(&uck_state.pages_exclusive);
		entry->owner_node = uck_state.local_node.node_id;
		entry->write_mapped = true;
	} else {
		atomic_set(&entry->state, UCK_PAGE_SHARED);
		atomic_long_inc(&uck_state.pages_shared);
		entry->write_mapped = false;
	}
	atomic_long_inc(&uck_state.total_pages);
	get_page(page);
	uck_memctl_account_alloc(1);
	wake_up_all(&entry->waitq);
	mutex_unlock(&region->lock);

	uck_subsys_notify_all(UCK_EVENT_PAGE_FAULT, region);
	vmf->page = page;
	return 0;
}

/*
 * Invalidate remote copies of a page before allowing a local write.
 * Sends UCK_MSG_INVALIDATE synchronously to all alive peers.
 */
static void uck_invalidate_remote_copies(struct uck_region *region,
					  pgoff_t page_index)
{
	struct uck_msg_hdr inv;
	int i;

	memset(&inv, 0, sizeof(inv));
	inv.type = UCK_MSG_INVALIDATE;
	inv.src_node = uck_state.local_node.node_id;
	inv.region_id = region->info.region_id;
	inv.page_offset = (u64)page_index << PAGE_SHIFT;
	inv.epoch = uck_state.cluster_epoch;

	for (i = 0; i < uck_state.num_nodes; i++) {
		struct uck_remote_node *node = &uck_state.nodes[i];
		if (!node->alive)
			continue;
		uck_net_invalidate_on_node(node->info.node_id, &inv);
	}
}

static vm_fault_t uck_page_mkwrite(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;
	struct uck_region *region = vma->vm_private_data;
	unsigned long offset;
	pgoff_t page_index;
	struct uck_page_entry *entry;
	bool need_inval = false;

	if (!region)
		return VM_FAULT_SIGBUS;

	offset = vmf->address - vma->vm_start;
	page_index = offset >> PAGE_SHIFT;

	pr_info_ratelimited("uck: page_mkwrite region %llu page %lu\n",
			    region->info.region_id, page_index);

	if (uck_quorum_is_degraded()) {
		atomic_long_inc(&uck_state.err_page_fault);
		return VM_FAULT_SIGBUS;
	}

	mutex_lock(&region->lock);
	entry = uck_page_lookup(region, page_index);
	if (!entry || !entry->page || entry->page != vmf->page ||
	    uck_page_get_state(entry) == UCK_PAGE_INVALID) {
		mutex_unlock(&region->lock);
		return VM_FAULT_NOPAGE;
	}
	if (uck_page_get_state(entry) == UCK_PAGE_SHARED) {
		atomic_set(&entry->state, UCK_PAGE_IN_TRANSIT);
		atomic_long_inc(&uck_state.pages_transit);
		need_inval = true;
	}
	mutex_unlock(&region->lock);

	if (need_inval) {
		uck_invalidate_remote_copies(region, page_index);

		mutex_lock(&region->lock);
		atomic_long_dec(&uck_state.pages_transit);
		entry = uck_page_lookup(region, page_index);
		if (!entry || !entry->page || entry->page != vmf->page) {
			if (entry)
				wake_up_all(&entry->waitq);
			mutex_unlock(&region->lock);
			return VM_FAULT_NOPAGE;
		}
		atomic_long_dec(&uck_state.pages_shared);
		atomic_set(&entry->state, UCK_PAGE_EXCLUSIVE);
		atomic_long_inc(&uck_state.pages_exclusive);
		entry->owner_node = uck_state.local_node.node_id;
		entry->write_mapped = true;
		wake_up_all(&entry->waitq);
		mutex_unlock(&region->lock);
	}

	lock_page(vmf->page);
	return VM_FAULT_LOCKED;
}

static const struct vm_operations_struct uck_vm_ops = {
	.fault = uck_fault,
	.page_mkwrite = uck_page_mkwrite,
};

/* ---- File operations ---- */

static int uck_open(struct inode *inode, struct file *filp)
{
	return 0;
}

static int uck_release(struct inode *inode, struct file *filp)
{
	uck_execd_release(filp);
	return 0;
}

static int uck_mmap(struct file *filp, struct vm_area_struct *vma)
{
	struct uck_region *region;
	u64 region_id;
	unsigned long size;

	/*
	 * vm_pgoff encodes the region_id.
	 * The user does: mmap(NULL, size, ..., fd, region_id * PAGE_SIZE)
	 */
	region_id = vma->vm_pgoff;

	mutex_lock(&uck_state.lock);
	region = uck_find_region(region_id);
	mutex_unlock(&uck_state.lock);

	if (!region) {
		pr_err("uck: mmap: region %llu not found\n", region_id);
		return -EINVAL;
	}

	size = vma->vm_end - vma->vm_start;
	if (size > region->info.size) {
		pr_err("uck: mmap: requested %lu but region is %llu\n",
		       size, region->info.size);
		return -EINVAL;
	}

	if (!uck_region_check_access(region, (vma->vm_flags & VM_WRITE) != 0)) {
		uck_audit_log("acl", "region %llu access denied for uid=%u",
			      region_id, __kuid_val(current_uid()));
		return -EACCES;
	}

	/* Don't pre-populate - let faults handle it */
	uck_vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP | VM_DONTCOPY | VM_IO);
	vma->vm_ops = &uck_vm_ops;
	vma->vm_private_data = region;

	mutex_lock(&region->lock);
	region->mapping = file_inode(filp)->i_mapping;
	region->mmap_pgoff = vma->vm_pgoff;
	mutex_unlock(&region->lock);

	pr_info("uck: mmap region %llu, size %lu\n", region_id, size);
	return 0;
}

static long uck_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	int ret = 0;

	if (!uck_ratelimit_check_ioctl()) {
		pr_warn_ratelimited("uck: ioctl rate limit exceeded\n");
		return -EBUSY;
	}

	/*
	 * Quorum-degraded (minority partition) mode: allow read-only
	 * operations only. Write-type operations that mutate cluster or
	 * region state are fenced until quorum is restored, preventing
	 * split-brain divergence.
	 */
	switch (cmd) {
	case UCK_IOC_CREATE_REGION:
	case UCK_IOC_JOIN_REGION:
	case UCK_IOC_MIGRATE_PROC:
	case UCK_IOC_REMOTE_EXEC:
	case UCK_IOC_ENABLE_SMP:
	case UCK_IOC_FUTEX:
	case UCK_IOC_NODE_LEAVE:
	case UCK_IOC_SET_REGION_ACL:
		if (uck_quorum_is_degraded()) {
			pr_warn_ratelimited("uck: ioctl cmd %u rejected — "
					    "cluster degraded (no quorum)\n", cmd);
			uck_audit_log("quorum",
				      "ioctl cmd %u rejected in degraded mode",
				      cmd);
			return -EACCES;
		}
		break;
	default:
		break;
	}

	switch (cmd) {
	case UCK_IOC_SET_NODE:
	case UCK_IOC_ADD_NODE:
	case UCK_IOC_NODE_LEAVE:
	case UCK_IOC_FORCE_NODE_STATE:
	case UCK_IOC_NODE_DRAIN:
	case UCK_IOC_EXECD_POLL:
		if (!capable(CAP_SYS_ADMIN)) {
			atomic_long_inc(&uck_state.err_auth);
			uck_audit_log("auth",
				      "unprivileged admin ioctl cmd %u denied (uid=%u)",
				      cmd, __kuid_val(current_uid()));
			return -EPERM;
		}
		break;
	default:
		break;
	}

	switch (cmd) {
	case UCK_IOC_SET_NODE: {
		struct uck_node_info info;
		if (copy_from_user(&info, (void __user *)arg, sizeof(info)))
			return -EFAULT;
		mutex_lock(&uck_state.lock);
		uck_state.local_node = info;
		uck_state.initialized = true;
		mutex_unlock(&uck_state.lock);
		pr_info("uck: local node set to id=%u ip=0x%08x port=%u\n",
			info.node_id, info.ip_addr, info.port);
		/* Start the network listener */
		ret = uck_net_start_listener(info.port);
		if (ret == 0) {
			/* Start heartbeat and load balancer after listener */
			if (uck_subsys_enabled("heartbeat"))
				uck_heartbeat_init();
			if (uck_subsys_enabled("loadbal"))
				uck_loadbal_init();
		}
		break;
	}

	case UCK_IOC_ADD_NODE: {
		struct uck_node_info info;
		if (copy_from_user(&info, (void __user *)arg, sizeof(info)))
			return -EFAULT;
		mutex_lock(&uck_state.lock);
		ret = uck_add_remote_node(&info);
		mutex_unlock(&uck_state.lock);
		if (ret == 0)
			pr_info("uck: added remote node id=%u ip=0x%08x\n",
				info.node_id, info.ip_addr);
		break;
	}

	case UCK_IOC_CREATE_REGION: {
		struct uck_region_info rinfo;
		if (copy_from_user(&rinfo, (void __user *)arg, sizeof(rinfo)))
			return -EFAULT;
		if (rinfo.size == 0 || (rinfo.size & ~PAGE_MASK))
			return -EINVAL;
		mutex_lock(&uck_state.lock);
		ret = uck_create_region(&rinfo);
		mutex_unlock(&uck_state.lock);
		if (ret == 0)
			pr_info("uck: created region %llu, size %llu, owner %u\n",
				rinfo.region_id, rinfo.size, rinfo.owner_node);
		break;
	}

	case UCK_IOC_JOIN_REGION: {
		struct uck_region_info rinfo;
		if (copy_from_user(&rinfo, (void __user *)arg, sizeof(rinfo)))
			return -EFAULT;
		/* Same size validation as CREATE_REGION: a zero or
		 * unaligned size desynchronises the fault path from
		 * the page-index bounds used elsewhere. */
		if (rinfo.size == 0 || (rinfo.size & ~PAGE_MASK))
			return -EINVAL;
		mutex_lock(&uck_state.lock);
		ret = uck_join_region(&rinfo);
		mutex_unlock(&uck_state.lock);
		if (ret == 0)
			pr_info("uck: joined region %llu\n", rinfo.region_id);
		break;
	}

	case UCK_IOC_MIGRATE_PROC: {
		struct uck_migrate_req mreq;
		if (copy_from_user(&mreq, (void __user *)arg, sizeof(mreq)))
			return -EFAULT;
		ret = uck_migrate_process(mreq.pid, mreq.dest_node);
		break;
	}

	case UCK_IOC_GET_CLUSTER: {
		struct uck_cluster_info cinfo;
		uck_get_cluster_info(&cinfo);
		if (copy_to_user((void __user *)arg, &cinfo, sizeof(cinfo)))
			return -EFAULT;
		break;
	}

	case UCK_IOC_REMOTE_EXEC: {
		struct uck_remote_exec_req ereq;
		if (copy_from_user(&ereq, (void __user *)arg, sizeof(ereq)))
			return -EFAULT;
		ereq.command[sizeof(ereq.command) - 1] = '\0';
		ereq.workdir[sizeof(ereq.workdir) - 1] = '\0';
		ret = uck_submit_remote_exec(&ereq);
		if (ret == 0) {
			/* Copy back with job_id in dest_node field */
			if (copy_to_user((void __user *)arg, &ereq,
					 sizeof(ereq)))
				return -EFAULT;
		}
		break;
	}

	case UCK_IOC_GET_JOBS: {
		struct uck_job_query *jquery;
		jquery = kzalloc(sizeof(*jquery), GFP_KERNEL);
		if (!jquery)
			return -ENOMEM;
		if (copy_from_user(jquery, (void __user *)arg,
				   sizeof(*jquery))) {
			kfree(jquery);
			return -EFAULT;
		}
		uck_query_jobs(jquery);
		if (copy_to_user((void __user *)arg, jquery,
				 sizeof(*jquery))) {
			kfree(jquery);
			return -EFAULT;
		}
		kfree(jquery);
		break;
	}

	case UCK_IOC_ENABLE_SMP: {
		struct uck_smp_req sreq;
		if (copy_from_user(&sreq, (void __user *)arg, sizeof(sreq)))
			return -EFAULT;
		if (sreq.pid == 0)
			sreq.pid = current->pid;
		ret = uck_hyper_register_pid(sreq.pid);
		break;
	}

	case UCK_IOC_FUTEX: {
		struct uck_futex_req freq;
		if (copy_from_user(&freq, (void __user *)arg, sizeof(freq)))
			return -EFAULT;
		ret = uck_futex_op(&freq);
		break;
	}

	case UCK_IOC_NODE_LEAVE:
		ret = uck_node_leave_graceful();
		break;

	case UCK_IOC_GET_CGROUP: {
		struct uck_cgroup_stats cstats;
		uck_cgroup_update_local();
		cstats = uck_state.local_cgroup_stats;
		if (copy_to_user((void __user *)arg, &cstats, sizeof(cstats)))
			return -EFAULT;
		break;
	}

	case UCK_IOC_SET_REGION_ACL: {
		struct uck_region_acl acl;
		struct uck_region *region;

		if (copy_from_user(&acl, (void __user *)arg, sizeof(acl)))
			return -EFAULT;
		mutex_lock(&uck_state.lock);
		region = uck_find_region(acl.region_id);
		if (!region) {
			mutex_unlock(&uck_state.lock);
			return -ENOENT;
		}
		if (__kuid_val(current_uid()) != 0 &&
		    __kuid_val(current_uid()) != region->acl.owner_uid) {
			mutex_unlock(&uck_state.lock);
			return -EACCES;
		}
		mutex_lock(&region->lock);
		region->acl = acl;
		mutex_unlock(&region->lock);
		mutex_unlock(&uck_state.lock);
		uck_audit_log("acl", "updated region %llu ACL mode=0%o",
			      acl.region_id, acl.mode);
		break;
	}

	case UCK_IOC_GET_STATUS: {
		struct uck_node_info info;
		mutex_lock(&uck_state.lock);
		info = uck_state.local_node;
		if (uck_quorum_is_degraded())
			info.flags |= UCK_NODE_FLAG_SUSPECT;
		else if (uck_state.initialized)
			info.flags |= UCK_NODE_FLAG_ALIVE;
		mutex_unlock(&uck_state.lock);
		if (copy_to_user((void __user *)arg, &info, sizeof(info)))
			return -EFAULT;
		break;
	}

	case UCK_IOC_FORCE_NODE_STATE: {
		struct uck_node_info info;
		if (copy_from_user(&info, (void __user *)arg, sizeof(info)))
			return -EFAULT;
		ret = uck_force_node_state(&info);
		break;
	}

	case UCK_IOC_NODE_DRAIN: {
		struct uck_node_info info;
		if (copy_from_user(&info, (void __user *)arg, sizeof(info)))
			return -EFAULT;
		ret = uck_drain_node(info.node_id);
		break;
	}

	case UCK_IOC_EXECD_POLL: {
		struct uck_execd_req ereq;

		if (copy_from_user(&ereq, (void __user *)arg, sizeof(ereq)))
			return -EFAULT;
		ereq.command[sizeof(ereq.command) - 1] = '\0';
		ereq.workdir[sizeof(ereq.workdir) - 1] = '\0';
		ret = uck_execd_poll(&ereq, filp);
		if (ret == 0) {
			if (copy_to_user((void __user *)arg, &ereq,
					 sizeof(ereq)))
				return -EFAULT;
		}
		break;
	}

	default:
		ret = -ENOTTY;
	}

	return ret;
}

static const struct file_operations uck_fops = {
	.owner          = THIS_MODULE,
	.open           = uck_open,
	.release        = uck_release,
	.mmap           = uck_mmap,
	.unlocked_ioctl = uck_ioctl,
};

/* ---- Module init/exit ---- */

static int __init uck_init(void)
{
	int ret;

	pr_info("uck: Unified Compute Kernel module loading\n");

	memset(&uck_state, 0, sizeof(uck_state));
	mutex_init(&uck_state.lock);
	uck_state.last_prefetch_window = UCK_PREFETCH_WINDOW;

	/* Allocate char device number */
	ret = alloc_chrdev_region(&uck_devno, 0, 1, UCK_DEVICE_NAME);
	if (ret < 0) {
		pr_err("uck: failed to alloc chrdev region\n");
		return ret;
	}

	/* Init and add cdev */
	cdev_init(&uck_cdev, &uck_fops);
	uck_cdev.owner = THIS_MODULE;
	ret = cdev_add(&uck_cdev, uck_devno, 1);
	if (ret < 0) {
		pr_err("uck: failed to add cdev\n");
		goto err_cdev;
	}

	/* Create device class and device node */
	uck_class = uck_class_create(UCK_DEVICE_NAME);
	if (IS_ERR(uck_class)) {
		ret = PTR_ERR(uck_class);
		pr_err("uck: failed to create class\n");
		goto err_device;
	}
	uck_class->devnode = uck_devnode;

	uck_device = device_create(uck_class, NULL, uck_devno, NULL,
				   UCK_DEVICE_NAME);
	if (IS_ERR(uck_device)) {
		ret = PTR_ERR(uck_device);
		pr_err("uck: failed to create device\n");
		goto err_device;
	}

	pr_info("uck: module loaded, /dev/%s created (major %d)\n",
		UCK_DEVICE_NAME, MAJOR(uck_devno));

	/*
	 * Select the in-kernel transport encryption provider. The provider
	 * pointer is only dereferenced when encrypt_traffic is set, so a
	 * failed selection does not break the default (plain TCP) path; warn
	 * and keep the default provider.
	 */
	ret = uck_crypto_set_provider(encrypt_provider);
	if (ret < 0) {
		pr_err("uck: crypto provider '%s' unavailable (%d); "
		       "using default\n", encrypt_provider, ret);
	}

	if (encrypt_traffic)
		pr_info("uck: transport encryption ENABLED\n");
	else
		pr_info("uck: transport encryption disabled (plain TCP)\n");

	/* Detect CPU features via HAL and sync module params */
	uck_state.local_cpu_features = (u64)uck_arch_detect_features();
	uck_state.tls_enabled = uck_tls_enabled;
	pr_info("uck: HAL arch=%s cpu_features=0x%llx\n",
		uck_arch_name(), uck_state.local_cpu_features);

	/* Initialize subsystem registry */
	uck_subsys_init();
	uck_subsys_register(&uck_subsys_core);
	if (uck_subsys_enabled("heartbeat"))
		uck_subsys_register(&uck_subsys_heartbeat);

	/*
	 * Create /proc/uck and the RPC workqueue.
	 *
	 * uck_sysinfo_init()'s result used to be discarded, so a failed
	 * proc_mkdir("uck") left uck_state.proc_dir NULL and every later
	 * proc_create() in the subsystems silently skipped — /proc/uck just
	 * vanished with no error anywhere. It is fatal now: the audit ring,
	 * cgroup table, futex table and job list are all only reachable
	 * through that directory.
	 */
	ret = uck_net_init();
	if (ret < 0)
		goto err_net;
	ret = uck_sysinfo_init();
	if (ret < 0) {
		pr_err("uck: failed to create /proc/uck (%d)\n", ret);
		goto err_sysinfo;
	}

	/* Security hardening subsystems (always active for core safety) */
	uck_audit_init();
	uck_ratelimit_init();
	uck_quorum_init();
	if (uck_subsys_enabled("quorum"))
		uck_subsys_register(&uck_subsys_quorum);
	uck_memctl_init();
	if (uck_subsys_enabled("memctl"))
		uck_subsys_register(&uck_subsys_memctl);

	/* Initialize RDMA transport (falls back to TCP if unavailable) */
	uck_rdma_init();

	/* Initialize optional execution, SMP, futex, cgroup subsystems */
	if (uck_subsys_enabled("exec")) {
		uck_exec_init();
		uck_subsys_register(&uck_subsys_exec);
	} else {
		mutex_init(&uck_state.jobs_lock);
	}

	if (uck_subsys_enabled("hyper")) {
		ret = uck_hyper_init();
		if (ret < 0)
			pr_warn("uck: hypervisor init failed: %d (non-fatal)\n",
				ret);
		else
			uck_subsys_register(&uck_subsys_hyper);
	}

	if (uck_subsys_enabled("futex")) {
		uck_futex_init();
		uck_subsys_register(&uck_subsys_futex);
	}

	if (uck_subsys_enabled("cgroup")) {
		uck_cgroup_init();
		uck_subsys_register(&uck_subsys_cgroup);
	}

	if (uck_subsys_enabled("loadbal"))
		uck_subsys_register(&uck_subsys_loadbal);

	return 0;

/*
 * Unwind what the init path set up, in reverse order.  The labels run
 * newest-first: err_sysinfo undoes uck_net_init()/uck_sysinfo_init(),
 * err_net undoes device_create(), err_device undoes class_create(), and
 * err_cdev undoes cdev_add() + alloc_chrdev_region().
 *
 * The cdev and its chardev region go last here, because a partially-
 * initialised module that still exposes /dev/uck would let a concurrent
 * open reach uck_state internals that were never built.
 * uck_subsys_exit() is deliberately not called on this path — only some
 * subsystems are registered at this point and uck_exit() owns the full
 * teardown.
 */
err_sysinfo:
	uck_sysinfo_exit();
	uck_net_exit();
err_net:
	device_destroy(uck_class, uck_devno);
err_device:
	class_destroy(uck_class);
err_cdev:
	cdev_del(&uck_cdev);
	unregister_chrdev_region(uck_devno, 1);
	return ret;
}

static void __exit uck_exit(void)
{
	uck_state.shutting_down = true;
	uck_subsys_notify_all(UCK_EVENT_SHUTDOWN, NULL);

	/* Graceful departure with process migration if peers are active */
	if (uck_state.initialized && uck_state.num_nodes > 0)
		uck_node_leave_graceful();

	uck_memctl_exit();
	uck_quorum_exit();
	uck_ratelimit_exit();
	uck_audit_exit();
	uck_rdma_exit();
	uck_cgroup_exit();
	uck_futex_exit();
	uck_exec_exit();
	uck_hyper_stop();
	uck_loadbal_stop();
	uck_heartbeat_stop();
	uck_net_stop();

	/*
	 * Stop accepting ioctls/mmaps before the internals they touch go
	 * away. cdev_del() only stops *new* opens; a file already open still
	 * points at uck_fops, and uck_fops.owner = THIS_MODULE keeps the
	 * module refcount up until every fd closes — which is why the module
	 * can be mid-teardown while an ioctl is in flight. Draining the cdev
	 * first makes that window explicit, and with uck_fops.unlocked_ioctl
	 * gone the only entry points left are the mmap'd fault handlers,
	 * which bail out on uck_state.shutting_down.
	 */
	cdev_del(&uck_cdev);

	uck_cleanup_regions();
	uck_net_exit();
	uck_sysinfo_exit();
	uck_subsys_exit();

	device_destroy(uck_class, uck_devno);
	class_destroy(uck_class);
	unregister_chrdev_region(uck_devno, 1);

	pr_info("uck: module unloaded\n");
}

module_init(uck_init);
module_exit(uck_exit);
