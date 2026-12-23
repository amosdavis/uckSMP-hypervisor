// SPDX-License-Identifier: GPL-2.0
/*
 * uck_batch.c - Batch page transfer (multiple pages per TCP round trip)
 *
 * Instead of one page per request/response, we send up to
 * UCK_BATCH_MAX_PAGES in a single TCP exchange. On fault,
 * we prefetch UCK_PREFETCH_WINDOW adjacent pages as well.
 */

#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/topology.h>

#include "uck_internal.h"

/*
 * Fetch multiple pages from a remote node in one round trip.
 * Allocates pages, fetches data, inserts into region cache.
 * Returns number of pages successfully fetched, or negative on error.
 */
int uck_net_fetch_pages_batch(struct uck_region *region,
			      pgoff_t *indices, int nr_pages)
{
	struct uck_remote_node *owner = NULL;
	struct uck_page_entry *first_entry;
	struct uck_msg_hdr hdr;
	struct uck_batch_page_req req;
	struct uck_batch_page_resp resp;
	struct page **pages;
	u32 owner_node;
	int i, ret, got_pages = 0, fetched = 0;

	if (nr_pages <= 0 || nr_pages > UCK_BATCH_MAX_PAGES)
		return -EINVAL;

	mutex_lock(&region->lock);
	first_entry = uck_page_lookup(region, indices[0]);
	owner_node = (first_entry && first_entry->owner_node) ?
		     first_entry->owner_node : region->info.owner_node;
	mutex_unlock(&region->lock);

	if (owner_node == uck_state.local_node.node_id)
		return -ENOENT;

	/* Find the owning node */
	for (i = 0; i < uck_state.num_nodes; i++) {
		if (uck_state.nodes[i].info.node_id == owner_node) {
			owner = &uck_state.nodes[i];
			break;
		}
	}

	if (!owner)
		return -ENOENT;

	if (!owner->alive && owner->missed_heartbeats >= 3)
		return -EHOSTDOWN;

	pages = kcalloc(nr_pages, sizeof(struct page *), GFP_KERNEL);
	if (!pages)
		return -ENOMEM;

	/* Build batch request */
	memset(&req, 0, sizeof(req));
	req.region_id = region->info.region_id;
	req.nr_pages = nr_pages;
	for (i = 0; i < nr_pages; i++)
		req.offsets[i] = (u64)indices[i] << PAGE_SHIFT;

	memset(&hdr, 0, sizeof(hdr));
	hdr.type = UCK_MSG_BATCH_PAGE_REQ;
	hdr.src_node = uck_state.local_node.node_id;
	hdr.region_id = region->info.region_id;
	hdr.payload_len = sizeof(req);
	hdr.epoch = uck_state.cluster_epoch;

	mutex_lock(&owner->sock_lock);

	if (!owner->connected || !owner->sock) {
		owner->connected = false;
		if (owner->sock) {
			sock_release(owner->sock);
			owner->sock = NULL;
		}
		ret = uck_net_connect_node(owner);
		if (ret < 0)
			goto out_unlock;
	}

	ret = uck_net_send_msg(owner->sock, &hdr, &req, sizeof(req));
	if (ret < 0) {
		owner->connected = false;
		if (owner->sock) {
			sock_release(owner->sock);
			owner->sock = NULL;
		}
		goto out_unlock;
	}

	/* Receive batch response header */
	ret = uck_sock_recv(owner->sock, &resp, sizeof(resp));
	if (ret < 0) {
		owner->connected = false;
		if (owner->sock) {
			sock_release(owner->sock);
			owner->sock = NULL;
		}
		goto out_unlock;
	}

	if (resp.flags != 0 || resp.nr_pages == 0 ||
	    resp.nr_pages > (u32)nr_pages) {
		ret = -EIO;
		goto out_unlock;
	}

	/* Receive page data before taking region->lock to respect lock order */
	for (i = 0; i < (int)resp.nr_pages; i++) {
		struct page *page;
		void *kaddr;

		page = alloc_pages_node(numa_node_id(),
					GFP_KERNEL | __GFP_ZERO, 0);
		if (!page)
			break;

		kaddr = kmap(page);
		ret = uck_sock_recv(owner->sock, kaddr, PAGE_SIZE);
		kunmap(page);

		if (ret < 0) {
			owner->connected = false;
			if (owner->sock) {
				sock_release(owner->sock);
				owner->sock = NULL;
			}
			__free_page(page);
			break;
		}

		SetPageUptodate(page);
		pages[got_pages++] = page;
	}

	mutex_unlock(&owner->sock_lock);

	/* Now insert fetched pages into the region cache under region->lock */
	mutex_lock(&region->lock);
	for (i = 0; i < got_pages; i++) {
		struct uck_page_entry *entry;
		pgoff_t idx = indices[i];

		entry = uck_page_lookup(region, idx);
		if (!entry)
			entry = uck_page_alloc_entry(region, idx);
		if (!entry) {
			__free_page(pages[i]);
			continue;
		}

		if (!entry->page && !uck_memctl_can_alloc(1)) {
			__free_page(pages[i]);
			continue;
		}

		{
			enum uck_page_state old_st =
				(enum uck_page_state)atomic_xchg(
					&entry->state, UCK_PAGE_SHARED);
			bool new_page = (entry->page == NULL);

			if (old_st == UCK_PAGE_IN_TRANSIT)
				atomic_long_dec(&uck_state.pages_transit);
			else if (old_st == UCK_PAGE_EXCLUSIVE)
				atomic_long_dec(&uck_state.pages_exclusive);

			if (old_st != UCK_PAGE_SHARED)
				atomic_long_inc(&uck_state.pages_shared);

			if (entry->page)
				put_page(entry->page);
			else {
				atomic_long_inc(&uck_state.total_pages);
				uck_memctl_account_alloc(1);
			}
			(void)new_page;
		}

		entry->page = pages[i];
		entry->owner_node = owner_node;
		entry->write_mapped = false;
		wake_up_all(&entry->waitq);
		fetched++;
	}
	mutex_unlock(&region->lock);

	kfree(pages);
	return fetched;

out_unlock:
	mutex_unlock(&owner->sock_lock);
	kfree(pages);
	return ret;
}

/*
 * Handle incoming UCK_MSG_BATCH_PAGE_REQ on the server side.
 * Reads the batch request, sends back all requested pages.
 */
void uck_handle_batch_page_req(struct socket *client,
			       struct uck_msg_hdr *hdr)
{
	struct uck_batch_page_req req;
	struct uck_batch_page_resp resp;
	struct uck_region *region;
	int i, ret;
	char *zero_page;

	if (hdr->payload_len != sizeof(req))
		return;

	ret = uck_sock_recv(client, &req, sizeof(req));
	if (ret < 0)
		return;

	if (req.nr_pages == 0 || req.nr_pages > UCK_BATCH_MAX_PAGES)
		return;

	zero_page = kzalloc(PAGE_SIZE, GFP_KERNEL);
	if (!zero_page)
		return;

	mutex_lock(&uck_state.lock);
	region = uck_find_region(req.region_id);
	mutex_unlock(&uck_state.lock);

	memset(&resp, 0, sizeof(resp));
	resp.region_id = req.region_id;

	if (!region) {
		resp.flags = 1;
		resp.nr_pages = 0;
		uck_sock_send(client, &resp, sizeof(resp));
		kfree(zero_page);
		return;
	}

	resp.nr_pages = req.nr_pages;
	resp.flags = 0;
	uck_sock_send(client, &resp, sizeof(resp));

	/* Send each page */
	for (i = 0; i < (int)req.nr_pages; i++) {
		struct uck_page_entry *entry;
		struct page *page = NULL;
		struct address_space *mapping = NULL;
		pgoff_t mmap_pgoff = 0;
		pgoff_t idx = req.offsets[i] >> PAGE_SHIFT;
		bool downgrade = false;

		/* Wire-supplied offsets must be page-aligned and inside
		 * the region, exactly as in the single-page handlers:
		 * otherwise the unmap below feeds an unchecked
		 * mmap_pgoff + idx into a loff_t shift. */
		if (req.offsets[i] >= region->info.size ||
		    (req.offsets[i] & ~PAGE_MASK)) {
			uck_sock_send(client, zero_page, PAGE_SIZE);
			continue;
		}

		mutex_lock(&region->lock);
		entry = uck_page_lookup(region, idx);
		if (entry && entry->page) {
			page = entry->page;
			get_page(page);
			if (uck_page_get_state(entry) == UCK_PAGE_EXCLUSIVE) {
				atomic_long_dec(&uck_state.pages_exclusive);
				atomic_set(&entry->state, UCK_PAGE_SHARED);
				atomic_long_inc(&uck_state.pages_shared);
				entry->write_mapped = false;
				mapping = region->mapping;
				mmap_pgoff = region->mmap_pgoff;
				downgrade = true;
			}
		}
		mutex_unlock(&region->lock);

		if (downgrade && mapping)
			unmap_mapping_range(mapping,
					    ((loff_t)(mmap_pgoff + idx)) << PAGE_SHIFT,
					    PAGE_SIZE, 1);

		if (page) {
			void *kaddr = kmap(page);
			uck_sock_send(client, kaddr, PAGE_SIZE);
			kunmap(page);
			put_page(page);
		} else {
			uck_sock_send(client, zero_page, PAGE_SIZE);
		}
	}

	kfree(zero_page);
}

/*
 * Build a prefetch list: given a faulting page index, add adjacent
 * pages that are not yet in the cache (per-region adaptive state).
 */
int uck_build_prefetch_list(struct uck_region *region, pgoff_t fault_index,
			    pgoff_t *out_indices, int max_pages)
{
	struct uck_page_entry *fault_entry;
	u32 fault_owner;
	pgoff_t max_index;
	pgoff_t start;
	int count = 0;
	pgoff_t idx;
	int nr_prefetch;

	if (max_pages <= 0 || fault_index >=
			    (region->info.size >> PAGE_SHIFT))
		return 0;

	max_index = region->info.size >> PAGE_SHIFT;
	fault_entry = uck_page_lookup(region, fault_index);
	fault_owner = (fault_entry && fault_entry->owner_node) ?
		      fault_entry->owner_node : region->info.owner_node;

	/* Always include the faulting page first */
	out_indices[count++] = fault_index;

	/* Per-region adaptive prefetch pattern detection. Check the
	 * ULONG_MAX wrap bound before any addition on last_fault_index.
	 * (pgoff_t is unsigned long on all supported arches.) */
	if ((region->last_fault_index <= ULONG_MAX - (UCK_BATCH_MAX_PAGES + 1) &&
	     fault_index > region->last_fault_index &&
	     fault_index <= region->last_fault_index + UCK_BATCH_MAX_PAGES + 1 &&
	     uck_page_lookup(region, fault_index - 1) != NULL) ||
	    (region->last_fault_index < ULONG_MAX &&
	     fault_index == region->last_fault_index + 1)) {
		region->sequential_count++;
		if (region->sequential_count > 4 &&
		    region->prefetch_window < UCK_BATCH_MAX_PAGES) {
			int grown = region->prefetch_window ?
				    region->prefetch_window * 2 : 2;
			region->prefetch_window = min(grown,
						      UCK_BATCH_MAX_PAGES);
		}
	} else if (fault_index != region->last_fault_index) {
		region->sequential_count = 0;
		region->prefetch_window = region->prefetch_window / 2;
	}
	region->last_fault_index = fault_index;

	nr_prefetch = region->prefetch_window;
	WRITE_ONCE(uck_state.last_prefetch_window, nr_prefetch);
	if (nr_prefetch <= 0)
		return count;

	/* Add forward adjacent pages up to adaptive window */
	start = fault_index + 1;

	for (idx = start; idx < max_index && count < max_pages &&
	     (int)(idx - fault_index) <= nr_prefetch; idx++) {
		struct uck_page_entry *entry;

		entry = uck_page_lookup(region, idx);
		if (entry && uck_page_get_state(entry) != UCK_PAGE_INVALID)
			continue;
		if (entry && entry->owner_node &&
		    entry->owner_node != fault_owner)
			continue;

		out_indices[count++] = idx;
	}

	return count;
}
