// SPDX-License-Identifier: GPL-2.0
/*
 * Refcounting invariant for struct uck_page_entry
 * ------------------------------------------------
 * struct uck_page_entry used to be created with kref_init() and then
 * never refcounted at all: uck_page_entry_release() was __maybe_unused
 * and entries were freed only by uck_page_free_all() at teardown, so a
 * long-lived mmap could be handed an entry that the next teardown would
 * free from under it. The kref existed as decoration.
 *
 * The invariant now is:
 *
 *   1. The RB tree holds exactly one reference on every entry it
 *      contains, and uck_page_alloc_entry() hands that reference to its
 *      caller along with the entry. A caller that receives an entry back
 *      from alloc therefore owns a reference and must hand it back with
 *      uck_page_entry_put() when it is done.
 *
 *   2. Callers that already hold region->lock and found the entry via
 *      uck_page_lookup() use it without taking a reference: the tree can
 *      only drop an entry through uck_page_free_all(), which runs at
 *      teardown from uck_cleanup_regions() when nothing else is live.
 *      Every one of those call sites is exactly that, so none of them
 *      takes a borrowed reference.
 *
 *   3. The one caller that legitimately holds an entry across an unlock
 *      is uck_fault()'s UCK_PAGE_IN_TRANSIT wait, which drops
 *      region->lock and re-acquires it to finish. It stays on rule 2: it
 *      looks nothing up across the gap and always finishes under the
 *      lock, so only the entry pointer crosses it.
 *
 *   4. uck_page_mkwrite() is the only holder that outlives a lock region
 *      — it matches its entry against vmf->page. That is bounded by
 *      uck_mmap()'s VM_DONTCOPY (no fork can copy the mapping) plus the
 *      cdev's module refcount, so the entry cannot be freed while a page
 *      of it is still mapped.
 *
 * With those rules, uck_page_free_all() and uck_cleanup_regions() both
 * run when uck_state.shutting_down has already made every fault bail
 * out, so nothing can free an entry concurrently and the unconditional
 * kfree there is correct rather than a lucky guess. The kref is wired so
 * that a future caller which *does* want to hold an entry across an
 * unlock has a working release path (uck_page_entry_put() +
 * uck_page_entry_release()) instead of having to add one.
 */

#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/string.h>
#include "uck_internal.h"

struct uck_page_entry *uck_page_lookup(struct uck_region *region, pgoff_t index)
{
	struct rb_node *n = region->pages.rb_node;

	while (n) {
		struct uck_page_entry *entry =
			container_of(n, struct uck_page_entry, rb_node);
		if (index < entry->index)
			n = n->rb_left;
		else if (index > entry->index)
			n = n->rb_right;
		else
			return entry;
	}
	return NULL;
}

static void uck_page_insert(struct uck_region *region,
			     struct uck_page_entry *entry)
{
	struct rb_node **p = &region->pages.rb_node;
	struct rb_node *parent = NULL;

	while (*p) {
		struct uck_page_entry *cur =
			container_of(*p, struct uck_page_entry, rb_node);
		parent = *p;
		if (entry->index < cur->index)
			p = &(*p)->rb_left;
		else
			p = &(*p)->rb_right;
	}
	rb_link_node(&entry->rb_node, parent, p);
	rb_insert_color(&entry->rb_node, &region->pages);
}

struct uck_page_entry *uck_page_alloc_entry(struct uck_region *region,
					     pgoff_t index)
{
	struct uck_page_entry *entry;

	/* Defensive: an index at or beyond the region extent is never
	 * a real page. Fault and prefetch paths are already bounded,
	 * but the wire handlers must not be able to grow the tree with
	 * arbitrary indices. */
	if (index >= region->info.size >> PAGE_SHIFT)
		return NULL;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return NULL;

	entry->index = index;
	atomic_set(&entry->state, UCK_PAGE_INVALID);
	init_waitqueue_head(&entry->waitq);
	/*
	 * The tree's one reference, handed to the caller along with the
	 * entry: give it back with uck_page_entry_put().
	 */
	kref_init(&entry->refcount);
	entry->page = NULL;
	entry->owner_node = region->info.owner_node;
	entry->write_mapped = false;

	uck_page_insert(region, entry);
	return entry;
}

static void uck_page_account_drop(struct uck_page_entry *entry)
{
	enum uck_page_state st = uck_page_get_state(entry);

	if (st == UCK_PAGE_SHARED)
		atomic_long_dec(&uck_state.pages_shared);
	else if (st == UCK_PAGE_EXCLUSIVE || st == UCK_PAGE_MODIFIED)
		atomic_long_dec(&uck_state.pages_exclusive);

	if (entry->page) {
		void *kaddr = page_address(entry->page);
		if (kaddr)
			memzero_explicit(kaddr, PAGE_SIZE);
		put_page(entry->page);
		entry->page = NULL;
		atomic_long_dec(&uck_state.total_pages);
		uck_memctl_account_free(1);
	}
}

static void uck_page_entry_release(struct kref *kref)
{
	struct uck_page_entry *entry =
		container_of(kref, struct uck_page_entry, refcount);

	uck_page_account_drop(entry);
	kfree(entry);
}

void uck_page_free_all(struct uck_region *region)
{
	struct rb_node *n;
	struct uck_page_entry *entry;

	mutex_lock(&region->lock);
	while ((n = rb_first(&region->pages))) {
		entry = container_of(n, struct uck_page_entry, rb_node);
		rb_erase(n, &region->pages);
		uck_page_account_drop(entry);
		kfree(entry);
	}
	mutex_unlock(&region->lock);
}

/*
 * Drop the tree's reference on an entry handed out by alloc or lookup.
 * Returns true when this was the last reference and the entry was freed.
 */
bool uck_page_entry_put(struct uck_page_entry *entry)
{
	if (!entry)
		return false;

	return kref_put(&entry->refcount, uck_page_entry_release);
}
