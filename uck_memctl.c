// SPDX-License-Identifier: GPL-2.0
/*
 * uck_memctl.c - Memory overcommit protection for UCK
 *
 * Tracks total page allocations across all regions and enforces
 * configurable limits to prevent OOM conditions.
 */

#include <linux/mm.h>
#include <linux/moduleparam.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>

#include "uck_internal.h"

/* Default: 80% of system memory */
static unsigned long uck_max_pages_pct = 80;
module_param(uck_max_pages_pct, ulong, 0644);
MODULE_PARM_DESC(uck_max_pages_pct,
		 "Max percentage of system memory for UCK pages (default 80)");

/* Optional explicit page limit override (0 = calculate from percentage) */
static unsigned long uck_max_pages_override = 0;
static unsigned long uck_applied_override = 0;
module_param_named(max_pages, uck_max_pages_override, ulong, 0644);
MODULE_PARM_DESC(max_pages,
		 "Explicit max UCK pages override (0 = use percentage)");

static DEFINE_SPINLOCK(uck_memctl_lock);
static unsigned long uck_warn_pct_70 = 0;
static unsigned long uck_warn_pct_80 = 0;
static unsigned long uck_warn_pct_90 = 0;

bool uck_memctl_can_alloc(unsigned int nr_pages)
{
	u64 current_pages, max_pages;
	unsigned long override_pages = READ_ONCE(uck_max_pages_override);
	unsigned long flags;

	spin_lock_irqsave(&uck_memctl_lock, flags);

	if (override_pages > 0) {
		uck_state.max_pages_total = override_pages;
		uck_state.max_pages = override_pages;
	} else if (uck_state.max_pages_total == 0 || uck_applied_override != 0) {
		/* Calculate based on system memory. Clamp the
		 * percentage first: a root-written value > 100 (or
		 * huge) would overflow si.totalram * pct and
		 * produce a garbage limit. */
		struct sysinfo si;
		unsigned long pct = min_t(unsigned long, uck_max_pages_pct, 100);

		si_meminfo(&si);
		uck_state.max_pages_total = si.totalram * pct / 100;
		uck_state.max_pages = uck_state.max_pages_total;
	}
	uck_applied_override = override_pages;

	max_pages = uck_state.max_pages_total;
	current_pages = uck_state.current_pages_total;

	if (current_pages + nr_pages > max_pages) {
		spin_unlock_irqrestore(&uck_memctl_lock, flags);
		atomic_long_inc(&uck_state.err_page_fetch);
		uck_audit_log("memctl",
			      "page allocation denied: %llu + %u > %llu limit",
			      current_pages, nr_pages, max_pages);
		return false;
	}

	/* Watermark alerts */
	if (!uck_warn_pct_90 && current_pages > max_pages * 90 / 100) {
		uck_warn_pct_90 = 1;
		pr_warn("uck_memctl: 90%% memory watermark reached "
			"(%llu/%llu pages)\n", current_pages, max_pages);
		uck_audit_log("memctl", "90%% watermark: %llu/%llu pages",
			      current_pages, max_pages);
	} else if (!uck_warn_pct_80 && current_pages > max_pages * 80 / 100) {
		uck_warn_pct_80 = 1;
		pr_warn("uck_memctl: 80%% memory watermark reached\n");
	} else if (!uck_warn_pct_70 && current_pages > max_pages * 70 / 100) {
		uck_warn_pct_70 = 1;
		pr_info("uck_memctl: 70%% memory watermark reached\n");
	}

	spin_unlock_irqrestore(&uck_memctl_lock, flags);
	return true;
}

void uck_memctl_account_alloc(unsigned int nr_pages)
{
	unsigned long flags;

	spin_lock_irqsave(&uck_memctl_lock, flags);
	uck_state.current_pages_total += nr_pages;
	spin_unlock_irqrestore(&uck_memctl_lock, flags);
}

void uck_memctl_account_free(unsigned int nr_pages)
{
	unsigned long flags;

	spin_lock_irqsave(&uck_memctl_lock, flags);
	if (uck_state.current_pages_total >= nr_pages)
		uck_state.current_pages_total -= nr_pages;
	else
		uck_state.current_pages_total = 0;

	/* Reset watermarks if we go below thresholds */
	if (uck_state.max_pages_total > 0) {
		u64 max = uck_state.max_pages_total;
		u64 cur = uck_state.current_pages_total;
		if (cur < max * 70 / 100)
			uck_warn_pct_70 = uck_warn_pct_80 = uck_warn_pct_90 = 0;
		else if (cur < max * 80 / 100)
			uck_warn_pct_80 = uck_warn_pct_90 = 0;
		else if (cur < max * 90 / 100)
			uck_warn_pct_90 = 0;
	}
	spin_unlock_irqrestore(&uck_memctl_lock, flags);
}

int uck_memctl_init(void)
{
	struct sysinfo si;
	unsigned long override_pages = READ_ONCE(uck_max_pages_override);

	si_meminfo(&si);
	uck_state.current_pages_total = 0;
	uck_state.max_pages_total = override_pages ? override_pages :
		(si.totalram * uck_max_pages_pct / 100);
	uck_state.max_pages = uck_state.max_pages_total;
	pr_info("uck_memctl: memory overcommit protection initialized "
		"(limit=%lu%%, max_pages=%llu)\n",
		uck_max_pages_pct, uck_state.max_pages_total);
	return 0;
}

void uck_memctl_exit(void)
{
	pr_info("uck_memctl: stopped (peak pages: %llu)\n",
		uck_state.current_pages_total);
}
