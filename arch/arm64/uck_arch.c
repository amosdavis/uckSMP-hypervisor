// SPDX-License-Identifier: GPL-2.0
/*
 * arch/arm64/uck_arch.c - ARM64 HAL implementation for UCK
 *
 * Register capture/restore via task_pt_regs, explicit cache maintenance
 * for DMA/RDMA page transfers, and ISA feature reporting.
 */

#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <asm/processor.h>
#include <asm/ptrace.h>
#include <asm/cacheflush.h>
#include <asm/cpufeature.h>

#include "../uck_arch.h"

/*
 * ARM64 CPU feature flags for migration compatibility.
 * UCK_CPU_FEAT_* is an x86-centric bitmask; ARM64 reports no x86
 * features, so cross-ISA migration is rejected by
 * uck_arch_features_compatible() below.
 */
u32 uck_arch_detect_features(void)
{
	return 0;
}

bool uck_arch_features_compatible(u32 src_features, u32 dst_features)
{
	/* Cross-architecture migration is not supported */
	return src_features == 0 && dst_features == 0;
}

int uck_arch_capture_regs(struct task_struct *task, void *buf, size_t buflen)
{
	struct pt_regs *regs;

	if (!task || !buf || buflen < sizeof(struct pt_regs))
		return -EINVAL;

	regs = task_pt_regs(task);
	memcpy(buf, regs, sizeof(struct pt_regs));
	return sizeof(struct pt_regs);
}

size_t uck_arch_reg_state_size(void)
{
	return sizeof(struct pt_regs);
}

void uck_arch_flush_page(struct page *page)
{
	/*
	 * ARM64 is not cache-coherent for DMA: flush the page via the
	 * portable arch cacheflush API before device access (RDMA READ).
	 */
	if (page)
		flush_dcache_page(page);
}

void uck_arch_mb(void)
{
	/* ARM64 full memory barrier */
	__asm__ __volatile__("dmb sy" ::: "memory");
}

const char *uck_arch_name(void)
{
	return "arm64";
}

