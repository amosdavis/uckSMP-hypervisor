// SPDX-License-Identifier: GPL-2.0
/*
 * arch/riscv/uck_arch.c - RISC-V HAL implementation for UCK
 *
 * Register capture/restore via task_pt_regs, cache maintenance via
 * flush_dcache_page, and ISA feature reporting.
 */

#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <asm/processor.h>
#include <asm/ptrace.h>
#include <asm/cacheflush.h>

#include "../uck_arch.h"

/*
 * RISC-V reports no x86 features; cross-ISA migration is rejected by
 * uck_arch_features_compatible().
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
	 * RISC-V: flush the page from data caches before device access
	 * (RDMA READ) so the device observes the latest data.
	 */
	if (page)
		flush_dcache_page(page);
}

void uck_arch_mb(void)
{
	__asm__ __volatile__("fence iorw, iorw" ::: "memory");
}

const char *uck_arch_name(void)
{
	return "riscv";
}

