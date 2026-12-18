/*
 * arch/riscv/uck_arch.c - RISC-V HAL implementation for UCK
 *
 * Provides architecture-specific operations for RISC-V: CPU feature detection,
 * register capture, cache management, and memory barriers.
 */

#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <asm/ptrace.h>
#include <asm/cacheflush.h>
#include <asm/dma-mapping.h>
#include <asm/tlbflush.h>
#include <asm/hwcap.h>
#include <asm/riscv_dispatch.h>

#include "../uck_arch.h"

/*
 * RISC-V ISA extension detection.
 *
 * The Linux kernel exposes RISC-V ISA extensions via riscv_isa_extension_available(),
 * declared in <asm/hwcap.h>. It checks the ISA string detected from the device
 * tree / ACPI at boot. Passing NULL as the isa_bitmap argument means "use the
 * boot CPU's detected ISA".
 *
 * Standard extensions: I, M, A, F, D, C, V (vector), etc.
 * We map them to UCK_CPU_FEAT_* bits for the migration compatibility check.
 *
 * NOTE: The exact signature / extension identifiers of riscv_isa_extension_available()
 * vary across kernel releases. This file targets Linux 6.1 LTS; verify against the
 * target kernel's <asm/hwcap.h> before enabling on real RISC-V hardware.
 */

u32 uck_arch_detect_features(void)
{
	u32 features = 0;

	/*
	 * Map RISC-V ISA extensions to UCK_CPU_FEAT_* bits:
	 *
	 *   - F (single-precision float) -> UCK_CPU_FEAT_SSE (basic vector/float)
	 *   - D (double-precision float) -> UCK_CPU_FEAT_SSE2
	 *   - V (vector extension)       -> UCK_CPU_FEAT_AVX (wide vector)
	 *   - C (compressed instrs)      -> UCK_CPU_FEAT_SSE3 (reuse bit)
	 *   - Zba/Zbb (bit-manip)        -> UCK_CPU_FEAT_SSE42 (reuse bit)
	 *
	 * The base ISA (I) is always present on any RISC-V implementation.
	 * M (integer multiply/divide) and A (atomics) are also standard.
	 */

	if (riscv_isa_extension_available(NULL, 'F'))
		features |= UCK_CPU_FEAT_SSE;

	if (riscv_isa_extension_available(NULL, 'D'))
		features |= UCK_CPU_FEAT_SSE2;

	if (riscv_isa_extension_available(NULL, 'V'))
		features |= UCK_CPU_FEAT_AVX;

	if (riscv_isa_extension_available(NULL, 'C'))
		features |= UCK_CPU_FEAT_SSE3;

	/*
	 * Bit-manipulation extensions (Zba, Zbb) provide useful operations
	 * similar to x86 BMI. Map to the SSE42 bit.
	 */
	if (riscv_isa_extension_available(NULL, 'B'))
		features |= UCK_CPU_FEAT_SSE42;

	return features;
}

bool uck_arch_features_compatible(u32 src_features, u32 dst_features)
{
	/*
	 * Destination must have all features that the source process uses.
	 * Check that all source feature bits are present in destination.
	 */
	return (src_features & dst_features) == src_features;
}

int uck_arch_capture_regs(struct task_struct *task, void *buf, size_t buflen)
{
	struct pt_regs *regs;

	if (buflen < sizeof(struct pt_regs))
		return -EINVAL;

	regs = task_pt_regs(task);
	if (!regs)
		return -EINVAL;

	/*
	 * RISC-V pt_regs layout:
	 *   - regs[31] (x1-x31 general purpose, x0/zero is implicit)
	 *   - sp (stack pointer, alias for x2)
	 *   - pc (program counter)
	 *   - status (processor status register)
	 *
	 * We capture the full struct for fidelity.
	 */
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
	 * RISC-V uses FENCE instructions for cache and memory ordering.
	 * For DMA coherency, use the kernel's DMA sync API which issues
	 * the appropriate FENCE instructions or cache operations.
	 *
	 * On RISC-V platforms with non-coherent DMA, the arch_sync_dma_for_device()
	 * will issue FENCE.I or cache clean operations as needed.
	 */
	void *addr = page_address(page);

	if (addr) {
		dma_addr_t dma_addr = virt_to_phys(addr);
		size_t len = PAGE_SIZE;

		arch_sync_dma_for_device(dma_addr, len, DMA_TO_DEVICE);
	}
}

void uck_arch_mb(void)
{
	/*
	 * RISC-V full memory barrier.
	 * FENCE IORW, IORW orders all input/output reads and writes,
	 * providing a full memory barrier for DMA and inter-processor
	 * communication.
	 */
	__asm__ __volatile__("fence iorw, iorw" ::: "memory");
}

const char *uck_arch_name(void)
{
	return "riscv";
}