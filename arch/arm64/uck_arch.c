/*
 * arch/arm64/uck_arch.c - ARM64 HAL implementation for UCK
 *
 * Provides architecture-specific operations for ARM64: CPU feature detection,
 * register capture, cache management, and memory barriers.
 */

#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <asm/hwcap.h>
#include <asm/ptrace.h>
#include <asm/cacheflush.h>
#include <asm/dma-mapping.h>
#include <asm/tlbflush.h>

#include "../uck_arch.h"

u32 uck_arch_detect_features(void)
{
	u32 features = 0;

	/*
	 * ARM64 uses HWCAP bits to signal CPU features.
	 * Map the closest equivalents to the UCK_CPU_FEAT_* bitmask.
	 *
	 * ARM64 does not have x86-style ISA extensions (SSE, AVX, etc.),
	 * so we map the architectural equivalents:
	 *   - Advanced SIMD (NEON) -> UCK_CPU_FEAT_SSE (basic vector)
	 *   - AES crypto extension -> UCK_CPU_FEAT_AES
	 *   - SHA1/SHA2 crypto ext -> UCK_CPU_FEAT_PCLMUL (reuse bit)
	 *   - CRC32 extension     -> UCK_CPU_FEAT_SSE42 (reuse bit)
	 *   - LSE atomics         -> UCK_CPU_FEAT_SSE3 (reuse bit)
	 *   - FP (mandatory)      -> always present, no bit needed
	 */

	if (boot_cpu_has(HWCAP_ASIMD))
		features |= UCK_CPU_FEAT_SSE;

	if (boot_cpu_has(HWCAP_AES))
		features |= UCK_CPU_FEAT_AES;

	if (boot_cpu_has(HWCAP_SHA1))
		features |= UCK_CPU_FEAT_PCLMUL;

	if (boot_cpu_has(HWCAP_SHA2))
		features |= UCK_CPU_FEAT_SSE41;

	if (boot_cpu_has(HWCAP_CRC32))
		features |= UCK_CPU_FEAT_SSE42;

	if (boot_cpu_has(HWCAP_LSE))
		features |= UCK_CPU_FEAT_SSE3;

	/*
	 * ARM64 Advanced SIMD is mandatory on all ARMv8-A implementations,
	 * so UCK_CPU_FEAT_SSE will always be set. FP is also mandatory.
	 */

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
	 * ARM64 pt_regs layout:
	 *   - orig_x0 (syscall arg), syscall no
	 *   - regs[31] (x0-x30 general purpose)
	 *   - sp (stack pointer)
	 *   - pc (program counter)
	 *   - pstate (processor state)
	 *   - exception info (exception class, syndrome)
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
	 * ARM64 requires explicit cache maintenance for DMA coherency.
	 * Clean the data cache to main memory so devices see correct data.
	 *
	 * Use the kernel's DMA sync API which handles cache maintenance
	 * correctly for the platform's DMA coherence configuration.
	 */
	void *addr = page_address(page);

	if (addr) {
		/*
		 * arch_sync_dma_for_device() performs the appropriate cache
		 * clean/invalidate for DMA_TO_DEVICE direction. On ARM64 with
		 * non-coherent DMA, this cleans the dcache; on coherent
		 * platforms it may be a no-op or lightweight fence.
		 */
		dma_addr_t dma_addr = virt_to_phys(addr);
		size_t len = PAGE_SIZE;

		arch_sync_dma_for_device(dma_addr, len, DMA_TO_DEVICE);
	}
}

void uck_arch_mb(void)
{
	/*
	 * ARM64 full system memory barrier.
	 * DMB SY ensures all memory accesses are observed in order
	 * by all observers in the system.
	 */
	__asm__ __volatile__("dmb sy" ::: "memory");
}

const char *uck_arch_name(void)
{
	return "arm64";
}