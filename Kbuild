# Kbuild file for UCK (Unified Compute Kernel) module
obj-m := uck.o
uck-objs := uck_main.o uck_region.o uck_page.o uck_net.o uck_heartbeat.o uck_sysinfo.o uck_proc.o uck_migrate.o uck_load.o uck_exec.o uck_hyper.o uck_batch.o uck_futex.o uck_cgroup.o uck_rdma.o uck_join.o uck_audit.o uck_ratelimit.o uck_quorum.o uck_memctl.o

# Architecture-specific HAL (built for the target ISA)
uck-$(CONFIG_X86)     += arch/x86_64/uck_arch.o
uck-$(CONFIG_ARM64)   += arch/arm64/uck_arch.o
uck-$(CONFIG_RISCV)   += arch/riscv/uck_arch.o
