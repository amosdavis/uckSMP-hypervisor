# Kbuild file for UCK (Unified Compute Kernel) module
ifeq ($(SRCARCH),arm64)
UCK_ARCH_OBJ := arch/arm64/uck_arch.o
else ifeq ($(SRCARCH),riscv)
UCK_ARCH_OBJ := arch/riscv/uck_arch.o
else
UCK_ARCH_OBJ := arch/x86_64/uck_arch.o
endif

obj-m := uck.o
uck-objs := uck_main.o uck_region.o uck_page.o uck_net.o uck_heartbeat.o \
            uck_sysinfo.o uck_proc.o uck_migrate.o uck_load.o uck_exec.o \
            uck_hyper.o uck_batch.o uck_futex.o uck_cgroup.o uck_rdma.o \
            uck_join.o uck_audit.o uck_ratelimit.o uck_quorum.o uck_memctl.o \
            uck_subsys.o $(UCK_ARCH_OBJ)
