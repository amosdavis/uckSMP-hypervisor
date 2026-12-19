# Kbuild file for UCK (Unified Compute Kernel) module
#
# SPDX-License-Identifier: GPL-2.0

ifeq ($(SRCARCH),arm64)
UCK_ARCH_OBJ := arch/arm64/uck_arch.o
else ifeq ($(SRCARCH),riscv)
UCK_ARCH_OBJ := arch/riscv/uck_arch.o
else
UCK_ARCH_OBJ := arch/x86_64/uck_arch.o
endif

# --- Version single source of truth ---------------------------------------
# The VERSION file at the repository root is the only place the version is
# written down.  Reading it here means `make -C $KDIR M=$PWD modules` produces
# the same MODULE_VERSION as `make`, as does a DKMS build of the installed
# source tree, which carries VERSION and uck_version.h alongside the sources.
#
# The top-level Makefile already passes -D'UCK_VERSION="X.Y.Z"' through
# EXTRA_CFLAGS, so this is a fallback for out-of-tree invocations that do not go
# through it; the two agree because both read the same file, and uck_version.h
# (included by uck_internal.h) supplies the "unknown" default if neither runs.
UCK_VERSION_FILE := $(srcdir)/VERSION
ifneq ($(wildcard $(UCK_VERSION_FILE)),)
# Strip comments and blank lines, then take the last one, exactly as the
# top-level Makefile does.  See the note in VERSION.
UCK_MODULE_VERSION := $(shell sed -e 's/#.*//' -e 's/[ \t\r]*$$//' $(UCK_VERSION_FILE) 2>/dev/null \
                           | grep -v '^$$' | tail -n 1)
endif
# `?=` would not do here: a sed that prints nothing still defines the
# variable, as the empty string, and MODULE_VERSION would be "".
ifeq ($(UCK_MODULE_VERSION),)
UCK_MODULE_VERSION := unknown
endif

ccflags-y += -D'UCK_VERSION="$(UCK_MODULE_VERSION)"'

obj-m := uck.o
uck-objs := uck_main.o uck_region.o uck_page.o uck_net.o uck_heartbeat.o \
            uck_sysinfo.o uck_proc.o uck_migrate.o uck_load.o uck_exec.o \
            uck_hyper.o uck_batch.o uck_futex.o uck_cgroup.o uck_rdma.o \
            uck_join.o uck_audit.o uck_ratelimit.o uck_quorum.o uck_memctl.o \
            uck_subsys.o $(UCK_ARCH_OBJ)
