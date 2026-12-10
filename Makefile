# Makefile for UCK (Unified Compute Kernel) module + userspace tools
#
# Build against the running kernel:
#   make
#
# Build against a specific kernel:
#   make KDIR=/path/to/kernel/source
#
# Build userspace tools:
#   make tools
#
# Install into a node image:
#   make install DESTDIR=/mnt/node1
#
# The version comes from the VERSION file at the repository root and is the
# single source of truth for MODULE_VERSION, the userspace tools, the DKMS
# source-tree directory and both .deb packages.  Nothing else carries a copy of
# the number.

# --- Version single source of truth ---------------------------------------
# Kbuild reads VERSION the same way, so the `cat` here must strip comments and
# blank lines too, not just whitespace.  Without the `sed` a VERSION file that
# carries an explanatory header would make VERSION the whole file and produce
# `-D'UCK_VERSION="<16 lines of prose>"'`.
VERSION := $(shell sed -e 's/#.*//' -e 's/[ \t\r]*$$//' $(CURDIR)/VERSION 2>/dev/null \
             | grep -v '^$$' | tail -n 1)
ifeq ($(VERSION),)
VERSION := 0.0.0
endif

# Quoted once, here, so the -D flag needs only one layer of quoting when it is
# handed to $(MAKE) -C (which re-parses its command line).  uck_version.h
# supplies a matching fallback, so a build that bypasses this makefile still
# compiles and simply reports "unknown".
UCK_VERSION := -D'UCK_VERSION="$(VERSION)"'

# Name of the directory this tree is installed into for DKMS.  Shared with
# debian/rules and scripts/build-deb.sh so that all three agree.
DKMS_SRC := ucksmp-$(VERSION)

# --- Kernel build ----------------------------------------------------------
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
PWD := $(shell pwd)
CC ?= gcc

# EXTRA_CFLAGS is picked up by Kbuild (scripts/Makefile.lib) for uck.ko.
EXTRA_CFLAGS += $(UCK_VERSION)

# Userspace toolchain flags.  Appended to, not replaced, so `make CFLAGS=-O3
# tools` still works.
CFLAGS ?= -Wall -O2
CFLAGS += $(UCK_VERSION)

# uck.h includes uck_internal.h, which includes uck_version.h - the one header
# the version flows through.  Depending on it makes a VERSION edit rebuild the
# tools instead of leaving a stale binary behind.
VERSION_HEADER := uck_version.h

# `make` builds the module and the tools, as the header above, `make help`,
# README.md and docs/testing.md all say.  help is the first rule in this file,
# so without this line a bare `make` printed usage, built nothing and exited 0.
.DEFAULT_GOAL := all

.PHONY: all clean distclean install uninstall tools test version print-tools help \
        uckd uck_execd uck_netd uck_test uckctl uck_restore uck_run uck_smp

help:
	@echo "UCK SMP Hypervisor $(VERSION)"
	@echo ""
	@echo "  make                          build uck.ko (KVER=$(KVER))"
	@echo "  make tools                    build the eight userspace tools"
	@echo "  make test                     run the godog BDD suite in tests/"
	@echo "  make install DESTDIR=/path    install module + tools into an image"
	@echo "  make uninstall DESTDIR=/path  remove them again"
	@echo "  make clean                    remove build artefacts"
	@echo "  make distclean                clean + remove generated metadata"
	@echo "  make version                  print the version this tree reports"
	@echo "  make print-tools              list the eight userspace tools"

version:
	@echo $(VERSION)

# Machine-readable tool list, consumed by scripts/build-deb.sh so the package
# and `make install` cannot drift apart again.
print-tools:
	@echo $(UCK_TOOLS)

all: tools
	$(MAKE) -C $(KDIR) M=$(PWD) modules

tools: uckd uck_test uckctl uck_restore uck_run uck_smp uck_execd uck_netd

# Regenerated only when VERSION is newer, and written atomically so the tools
# are not relinked on every build.
$(VERSION_HEADER): VERSION
	@{ echo '/* SPDX-License-Identifier: GPL-2.0 */'; \
	   echo '/* Generated from VERSION by the Makefile.  Do not edit. */'; \
	   echo '#define UCK_VERSION "$(VERSION)"'; } > $@.tmp
	@cmp -s $@ $@.tmp 2>/dev/null || mv -f $@.tmp $@
	@rm -f $@.tmp

uckd: uckd.c uck.h $(VERSION_HEADER)
	$(CC) $(CFLAGS) -o uckd uckd.c

uck_execd: uck_execd.c uck.h $(VERSION_HEADER)
	$(CC) $(CFLAGS) -o uck_execd uck_execd.c

uck_netd: uck_netd.c uck.h $(VERSION_HEADER)
	$(CC) $(CFLAGS) -o uck_netd uck_netd.c

uck_test: uck_test.c uck.h $(VERSION_HEADER)
	$(CC) $(CFLAGS) -o uck_test uck_test.c

uckctl: uckctl.c uck.h $(VERSION_HEADER)
	$(CC) $(CFLAGS) -o uckctl uckctl.c

uck_restore: uck_restore.c uck.h $(VERSION_HEADER)
	$(CC) $(CFLAGS) -o uck_restore uck_restore.c

uck_run: uck_run.c uck.h $(VERSION_HEADER)
	$(CC) $(CFLAGS) -o uck_run uck_run.c

uck_smp: uck_smp.c uck.h $(VERSION_HEADER)
	$(CC) $(CFLAGS) -o uck_smp uck_smp.c

test:
	$(MAKE) -C tests test

# --- Install / uninstall ---------------------------------------------------
# One list, used by both `make install` and `make uninstall`.  It used to be
# duplicated here and in scripts/build-deb.sh, and the two had drifted (the
# script installed five of the eight tools, leaving uck_execd, uck_netd and
# uck_test out of the package).
UCK_TOOLS := uckd uckctl uck_smp uck_run uck_test uck_restore uck_execd uck_netd
MODULE_DIR := lib/modules/$(KVER)/extra

install:
ifdef DESTDIR
	install -D -m 644 uck.ko $(DESTDIR)/$(MODULE_DIR)/uck.ko
	@for tool in $(UCK_TOOLS); do \
		install -D -m 755 $$tool $(DESTDIR)/usr/sbin/$$tool; \
	done
else
	$(error DESTDIR is not set. Usage: make install DESTDIR=/mnt/node1)
endif

uninstall:
ifdef DESTDIR
	@rm -f $(DESTDIR)/$(MODULE_DIR)/uck.ko
	@for tool in $(UCK_TOOLS); do \
		rm -f $(DESTDIR)/usr/sbin/$$tool; \
	done
else
	$(error DESTDIR is not set. Usage: make uninstall DESTDIR=/mnt/node1)
endif

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f $(UCK_TOOLS) $(VERSION_HEADER)

distclean: clean
	rm -f Module.symvers modules.order uck.mod.c .uck.mod.cmd .uck.o.cmd
	rm -rf .tmp_versions