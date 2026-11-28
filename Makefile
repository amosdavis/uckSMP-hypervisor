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

KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
PWD := $(shell pwd)
CC ?= gcc

.PHONY: all clean install tools test

all: tools
	$(MAKE) -C $(KDIR) M=$(PWD) modules

tools: uckd uck_test uckctl uck_restore uck_run uck_smp uck_execd uck_netd

uckd: uckd.c uck.h
	$(CC) -Wall -O2 -o uckd uckd.c

uck_execd: uck_execd.c uck.h
	$(CC) -Wall -O2 -o uck_execd uck_execd.c

uck_netd: uck_netd.c uck.h
	$(CC) -Wall -O2 -o uck_netd uck_netd.c

uck_test: uck_test.c uck.h
	$(CC) -Wall -O2 -o uck_test uck_test.c

uckctl: uckctl.c uck.h
	$(CC) -Wall -O2 -o uckctl uckctl.c

uck_restore: uck_restore.c uck.h
	$(CC) -Wall -O2 -o uck_restore uck_restore.c

uck_run: uck_run.c uck.h
	$(CC) -Wall -O2 -o uck_run uck_run.c

uck_smp: uck_smp.c uck.h
	$(CC) -Wall -O2 -o uck_smp uck_smp.c

test:
	$(MAKE) -C tests test

clean:
	@cp -f tests/go.mod tests/.go.mod.keep 2>/dev/null || true
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	@mv -f tests/.go.mod.keep tests/go.mod 2>/dev/null || true
	rm -f uckd uck_test uckctl uck_restore uck_run uck_smp uck_execd uck_netd

install:
ifdef DESTDIR
	install -D -m 644 uck.ko $(DESTDIR)/lib/modules/$(KVER)/extra/uck.ko
	install -D -m 755 uckd $(DESTDIR)/usr/sbin/uckd
	install -D -m 755 uck_execd $(DESTDIR)/usr/sbin/uck_execd
	install -D -m 755 uck_netd $(DESTDIR)/usr/sbin/uck_netd
	install -D -m 755 uck_test $(DESTDIR)/usr/sbin/uck_test
	install -D -m 755 uckctl $(DESTDIR)/usr/sbin/uckctl
	install -D -m 755 uck_restore $(DESTDIR)/usr/sbin/uck_restore
	install -D -m 755 uck_run $(DESTDIR)/usr/sbin/uck_run
	install -D -m 755 uck_smp $(DESTDIR)/usr/sbin/uck_smp
else
	$(error DESTDIR is not set. Usage: make install DESTDIR=/mnt/node1)
endif
