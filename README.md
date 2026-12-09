# UCK — Unified Compute Kernel (SMP Hypervisor)

A Linux kernel module that turns multiple QEMU VMs into a single SMP-like
system with transparent shared memory, automatic fork distribution across
nodes, distributed command execution, and unified resource reporting.

When you run a program under `uck_smp`, its `fork()`/`clone()` calls are
intercepted at the kernel level and child processes are automatically placed
on remote nodes — giving you the effect of a single machine with the combined
CPUs and memory of your entire cluster.

**Current version:** see [`VERSION`](VERSION) (the single source of truth —
`modinfo uck`, both `.deb` packages, the DKMS config and `uckctl --version`
all derive from it).

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Repository Layout](#repository-layout)
- [Module Parameters](#module-parameters)
- [`/proc/uck` Reference](#procuck-reference)
- [ioctl Interface](#ioctl-interface)
- [Source Files](#source-files)
- [How It Works](#how-it-works)
- [Wire Protocol](#wire-protocol)
- [Security Model](#security-model)
- [Development & Testing](#development--testing)
- [Target Environment](#target-environment)
- [Kernel Version Notes](#kernel-version-notes)
- [Limitations](#limitations)
- [License](#license)

## Features

### SMP Hypervisor (fork interception)
- **Transparent fork distribution**: Kretprobe hooks `kernel_clone()` to
  intercept `fork()`/`clone()` syscalls at the kernel level
- **Load-aware placement**: Child processes are scored against every alive,
  non-suspect node (CPU capacity, load average, runnable-task count) and the
  best node wins; the **first** fork always stays local to avoid startup
  latency (`uck_hyper.c:uck_hyper_should_distribute`)
- **Zero code changes**: Existing programs work unmodified — just run them
  under `uck_smp`
- **Per-process opt-in**: Only processes registered via `UCK_IOC_ENABLE_SMP`
  (or launched with `uck_smp`) have their forks distributed; children inherit
  the registration
- **Workqueue-based migration**: Fork interception schedules async migration
  to avoid blocking in probe context
- **Task-count ceiling**: `max_tasks_per_node` (or the `UCK_NODE_FLAG_MAX_TASKS`
  heartbeat signal) keeps forks local instead of overloading a node

### Distributed Execution Engine
- **Remote command execution**: Submit commands via ioctl or CLI; they run
  on the least-loaded node
- **Auto-routing**: Dest node 0 = automatic selection based on load
- **Privilege separation**: If `uck_execd` is running, jobs are handed to that
  daemon instead of `call_usermodehelper`, so they execute under the
  *submitting* user's uid/gid with supplementary groups (`uck_exec.c`,
  `uck_execd.c`). Without the daemon, non-root jobs go through
  `/usr/bin/setpriv --reuid --regid --clear-groups`.
- **Job tracking**: Full job lifecycle tracking with status, exit codes,
  node assignment, visible via `/proc/uck/jobs`
- **Parallel submission**: `uck_run -p N` runs N copies of a command across
  the cluster simultaneously

### Shared Memory (DSM)
- **Transparent page sharing**: Applications `mmap()` shared regions that
  are backed by a custom fault handler
- **Remote page fetch**: On page fault, the kernel module fetches the page
  from the owning node over TCP
- **Batch prefetch**: A fault prefetches a window of adjacent pages in one TCP
  round trip. The window starts at `UCK_PREFETCH_WINDOW` (8) and **adapts** —
  it doubles while faults are sequential, halving when they are not, up to
  `UCK_BATCH_MAX_PAGES` (32) (`uck_batch.c:uck_build_prefetch_list`)
- **Write-fault coherence**: A write to a `SHARED` page sends synchronous
  invalidations to every alive peer, then promotes the page to `EXCLUSIVE`
  (`uck_main.c:uck_fault`, `uck_main.c:uck_page_mkwrite`)
- **RB-tree page cache**: Per-region page tracking with
  invalid/shared/exclusive/in-transit states and a refcounted entry lifetime
- **Per-region ACL**: Regions default to mode `0600` owned by the creating
  uid/gid and are enforced on `mmap()`; change with
  `UCK_IOC_SET_REGION_ACL`
- **Verified**: 64 MB shared memory test — all 16,384 pages transferred
  correctly between nodes (`uck_test`)

### Process Migration
- **Full checkpoint**: Captures registers (x86_64 `pt_regs`, leader plus every
  thread), VMAs (via maple tree iterator), and file descriptors
- **Integrity**: CRC-32 over the whole serialized state and over each
  transferred page; a mismatch aborts the migration
- **Network transfer**: Serialized state + anonymous pages sent over TCP
- **Userspace restore**: `uck_restore` stub reconstructs the process using
  `mmap()`, `setcontext()`, and file descriptor reopening, then installs a
  seccomp-bpf filter before jumping to the saved instruction pointer
- **Load balancer**: Automatic threshold-based migration when local load
  exceeds 1.5× cluster average, polled every 5 s
- **Multi-threaded**: All threads are checkpointed and SIGSTOPped during the
  transfer (the transfer itself is still stop-copy, not pre-copy — see
  [Limitations](#limitations))

### Cluster Management
- **Heartbeat**: 2-second interval stats exchange (tunable, floor 100 ms),
  HMAC-SHA256 authenticated. One missed beat marks a node *suspect*, three
  mark it *dead* and bump the cluster epoch
- **Quorum / split-brain**: Majority-quorum fencing. The minority partition
  goes read-only — write faults, exec, migration and the mutating ioctls are
  rejected until quorum is restored (`uck_quorum.c`)
- **Dynamic join/leave**: Nodes announce themselves at runtime, adopt the
  cluster epoch, and a departing node migrates its tracked processes to a live
  peer before leaving (`uck_join.c`)
- **Memory overcommit protection**: Total cached pages are capped at
  `uck_max_pages_pct` (80%) of system RAM, or an explicit `max_pages`, with
  70/80/90% watermark logging (`uck_memctl.c`)
- **Rate limiting**: Token buckets cap page requests per peer and ioctls per
  process (`uck_ratelimit.c`)
- **Resource accounting**: Per-node task count, CPU time and memory,
  aggregated cluster-wide in `/proc/uck/cgroup` (`uck_cgroup.c`)
- **Distributed futex**: Cross-node wait/wake on shared-region addresses, with
  per-node wake-ACK tracking and a 5 s orphan timeout (`uck_futex.c`)
- **Unified reporting**: 13 `/proc/uck/*` entries (see
  [`/proc/uck` Reference](#procuck-reference))
- **CLI tools**: `uckctl status|nodes|jobs|stats|exec|migrate|version`

## Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                         User Space                           │
│                                                              │
│  uckd       uckctl      uck_run     uck_smp     uck_test     │
│  (daemon)   (CLI)       (parallel)  (SMP wrap)  (DSM test)   │
│                                                              │
│  uck_execd  uck_netd    uck_restore                       │
│  (exec job) (HMAC proxy) (restore stub)                   │
│    │          │            │           │                      │
│    └──────────┴────────────┴───────────┴── /dev/uck (ioctl)   │
└──────────────────────────────────────────────────────────────┘
        │                     │                  │
┌───────┴─────────────────────┴──────────────────┴─────────────┐
│               UCK Kernel Module (uck.ko)                      │
│                                                              │
│  ┌─────────────┐  ┌─────────────────┐  ┌──────────────────┐  │
│  │   Shared    │  │  SMP Hypervisor  │  │   Distributed    │  │
│  │   Memory    │  │  (kretprobe on   │  │   Execution      │  │
│  │   (DSM)     │  │   kernel_clone)  │  │   Engine         │  │
│  └─────────────┘  └─────────────────┘  └──────────────────┘  │
│  ┌─────────────┐  ┌─────────────────┐  ┌──────────────────┐  │
│  │  Process    │  │   Heartbeat /   │  │    Resource      │  │
│  │  Migration  │  │   Quorum        │  │    Reporting     │  │
│  └─────────────┘  └─────────────────┘  └──────────────────┘  │
│  ┌─────────────┐  ┌─────────────────┐  ┌──────────────────┐  │
│  │   TCP       │  │  Load Balancer  │  │  Job Tracking    │  │
│  │   Network   │  │  (auto-migrate) │  │  /proc/uck/*     │  │
│  └─────────────┘  └─────────────────┘  └──────────────────┘  │
│  ┌─────────────┐  ┌─────────────────┐  ┌──────────────────┐  │
│  │ Distributed │  │  Audit / Rate   │  │   Memory         │  │
│  │   Futex     │  │  Limiting       │  │  Overcommit      │  │
│  └─────────────┘  └─────────────────┘  └──────────────────┘  │
└──────────────────────────────────────────────────────────────┘
                           │
                    TCP (port 9999)
                    (or 9998 via uck_netd)
                           │
┌──────────────────────────┴───────────────────────────────────┐
│                     Remote UCK Nodes                          │
│         (identical uck.ko + uckd on each VM)                  │
└──────────────────────────────────────────────────────────────┘
```

### The subsystem registry

Everything above the char device is registered as a *subsystem* against a small
publish/subscribe bus (`uck_subsys.c`, `uck_subsys.h`). Each subsystem has a
name and a priority; the core dispatches lifecycle events
(`UCK_EVENT_NODE_UP/DOWN/SUSPECT`, `UCK_EVENT_PAGE_FAULT`,
`UCK_EVENT_REGION_CREATE/DESTROY`, `UCK_EVENT_QUORUM_GAINED/LOST`,
`UCK_EVENT_SHUTDOWN`) to all of them in priority order.

Nine subsystems are registered at init (`uck_main.c`):

| subsystem | priority | enabled by |
|-----------|----------|------------|
| `core`      | 0  | always |
| `heartbeat` | 10 | `enabled_subsys` |
| `quorum`    | 20 | `enabled_subsys` (also always initialised) |
| `memctl`    | 30 | `enabled_subsys` (also always initialised) |
| `exec`      | 40 | `enabled_subsys` |
| `hyper`     | 50 | `enabled_subsys` |
| `futex`     | 60 | `enabled_subsys` |
| `cgroup`    | 70 | `enabled_subsys` |
| `loadbal`   | 80 | `enabled_subsys` |

`enabled_subsys=all` (the default) enables every one; otherwise give a
comma-separated list, e.g. `enabled_subsys=heartbeat,exec`. `/proc/uck/config`
prints the subsystems that are actually registered. Note the ordering rule that
prevents deadlocks, documented at the top of `uck_internal.h`:
`uck_state.lock` → `region->lock` → `jobs_lock` → per-node `sock_lock` → page
tree spinlock, and never socket I/O under a spinlock.

## Installation

### From APT Repository (Recommended)

```bash
# Add the GPG key
curl -fsSL https://amosdavis.github.io/uckSMP-hypervisor/gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/ucksmp.gpg

# Add the repository
echo "deb [signed-by=/usr/share/keyrings/ucksmp.gpg] \
  https://amosdavis.github.io/uckSMP-hypervisor stable main" \
  | sudo tee /etc/apt/sources.list.d/ucksmp.list

# Install kernel module (DKMS) + userspace tools
sudo apt update
sudo apt install ucksmp-dkms ucksmp-tools
```

The DKMS package automatically builds `uck.ko` for your running kernel
and rebuilds it whenever you install a new kernel.

### From GitHub Releases

Download `.deb` packages from the
[Releases page](https://github.com/amosdavis/uckSMP-hypervisor/releases)
and install with `sudo dpkg -i ucksmp-dkms_*.deb ucksmp-tools_*.deb`.

## Quick Start

### Prerequisites

- Debian Bookworm or later, x86_64 (see
  [Target Environment](#target-environment) for the arch caveats)
- Kernel headers installed (`apt install linux-headers-$(uname -r)`)
- QEMU for multi-VM clusters (`apt install qemu-system-x86`)

### Building from Source

```bash
# Build kernel module + all eight userspace tools
make

# Or build only userspace tools
make tools

# Install into a target directory (module into $(DESTDIR)/lib/modules/$(uname -r)/extra,
# all eight tools into $(DESTDIR)/usr/sbin)
make install DESTDIR=/mnt/node1
```

> `build_uck.sh` also builds and installs, but copies only **five** of the eight
> tools (`uckd`, `uckctl`, `uck_test`, `uck_restore`, plus the module) and
> hardcodes `/root/mosix` and a single Debian kernel. Prefer `make install`
> unless you are reproducing the two-VM image workflow.

### Building in a VM (chroot method)

```bash
# Mount a VM image and build inside it (kernel headers required)
mount -o loop node1.img /mnt/node1
mount --bind /proc /mnt/node1/proc
mount --bind /sys /mnt/node1/sys
mount --bind /dev /mnt/node1/dev

# Copy sources into the image
cp *.c *.h Kbuild Makefile /mnt/node1/root/dsm/

# Build kernel module + userspace tools
chroot /mnt/node1 bash -c "cd /root/dsm && make"

# Install
chroot /mnt/node1 bash -c "cd /root/dsm && make install DESTDIR=/"

# Clean up
umount /mnt/node1/{dev,sys,proc}
umount /mnt/node1
```

### Configuring Nodes

Each node loads `uck.ko` and runs `uckd`. Two ways to do it:

**systemd** (preferred — `packaging/systemd/uckd.service` +
`/etc/default/uckd`). `uckd` has no config file, so every flag lives in the
`EnvironmentFile`:

```bash
# /etc/default/uckd on node 1
UCKD_NODE_ID=1
UCKD_IP=10.4.4.100
UCKD_PORT=9999
UCKD_EXTRA=--remote 2:10.4.4.101:9999 --create-region 1:67108864

sudo install -m 644 packaging/systemd/uckd.service /lib/systemd/system/
sudo install -m 644 packaging/systemd/uckd.defaults /etc/default/uckd
sudo systemctl daemon-reload && sudo systemctl enable --now uckd
```

The unit passes `-f/--foreground` so journald owns the output, and its
`SIGTERM` handler performs a graceful `UCK_IOC_NODE_LEAVE` (migrating tracked
processes to a live peer) instead of a default kill.

**rc.local** (the original two-VM workflow — this is what `fix_rclocal.sh`
writes):

```bash
# Node 1 (10.4.4.100)
insmod /lib/modules/$(uname -r)/extra/uck.ko
uckd --node-id 1 --ip 10.4.4.100 --port 9999 \
     --remote 2:10.4.4.101:9999 \
     --create-region 1:67108864 --daemon &

# Node 2 (10.4.4.101)
insmod /lib/modules/$(uname -r)/extra/uck.ko
uckd --node-id 2 --ip 10.4.4.101 --port 9999 \
     --remote 1:10.4.4.100:9999 \
     --join-region 1:67108864:1 --daemon &
```

`--create-region ID:SIZE` makes this node the owner; `--join-region ID:SIZE:OWNER`
attaches to a region owned elsewhere. Sizes must be page-aligned.

Optionally run the authenticated proxy on each node so peer traffic is
HMAC-checked and encrypted in userspace rather than in the kernel:

```bash
uck_netd --listen 9998 --backend 127.0.0.1:9999 --psk <shared-secret> --daemon
```

### Usage

```bash
# Check cluster status
uckctl status
# UCK Cluster Status
# ==================
# Active Nodes:    2
# Total CPUs:      4
# Total Memory:    1920 MB

# Per-node table, job table, and the operational counters
uckctl nodes
uckctl jobs
uckctl stats                        # pages + latency + errors + migrations
uckctl stats config cpuinfo meminfo # any /proc/uck entry by name

# Run a program with SMP fork distribution
uck_smp make -j4                    # compile jobs distributed across cluster
uck_smp bash -c 'for i in 1 2 3 4; do ./worker & done; wait'

# Execute a command on the least-loaded node
uckctl exec "echo hello"
uckctl exec "stress --cpu 2 --timeout 30"

# Run N parallel copies across the cluster, or pin to one node
uck_run -p 4 "dd if=/dev/zero of=/dev/null bs=1M count=1000"
uck_run -n 2 "ls /"
uck_run jobs                        # list all jobs
uck_run wait <job_id>               # block until a job finishes

# Test shared memory
uck_test write 1    # on node 1 (writes 64 MB)
uck_test read 2     # on node 2 (reads via remote page faults)

# Manually migrate a process
uckctl migrate <pid> <dest_node>

# What version is this?
uckctl --version
uckd --version
modinfo uck
```

## Repository Layout

```
.
├── uck*.c, uck*.h        kernel module sources + public/internal headers
├── arch/
│   ├── uck_arch.h        HAL interface (feature detect, regs, cache, barrier)
│   ├── x86_64/uck_arch.c x86_64 HAL (the shipped target)
│   ├── arm64/uck_arch.c  arm64 HAL (compiles, untested, unpackaged)
│   └── riscv/uck_arch.c  RISC-V HAL (compiles, untested, unpackaged)
├── Kbuild                kernel build (22 objects → uck.ko)
├── Makefile              module + eight userspace tools, install target
├── VERSION               single source of truth for the version number
├── LICENSE               GPL-2.0
├── build_uck.sh          WSL2/chroot build-and-install for the VM images
├── fix_rclocal.sh        writes /etc/rc.local into both node images
├── debian/               DKMS + dh packaging (ucksmp-dkms, ucksmp-tools)
├── packaging/systemd/    uckd.service + /etc/default/uckd
├── scripts/build-deb.sh  hand-rolled .deb builder used by CI
├── tests/                Go + godog BDD suite (46 scenarios, 9 feature files)
└── .github/workflows/    ci.yml (build 6.1/6.6/sid + live BDD), deploy-apt.yml
```

## Module Parameters

All ten are `MODULE_PARM_DESC`'d; mode is the sysfs permission under
`/sys/module/uck/parameters/`.

| Parameter | Type / mode | Default | Meaning |
|-----------|-------------|---------|---------|
| `enabled_subsys` | string / **0444** | `all` | Comma-separated subsystem list, or `all`. **Boot-time only** — not writable at runtime. |
| `tls_enabled` | bool / 0644 | `true` | Requests the userspace proxy (`uck_netd`). Name is historical: the proxy is HMAC-SHA256, not TLS, and the kernel only ever *reports* this value in `/proc/uck/config`. |
| `heartbeat_interval_ms` | uint / 0644 | `2000` | Heartbeat interval in ms. Clamped to a 100 ms floor at runtime. |
| `cluster_secret` | string / **0600** | `uck-default-secret-change-me` | Shared key for the heartbeat HMAC-SHA256. Change it. |
| `max_tasks_per_node` | uint / 0644 | `0` (unlimited) | Tasks per node before forks are kept local. |
| `uck_max_pages_pct` | ulong / 0644 | `80` | Percentage of system RAM the DSM cache may use. |
| `max_pages` | ulong / 0644 | `0` | Explicit page cap; `0` means "derive from `uck_max_pages_pct`". |
| `uck_quorum_pct` | uint / 0644 | `50` | Logged at init only — `uck_quorum_check()` currently computes the threshold as `(total/2)+1` regardless, so this does not change behaviour yet. |
| `uck_page_req_rate` | uint / 0644 | `1000` | Max page requests per peer per second (token bucket). |
| `uck_ioctl_rate` | uint / 0644 | `10000` | Max ioctls per second per process. |

Example:

```bash
modprobe uck enabled_subsys=all heartbeat_interval_ms=1000 \
            cluster_secret=$(openssl rand -hex 16)
```

## `/proc/uck` Reference

Thirteen entries. `audit` is `0400` (root only); the rest are `0444`.

| Entry | Content |
|-------|---------|
| `nodes` | Per-node table: CPUs, total/free memory, load, running tasks, alive flag. |
| `cpuinfo` | Cluster-aggregated CPU count. |
| `meminfo` | Cluster-aggregated total and free memory. |
| `status` | One-line cluster summary (nodes, CPUs, memory, running tasks). |
| `jobs` | Job table: job id, node, state, exit code, command (truncated to 30 chars). |
| `latency` | Page-fetch latency histogram in 8 power-of-two buckets from 16 µs up. |
| `pages` | Page-state distribution: total allocated, shared, exclusive, in-transit. |
| `errors` | Error counters: auth, migrate, ratelimit, futex, page_fault, page_fetch. |
| `migrations` | Total migrations and migration failures. |
| `config` | Protocol version, arch, CPU features, cluster epoch, quorum state, heartbeat interval, `tls_enabled`, task/page limits, current prefetch window, registered subsystems. |
| `audit` | Last 256 audit events (timestamp, event, message). Root-readable. |
| `cgroup` | Per-node task count / CPU-ms / memory, plus a `--- TOTAL ---` row. |
| `futex` | Active cross-node waiters, pending wake ACKs, futex error count. |

## ioctl Interface

All on `/dev/uck`, magic `'U'`. Sixteen in total.

| # | ioctl | Direction | Payload | Description |
|---|-------|-----------|---------|-------------|
| 1 | `UCK_IOC_SET_NODE` | W | `uck_node_info` | Set local node identity **and start the kernel listener** on that port (which then starts heartbeat + load balancer if enabled). |
| 2 | `UCK_IOC_ADD_NODE` | W | `uck_node_info` | Register a remote peer. Idempotent — re-adding an id updates its info. |
| 3 | `UCK_IOC_CREATE_REGION` | W | `uck_region_info` | Create a shared region (size must be non-zero and page-aligned). Owner = `owner_node`. |
| 4 | `UCK_IOC_JOIN_REGION` | W | `uck_region_info` | Attach to a region owned elsewhere; pages start `INVALID` and are fetched on demand. |
| 5 | `UCK_IOC_GET_STATUS` | R | `uck_node_info` | Local node identity, with `UCK_NODE_FLAG_ALIVE` or `UCK_NODE_FLAG_SUSPECT` (degraded) set in `flags`. |
| 6 | `UCK_IOC_MIGRATE_PROC` | W | `uck_migrate_req` | Checkpoint `pid` and migrate it to `dest_node`. |
| 7 | `UCK_IOC_GET_CLUSTER` | R | `uck_cluster_info` | Aggregate cluster stats (what `uckctl status` prints). |
| 8 | `UCK_IOC_REMOTE_EXEC` | R/W | `uck_remote_exec_req` | Submit a command. On return, **`dest_node` carries the job id** — an awkward but load-bearing convention. |
| 9 | `UCK_IOC_GET_JOBS` | R/W | `uck_job_query` | `job_id == 0` lists all jobs; otherwise query one. Returns at most 16 per call. |
| 10 | `UCK_IOC_ENABLE_SMP` | W | `uck_smp_req` | Register a pid for fork distribution (`pid == 0` means "the caller"). |
| 11 | `UCK_IOC_FUTEX` | R/W | `uck_futex_req` | Cross-node `UCK_FUTEX_WAIT` / `UCK_FUTEX_WAKE` on a region offset. |
| 12 | `UCK_IOC_NODE_LEAVE` | — | none | Graceful departure: evacuate tracked processes to a live peer, then notify every peer. |
| 13 | `UCK_IOC_GET_CGROUP` | R | `uck_cgroup_stats` | Refresh and return this node's UCK-workload accounting. |
| 14 | `UCK_IOC_SET_REGION_ACL` | W | `uck_region_acl` | Replace a region's ACL. Caller must be root **or** the region owner. |
| 15 | `UCK_IOC_FORCE_NODE_STATE` | W | `uck_node_info` | Administrative override: force a peer ALIVE / SUSPECT / DEAD / NO_AVX / MAX_TASKS / HIGH_MEM / REMOVE. This is how the BDD suite drives failure scenarios. |
| 16 | `UCK_IOC_EXECD_POLL` | R/W | `uck_execd_req` | Dual purpose: `job_id == 0` dequeues the next pending job for `uck_execd`; `report == 1` posts that job's exit code back. |

Two cross-cutting rules the dispatcher enforces before the payload switch:

- **`CAP_SYS_ADMIN` required** for ioctls 1, 2, 12, 15 and 16. Everything else
  is unprivileged — which is what makes the `0666` device node survivable.
- **Rejected with `-EACCES` while quorum is degraded** (minority partition) for
  the mutating set: 3, 4, 6, 8, 10, 11, 12 and 14.

## Source Files

### Kernel Module

`Kbuild` builds 22 objects: 21 `.c` files below plus one `$(UCK_ARCH_OBJ)`
selected by `SRCARCH`.

| File | Description |
|------|-------------|
| `uck.h` | Public API — ioctls, wire protocol, shared structs, compile-time caps. Included by both the module and every userspace tool. |
| `uck_internal.h` | Kernel-internal structs (`uck_state`, `uck_page_entry`, `uck_region`, `uck_remote_node`), the kernel-version shims, the lock-ordering rule, and every internal prototype. |
| `uck_subsys.h` / `uck_subsys.c` | Subsystem registry: priority-ordered pub/sub bus for lifecycle events. |
| `uck_main.c` | Module core — char device, `uck_devnode` (forces mode `0666`), the `mmap` fault handler and `page_mkwrite`, and the full ioctl dispatch. |
| `uck_region.c` | Region create/join/lookup, the per-region ACL default (`0600`) and `uck_region_check_access()`. |
| `uck_page.c` | Per-region RB-tree page cache: lookup, insert, refcount invariant, teardown. |
| `uck_net.c` | TCP layer — listener thread, per-connection client kthreads, message dispatch, page fetch with 3-attempt retry/backoff, invalidation with synchronous ACK, node connect with bounded timeouts. |
| `uck_batch.c` | Batch page transfer: multi-page fetch in one round trip, plus the adaptive prefetch-window builder. |
| `uck_heartbeat.c` | Heartbeat kthread, HMAC-SHA256 stats exchange, suspect/dead detection, cluster-info aggregation, `UCK_IOC_FORCE_NODE_STATE` handling. |
| `uck_proc.c` | Process checkpoint — register capture, VMA/FD/thread serialisation, CRC-32, migration send with page transfer. |
| `uck_migrate.c` | Migration receive side — state/page reassembly, CRC verification, restore-stub launch via `call_usermodehelper`. |
| `uck_hyper.c` | **SMP hypervisor** — `kernel_clone` kretprobe, tracked-pid hash, load-aware node selection, async migration workqueue, `do_exit` cleanup probe. |
| `uck_exec.c` | **Distributed execution** — job table, least-loaded node selection, `uck_execd` handoff queue, `call_usermodehelper` fallback via `setpriv`/`/bin/sh -c`. |
| `uck_load.c` | Load balancer kthread — multi-factor node scoring, migratable-process selection, 1.5× threshold. |
| `uck_futex.c` | Cross-node futex: waiter hash, wake broadcast with per-node ACK tracking, 5 s orphan sweep. |
| `uck_join.c` | Dynamic join/leave — `NODE_ANNOUNCE`/`_ACK`, epoch adoption, `NODE_LEAVE` page invalidation, graceful departure. |
| `uck_cgroup.c` | Per-node UCK-workload accounting (tasks, CPU time, memory) and `/proc/uck/cgroup`. |
| `uck_quorum.c` | Majority quorum, degraded (read-only) mode, cluster epoch increment/validation. |
| `uck_memctl.c` | Memory overcommit protection, page allocation accounting, 70/80/90% watermarks. |
| `uck_ratelimit.c` | Token buckets for per-peer page requests and per-process ioctls. |
| `uck_audit.c` | 256-entry audit ring, mirrored into the kernel audit framework; `/proc/uck/audit`. |
| `uck_sysinfo.c` | The ten `/proc/uck/{nodes,cpuinfo,meminfo,status,jobs,latency,pages,errors,migrations,config}` entries. |
| `uck_rdma.c` | RDMA transport — **a stub**. `rdma_hw_available` is hardcoded `false`, so `uck_rdma_fetch_page()` falls straight through to TCP and the RDMA branch in `uck_fault` is dead code today. |
| `arch/uck_arch.h` | HAL interface: feature detection, feature compatibility, register capture, register-state size, page flush, memory barrier, arch name. |
| `arch/x86_64/uck_arch.c` | x86_64 HAL — `boot_cpu_has` feature detection (SSE→AVX512, AES, PCLMUL). |
| `arch/arm64/uck_arch.c` | arm64 HAL — `task_pt_regs` capture, `flush_dcache_page`, `dmb sy`. Reports zero x86 features, so cross-ISA migration is rejected. |
| `arch/riscv/uck_arch.c` | RISC-V HAL — `task_pt_regs` capture, `flush_dcache_page`, `fence iorw,iorw`. |

### Userspace Tools

Eight, all built by `make tools` and installed to `/usr/sbin` by
`make install`.

| File | Description |
|------|-------------|
| `uckd.c` | Boot daemon — sets local node identity, registers peers, creates/joins regions via ioctl, then holds `/dev/uck` open. `--foreground`/`-f` keeps stdout on the journal and enables graceful `SIGTERM` leave. |
| `uckctl.c` | CLI — `status`, `nodes`, `jobs`, `stats [entries…]`, `exec`, `migrate`, `version`. |
| `uck_smp.c` | SMP wrapper — registers the calling pid via `UCK_IOC_ENABLE_SMP`, then `execvp`s the target. |
| `uck_run.c` | Parallel runner — `-p N` for N copies, `-n <node>` to pin, plus `jobs` and `wait <job_id>` subcommands. |
| `uck_test.c` | Shared-memory test — writes or reads a 64 MB region across nodes and verifies the pattern. |
| `uck_execd.c` | Privilege-separated job daemon — polls `UCK_IOC_EXECD_POLL`, forks, drops to the requesting uid/gid with `initgroups`, `chdir`s to the workdir, and reports exit codes back. |
| `uck_netd.c` | Authenticated networking proxy — `"UCKT"`/HMAC-SHA256 handshake over a shared PSK, then an HMAC-SHA256 CTR stream cipher, relaying plaintext UCK frames to the kernel listener. Self-contained SHA-256/HMAC implementation. |
| `uck_restore.c` | Restore stub — reads `/run/uck/uck_migrate_state`, rebuilds VMAs and FDs, places pages, restores registers via `setcontext()`, and installs a seccomp-bpf filter. Also `--test-seccomp <syscall>` and `--validate-only`. |

### Build System & Packaging

| File | Description |
|------|-------------|
| `Kbuild` | Kernel build — 22 objects → `uck.ko`; picks the arch HAL by `SRCARCH`. |
| `Makefile` | Module + eight userspace tools, `test`, `clean`, and `install DESTDIR=…`. |
| `VERSION` | The version number. Everything else derives from it. |
| `debian/` | `ucksmp-dkms` (arch `all`) + `ucksmp-tools` (arch `amd64`) packaging. |
| `scripts/build-deb.sh` | Hand-rolled `.deb` builder used by CI; writes its own `DEBIAN/control`, `postinst` and `prerm`. |
| `packaging/systemd/` | `uckd.service` and the `/etc/default/uckd` environment file. |
| `build_uck.sh` | WSL2/chroot build-and-install for the two node images. |
| `fix_rclocal.sh` | Writes `/etc/rc.local` into both node images for auto-start. |

## How It Works

### SMP Fork Distribution

1. A process is registered for SMP via `uck_smp` (calls `UCK_IOC_ENABLE_SMP`),
   which inserts its pid into a tracked-pid hash.
2. A kretprobe on `kernel_clone()` fires after every fork/clone.
3. If the parent (or its thread-group leader) is tracked, the child pid is
   added to the hash too.
4. **The first fork stays local**; from the second onward the child is a
   candidate for distribution. Quorum-degraded mode and "no peers" also keep it
   local.
5. `uck_hyper_pick_node()` scores every alive, non-suspect node — CPU capacity
   minus a load/running-task penalty — and refuses the target if it is at
   `max_tasks_per_node`. No suitable node means the fork stays local.
6. Migration is queued on the `uck_hyper` workqueue (a probe cannot block),
   which sleeps 50 ms to let the child initialise, then checkpoints it.
7. The remote node receives the state and `uck_restore` reconstructs the
   process. A `do_exit` kretprobe unregisters tracked pids so the hash does not
   grow without bound.

> The node score uses `nr_running`, which is not exported to modules, so the
> local contribution is approximated as `num_online_cpus()`
> (`uck_heartbeat.c`). Placement is therefore load-aware but not
> run-queue-accurate.

### Distributed Execution

1. User submits a command via `UCK_IOC_REMOTE_EXEC`.
2. A job slot is allocated from the 256-entry table (reusing `DONE`/`FAILED`
   slots); `dest_node == 0` triggers least-loaded selection.
3. If the target is local, the job is queued for `uck_execd` when that daemon
   is registered; otherwise a `uck_job_<id>` kthread runs it.
4. If the target is remote, `UCK_MSG_EXEC_REQ` carries the command, workdir and
   the submitting uid/gid; the remote node creates its own local job entry and
   runs it, replying `UCK_MSG_EXEC_STARTED` then `UCK_MSG_EXEC_DONE` with the
   exit code.
5. The job table is updated either way; visible via `/proc/uck/jobs`.

Commands are executed as `/bin/sh -c "<command>"` — via `call_usermodehelper`
in the kernel path and via `fork`+`execl` in `uck_execd`. Non-root jobs get
their credentials dropped first (`setpriv --reuid --regid --clear-groups` in the
kernel path, `setgid`/`initgroups`/`setuid` in `uck_execd`), and the command
string is never interpolated into another shell string, so there is no
double-quoting hazard — but the command *is* user text, which is worth knowing
if you expose `uckctl exec` to untrusted input.

### Shared Memory (DSM)

1. User `mmap()`s `/dev/uck` with **`region_id * PAGE_SIZE` as the offset** —
   the offset *is* the region id, and `uck_mmap` looks the region up by it. The
   mapping is flagged `VM_DONTEXPAND | VM_DONTDUMP | VM_DONTCOPY | VM_IO`.
2. Access check runs first: `uck_region_check_access()` against the region ACL
   (root always allowed, else owner/group/other bits). Failure is `-EACCES`.
3. Pages start unmapped. The first touch faults into `uck_fault`.
4. A **write fault in a degraded cluster is rejected outright** (`SIGBUS`) so
   divergent copies cannot appear while quorum is lost.
5. The fault handler checks the local RB-tree cache:
   - `IN_TRANSIT` → sleep on the entry's waitqueue until the fetch finishes.
   - `SHARED` + write → send synchronous invalidations to all alive peers, then
     promote to `EXCLUSIVE` and re-home the page to this node.
   - present otherwise → serve from cache.
6. Cache miss → allocate a NUMA-local page, mark the entry `IN_TRANSIT`, and try
   **batch prefetch first** (`uck_net_fetch_pages_batch` over the adaptive
   window). A partial batch is inserted, and only the still-missing pages fall
   back to `uck_net_fetch_page`.
7. The fetched page is inserted as `SHARED` (or `EXCLUSIVE` for a write), the
   latency histogram is updated, `UCK_EVENT_PAGE_FAULT` is dispatched, and the
   page is mapped. Subsequent accesses are served locally.

### Process Migration

1. `uck_migrate_process()` finds the pid, refuses if degraded or if the
   destination is local, and checks CPU-feature compatibility against the
   destination node (`-EOPNOTSUPP` on mismatch).
2. Every thread gets `SIGSTOP`; the migrator sleeps 100 ms.
3. `uck_checkpoint_process()` captures the leader's registers into the state
   header, serialises every VMA and FD (by path), captures every thread's
   registers, and CRC-32s the whole buffer.
4. `MIGRATE_REQ` is negotiated first — the destination replies `ACCEPT` or
   `REJECT` (reject when degraded).
5. `UCK_MSG_PROC_STATE` carries the serialised state, then one
   `UCK_MSG_PROC_PAGES` frame per anonymous page (each with its own CRC-32 in
   the header's `flags` field), then `MIGRATE_DONE`.
6. The destination reassembles, verifies both CRCs, writes
   `/run/uck/uck_migrate_state`, and launches `/usr/sbin/uck_restore` via
   `call_usermodehelper`.
7. `uck_restore` rebuilds the VMAs (anonymous ones `MAP_FIXED` at their original
   addresses; file-backed ones with `MAP_FIXED_NOREPLACE`, skipping `/dev`,
   `/proc`, pipes, sockets and anon-inodes), reopens FDs by path, restores
   registers with `setcontext()`, applies the seccomp filter and jumps.
8. On success the source's threads are `SIGKILL`ed. On any failure the source is
   `SIGCONT`ed and left running — a failed migration is not fatal.

## Wire Protocol

All nodes communicate over TCP. `uck.ko` listens on the port given to
`UCK_IOC_SET_NODE` (`UCK_PORT_DEFAULT` is 9999); `uck_netd` listens on 9998 and
forwards to `127.0.0.1:9999` by default. `UCK_PROTOCOL_VERSION` is **2**.

Every message is a fixed header followed by an optional payload:

```c
struct uck_msg_hdr {
    __u32 type;             /* enum uck_msg_type */
    __u32 src_node;         /* Sender's node ID */
    __u64 region_id;        /* Shared memory region (for page ops) */
    __u64 page_offset;      /* Offset within region (page-aligned) */
    __u32 payload_len;      /* Bytes following this header */
    __u32 flags;            /* Type-specific: e.g. per-page CRC-32 */
    __u32 epoch;            /* Cluster epoch for quorum/fencing */
};
```

The `epoch` field is the fencing mechanism: a receiver rejects any message whose
epoch is below its own current epoch (audited and counted as an auth error),
*except* for `NODE_ANNOUNCE`, `NODE_ANNOUNCE_ACK` and `EPOCH_UPDATE`, which are
allowed to carry a different epoch precisely so a returning or leading node can
synchronise it.

### Message types

`enum uck_msg_type` reserves a numeric family per subsystem, which is why the
values are spaced out:

| Family | Types |
|--------|-------|
| **Memory** (1–8) | `PAGE_REQ`, `PAGE_RESP`, `INVALIDATE`, `INVALIDATE_ACK`, `PAGE_WRITE_REQ`, `PAGE_WRITE_RESP`, `NODE_JOIN`, `NODE_JOIN_ACK` |
| **Batch pages** (10–11) | `BATCH_PAGE_REQ`, `BATCH_PAGE_RESP` |
| **Heartbeat** (20) | `HEARTBEAT` |
| **Migration** (30–36) | `MIGRATE_REQ`, `MIGRATE_ACCEPT`, `MIGRATE_REJECT`, `PROC_STATE`, `PROC_PAGES`, `MIGRATE_DONE`, `MIGRATE_FAIL`, and `MIGRATE_ABORT` (from family 81) |
| **Execution** (40–42) | `EXEC_REQ`, `EXEC_STARTED`, `EXEC_DONE` |
| **Join/leave** (50–53) | `NODE_ANNOUNCE`, `NODE_ANNOUNCE_ACK`, `NODE_LEAVE`, `NODE_LEAVE_ACK` |
| **Futex** (60–63) | `FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_WAKE_RESP`, `FUTEX_WAKE_ACK`, and `FUTEX_WAKE_NACK` (from family 80) |
| **cgroup** (70) | `CGROUP_STATS` |
| **Security** (80–81) | `FUTEX_WAKE_NACK`, `MIGRATE_ABORT` |
| **Quorum** (90) | `EPOCH_UPDATE` |

An unrecognised `type` closes the connection and is audited as an auth error, so
a version skew between nodes fails loudly rather than desyncing the stream.

Payload structs of note: `uck_exec_wire` / `uck_exec_result` (exec),
`uck_batch_page_req` (up to `UCK_BATCH_MAX_PAGES` offsets) /
`uck_batch_page_resp` (followed by `nr_pages * PAGE_SIZE`), `uck_node_announce`,
`uck_futex_req`, `uck_cgroup_stats`, and the migration set
`uck_proc_state_hdr` / `uck_thread_state` / `uck_vma_desc` / `uck_fd_desc`.

## Security Model

UCK is a prototype with a real security story, and the pieces are in different
places. Summary:

- **`/dev/uck` is mode `0666`.** `uck_devnode()` forces it, so any local user can
  open the device. This is deliberate and is made safe by the two rules below —
  but it does mean the device node alone grants nothing useful on its own.
- **The admin ioctls need `CAP_SYS_ADMIN`.** `SET_NODE`, `ADD_NODE`,
  `NODE_LEAVE`, `FORCE_NODE_STATE` and `EXECD_POLL` are gated; an unprivileged
  caller gets `-EPERM`, counted as an auth error and audited.
- **Regions carry their own ACL.** Every region is created `0600` owned by the
  creating uid/gid, and `uck_mmap` enforces it (`-EACCES` plus an audit record on
  denial). `UCK_IOC_SET_REGION_ACL` widens it, restricted to root or the region
  owner.
- **Quorum fences the minority.** In degraded mode the mutating ioctls, write
  faults, exec submissions and migrations are all rejected, and `MIGRATE_REQ` is
  answered with `REJECT`. Stale-epoch messages are dropped. Together these
  prevent split-brain divergence.
- **Peer traffic can be authenticated in userspace.** `uck_netd` performs an
  `"UCKT"` handshake (8-byte nonce + 32-byte HMAC-SHA256 over a shared PSK),
  rejects mismatches before forwarding a single byte, then encrypts both
  directions with an HMAC-SHA256 CTR stream. The kernel's own heartbeat is
  separately HMAC-SHA256 tagged with `cluster_secret`. Note the naming: the
  kernel parameter is `tls_enabled` and the APT index page says "TLS", but the
  cipher is HMAC-SHA256, not TLS 1.x.
- **Job execution leaves the kernel TCB.** With `uck_execd` running, jobs are
  forked and dropped to the submitting uid/gid there rather than run as root by
  `call_usermodehelper`.
- **Restored processes are seccomp-filtered.** `uck_restore` installs a
  `PR_SET_NO_NEW_PRIVS` + seccomp-bpf filter blocking `ptrace`, `mount`,
  `reboot`, `kexec_load` and `init_module` before jumping to the restored
  instruction pointer.
- **Everything security-relevant is audited.** Migrations, job submission,
  region create/destroy, node join/leave, ACL changes, auth failures, rate-limit
  violations, quorum transitions and epoch changes go into a 256-entry ring
  (`/proc/uck/audit`, mode `0400`) and into the kernel audit framework.
- **DoS surface is bounded.** Token buckets cap page requests per peer and
  ioctls per process; the memory controller caps cached pages and logs at
  70/80/90%.
- **One thing to keep in mind:** the exec command string comes from userspace
  and is handed to `/bin/sh -c`. `uckctl exec "…"` therefore has the same trust
  model as a shell — fine for an admin tool, not a sandbox.

## Development & Testing

```bash
make                 # build uck.ko + all eight tools (needs kernel headers)
make tools           # userspace tools only
make test            # run the godog BDD suite (delegates to tests/)
make clean           # remove module + tool artifacts
make install DESTDIR=/path/to/image
```

### BDD suite

`tests/` is a Go + [godog](https://github.com/cucumber/godog) suite: **46
scenarios across 9 feature files** (`architecture`, `concurrency`, `memory`,
`migration`, `networking`, `operational`, `reliability`, `scheduling`,
`security`). CI runs it against a **live** `uck.ko`
(`.github/workflows/ci.yml`, job `run-bdd-live`).

Requirements for a full pass:

- **root** (the suite insmod's the module, reads `/proc/uck`, and pkill's
  daemons),
- a built `uck.ko` — point at it with **`UCK_KO_PATH`**,
- `uck_execd` and `uck_netd` running (9999 for the kernel listener, 9998 for the
  proxy),
- a Linux host with kernel headers.

`UCK_SUBPROC_MODE` switches the Go helper into a subprocess mode used by the
`steps_test.go` unit tests.

What is *not* covered: `uck_rdma.c` (unreachable — the hardware probe is
hardcoded false), `arch/arm64` and `arch/riscv` (no CI job, and the
architecture feature explicitly requires `arch=x86_64`), and any benchmarking of
the throughput claims. See `tests/` for the current state.

### CI

`.github/workflows/ci.yml` builds the module against **6.1 (debian:bookworm),
6.6 (debian:trixie) and latest (debian:sid)**, builds and vets the Go tests, runs
the live BDD suite, and builds the `.deb` packages.
`deploy-apt.yml` publishes the APT repository to GitHub Pages.

## Target Environment

- **Kernel**: Linux **6.1 LTS through 6.19+**. See
  [Kernel Version Notes](#kernel-version-notes) for the shims that make this
  work and the CI matrix that proves it.
- **Arch**: **x86_64 is the only tested and shipped target.** `arch/arm64` and
  `arch/riscv` HALs exist, are real (register capture via `task_pt_regs`, cache
  maintenance, memory barriers) and are wired into `Kbuild` by `SRCARCH` — but
  they are untested, have no CI job, are not packaged
  (`ucksmp-tools` pins `Architecture: amd64`), and both report **zero** CPU
  features, so `uck_arch_features_compatible()` rejects every cross-ISA
  migration with `-EOPNOTSUPP`. `uck_proc.c` also hardcodes the x86-64 register
  set, and `uck_restore.c`'s `setcontext()` block is `#ifdef REG_RIP`-guarded —
  so on a non-x86 build a migration compiles and runs but restores no
  registers.
- **VMs**: QEMU with `-smp 2 -m 1024` and socket-based networking
- **Networking**: Private network (10.4.4.0/24), nodes on `.100` and `.101`

## Kernel Version Notes

The module builds on 6.1 through 6.19. The compatibility shims live at the top
of `uck_internal.h` and in `uck_main.c`:

| Kernel | Change | Shim |
|--------|--------|------|
| **6.2** | `devnode()` takes `const struct device *` | `uck_main.c` `#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)` |
| **6.3** | `vm_flags_set()` introduced | `uck_vm_flags_set()` macro |
| **6.4** | `class_create()` drops `THIS_MODULE` | `uck_class_create()` macro |
| **6.5** | `get_user_pages_remote()` loses its `vmas` argument | `uck_get_user_pages_remote()` macro |
| **6.19** | `kernel_bind()`/`kernel_connect()` take `struct sockaddr_unsized` | `uck_sockaddr_t` typedef |

Other portability notes that apply across versions:

- VMA iteration uses the maple tree (`struct vma_iterator` + `for_each_vma()`),
  not `vma->vm_next`.
- `sock_setsockopt()` takes `KERNEL_SOCKPTR()`, not `kernel_setsockopt()`.
- `nr_running()` is not exported to modules — approximated with
  `num_online_cpus()` (see the caveat under SMP Fork Distribution).
- `call_usermodehelper()` needs `<linux/umh.h>`.
- `find_task_by_vpid()` is not exported — use `find_vpid()` + `pid_task()`.
- The kretprobe target is `kernel_clone`, falling back to `_do_fork` on older
  kernels (`uck_hyper.c` tries both).
- Socket I/O issued from a user thread is offloaded to a workqueue, because the
  Go runtime's SIGURG preemption can otherwise make `kernel_recvmsg` fail with
  `-ERESTARTSYS` (`uck_net.c:uck_sock_run_io`).

CI proves this matrix: **6.1** (debian:bookworm), **6.6** (debian:trixie),
**latest** (debian:sid), with `fail-fast: false` so all three report.

## Limitations

- **Single-writer DSM**: a write promotes the page to `EXCLUSIVE` after a
  synchronous invalidation round, but there is no read-copy coherence and no
  write-back protocol. Concurrent writers to the same page from different nodes
  serialise through invalidation, not through a merge.
- **Migration is stop-copy**: `UCK_MAX_PRECOPY_ITERS` is 3, but the transfer loop
  breaks on the first iteration, so the whole address space is copied while the
  process is stopped. The "pre-copy converged in 1 iterations" line in dmesg is
  expected, not a bug.
- **x86-specific checkpoint**: `uck_proc.c` captures the x86-64 register set
  directly rather than through the HAL, and `uck_restore.c` only restores
  registers under `#ifdef REG_RIP`. `uck_arch_capture_regs()` exists on all
  three HALs but has no callers.
- **File descriptors**: reopened by path on the destination. Paths under
  `/dev`, `/proc`, and anything matching `pipe:`, `socket:` or `anon_inode:` are
  skipped, as are `/dev`- and `/proc`-backed VMAs.
- **RDMA is a stub**: `uck_rdma.c` hardcodes `rdma_hw_available = false` and
  falls through to TCP, so the RDMA branch of the fault handler is dead code.
  Batch prefetch over TCP is what actually speeds up page fetch.
- **Load balancing is approximate**: the runnable-task term is
  `num_online_cpus()` because `nr_running()` is not exported, and the I/O-wait
  term is a placeholder. Placement is load-aware but not run-queue-accurate.
- **Compile-time caps**: 16 nodes (`UCK_MAX_NODES`), 64 regions
  (`UCK_MAX_REGIONS`), 256 jobs (`UCK_MAX_JOBS`), 32 pages per batch, 16 jobs
  per query, 64 concurrent jobs in `uck_execd`, 16 pids per graceful leave, and
  a 16 MiB ceiling on the serialised migration state.
- **`uck_quorum_pct` does nothing yet**: the threshold is computed as
  `(total/2)+1` regardless of the parameter.
- **No tracepoints, no debugfs, no sysfs** — observability is `/proc/uck/*`,
  `dmesg` and the audit ring.
- **Prototype quality**: not production-hardened; intended for research and
  experimentation.

### Candidate follow-ups

- Real RDMA transport (or delete `uck_rdma.c` and stop implying one).
- Make `uck_quorum_pct` actually drive `quorum_threshold`.
- Route the checkpoint through `uck_arch_capture_regs()` so arm64/riscv can
  migrate, and drop the `#ifdef REG_RIP` in `uck_restore.c`.
- Genuine pre-copy migration (track dirty pages instead of stopping up front).
- Tracepoints for page-fault local/remote ratio, migration outcome, job outcome
  and the retry/drop counters.
- A `packaging/systemd` unit for `uck_execd` and `uck_netd` (only `uckd` has one
  today).

## License

GPL v2 (required for Linux kernel modules) — see [LICENSE](LICENSE).