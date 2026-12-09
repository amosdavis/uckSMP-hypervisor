# UCK SMP Hypervisor — Architecture

How `uck.ko` fits together. Every claim here cites a `file:line` you can check;
line numbers track the working tree as of 0.2.0.

Companions: [operations.md](operations.md) (module params, procfs, tuning),
[testing.md](testing.md) (the BDD suite), and the repo `README.md` (overview,
install, quick start).

---

## 1. The component model

`uck.ko` is **one** kernel module built from 21 translation units plus one
architecture-specific unit (`Kbuild:32-36`) — 22 objects in total:

```
uck-objs := uck_main.o    uck_region.o   uck_page.o     uck_net.o
            uck_heartbeat.o uck_sysinfo.o uck_migrate.o uck_load.o
            uck_exec.o    uck_hyper.o    uck_batch.o    uck_futex.o
            uck_cgroup.o  uck_rdma.o     uck_join.o     uck_audit.o
            uck_ratelimit.o uck_quorum.o uck_memctl.o   uck_subsys.o
            $(UCK_ARCH_OBJ)
```

`$(UCK_ARCH_OBJ)` is selected by `SRCARCH` (`Kbuild:5-11`):
`arch/x86_64/uck_arch.c`, `arch/arm64/uck_arch.c` or
`arch/riscv/uck_arch.c`. `Kbuild:23-29` also derives `MODULE_VERSION` from the
`VERSION` file at the repo root, so an out-of-tree
`make -C $KDIR M=$PWD modules` reports the same version as `make`.

Everything hangs off one global, `struct uck_state uck_state`
(`uck_main.c:39`, declared at `uck_internal.h:223`): the local node identity,
the peer table (`nodes[UCK_MAX_NODES]`, `uck_internal.h:124`), the region table
(`regions[UCK_MAX_REGIONS]`, `:127`), the job table (`jobs[UCK_MAX_JOBS]`,
`:151`), the error and latency counters, and every kthread pointer.

### What each unit owns

| Unit | Role |
|------|------|
| `uck_main.c` | char device (`/dev/uck`), `uck_mmap`, `uck_fault`, `uck_page_mkwrite`, the ioctl dispatcher, module init/exit |
| `uck_subsys.c/h` | the publish/subscribe subsystem registry |
| `uck_region.c` | region create/join/lookup and the per-region ACL |
| `uck_page.c` | the per-region RB-tree page cache (`uck_page_entry`) and its lifetime invariant |
| `uck_net.c` | TCP listener, page fetch/reply, invalidate, and the shared-message dispatcher `uck_handle_client` |
| `uck_batch.c` | multi-page fetch in one round trip + the adaptive prefetch list |
| `uck_rdma.c` | RDMA transport — **currently a stub** (`rdma_hw_available = false`, `uck_rdma.c:43`; "Placeholder" at `:116`) |
| `uck_heartbeat.c` | periodic `uck_node_stats` exchange with HMAC-SHA256; suspect/dead detection |
| `uck_quorum.c` | majority quorum + cluster-epoch fencing |
| `uck_memctl.c` | memory overcommit protection (page budget) |
| `uck_ratelimit.c` | per-node and per-process token buckets |
| `uck_audit.c` | the in-kernel audit ring + `/proc/uck/audit` |
| `uck_proc.c` | process checkpoint: register capture, VMA/FD/thread serialisation |
| `uck_migrate.c` | migration receive, staging file, `uck_restore` launch |
| `uck_hyper.c` | the kretprobe fork interception (the "SMP hypervisor") |
| `uck_load.c` | load-balancer kthread and migration policy |
| `uck_exec.c` | the remote-execution job table and local/remote dispatch |
| `uck_join.c` | dynamic node announce/ack/leave |
| `uck_cgroup.c` | per-node cgroup accounting and `/proc/uck/cgroup` |
| `uck_futex.c` | cross-node futex and the wake-ACK tracker |
| `uck_sysinfo.c` | most of `/proc/uck/*` |

The hardware abstraction layer is `arch/uck_arch.h`: seven operations
(`uck_arch_detect_features`, `uck_arch_features_compatible`,
`uck_arch_capture_regs`, `uck_arch_reg_state_size`, `uck_arch_flush_page`,
`uck_arch_mb`, `uck_arch_name`) plus an 11-bit `UCK_CPU_FEAT_*` mask used for
migration compatibility. `uck_arch_name()` returns `"x86_64"`
(`arch/x86_64/uck_arch.c:87`), `"arm64"` (`arch/arm64/uck_arch.c:71`) and
`"riscv"` (`arch/riscv/uck_arch.c:67`).

---

## 2. The subsystem framework

`uck_subsys.h` defines a minimal publish/subscribe layer: a
`struct uck_subsystem` with `name`, `priority`, optional `init`/`exit` and a
`notify(enum uck_event, void *)` callback; and nine events — `NODE_UP`,
`NODE_DOWN`, `NODE_SUSPECT`, `PAGE_FAULT`, `REGION_CREATE`, `REGION_DESTROY`,
`QUORUM_GAINED`, `QUORUM_LOST`, `SHUTDOWN` (`uck_subsys.h:16-26`).

`uck_subsys_register()` inserts in priority order, lower value first
(`uck_subsys.c:19`). `uck_subsys_notify_all()` deliberately takes **no lock** so
it is safe in page-fault and interrupt context, at the cost of tolerating a
briefly stale list (`uck_subsys.c:55`).

Nine subsystems are registered at init with these priorities:

| Subsystem | Priority | Registered at |
|-----------|----------|---------------|
| `core` | 0 | always (`uck_main.c:995`) |
| `heartbeat` | 10 | unless `enabled_subsys` excludes it (`:996-997`) |
| `quorum` | 20 | unless excluded (`:1022-1023`) |
| `memctl` | 30 | unless excluded (`:1025-1026`) |
| `exec` | 40 | unless excluded (`:1033-1034`) |
| `hyper` | 50 | unless excluded, and only if `uck_hyper_init()` succeeds (`:1041-1045`) |
| `futex` | 60 | unless excluded (`:1049-1050`) |
| `cgroup` | 70 | unless excluded (`:1054-1055`) |
| `loadbal` | 80 | unless excluded (`:1058-1059`) |

Two consequences worth knowing:

* **`enabled_subsys` gates registration, not just events.** A subsystem that is
  not registered receives no `uck_subsys_notify_all()` — but its *own* kthread
  is started by its `*_init()`, and several of these `if
  (uck_subsys_enabled(...))` branches wrap only the `*_init()` call
  (`:996-997`, `:1022-1023`, `:1025-1026`, `:1049-1050`, `:1054-1055`,
  `:1058-1059`). So `enabled_subsys=futex` today still starts the futex
  subsystem; it just stops it receiving events. Read `/proc/uck/config` →
  `subsystems:` to see what is actually registered
  (`uck_subsys_list_names()`, printed at `uck_sysinfo.c:253`).
* **Every `notify` callback is currently `uck_generic_notify`**, which only
  does a `pr_debug` (`uck_main.c:80-84`). The framework is real; the
  subscribers are not yet. The event *sites* are: `UCK_EVENT_PAGE_FAULT` when a
  fault is served (`uck_main.c:428`, `:501`), `UCK_EVENT_REGION_CREATE`/
  `DESTROY` (`uck_region.c:49`, `:97`), and `UCK_EVENT_SHUTDOWN`
  (`uck_main.c:1091`).

---

## 3. The character device and the ioctl surface

`/dev/uck` is registered in `uck_init()` (`uck_main.c:941`):
`alloc_chrdev_region` (`:952`) → `cdev_init`/`cdev_add` →
`uck_class_create`/`device_create` (`:967-980`). `uck_fops` exposes `open`,
`release`, `mmap` and `unlocked_ioctl` (`uck_main.c:931-937`). The `devnode`
callback forces mode **0666** (`uck_main.c:115-128`), so the *device node* is
world read/write and the real access control lives in the ioctls and the
per-region ACL.

`uck_release` calls `uck_execd_release(filp)` (`uck_main.c:605-609`), which is
how `uck_execd` registers itself as the execution daemon and how it is
unregistered on close (`uck_exec.c:107`).

All **16 ioctls** are defined at `uck.h:333-348`:

| ioctl | Dir | Payload | Notes |
|-------|-----|---------|-------|
| `UCK_IOC_SET_NODE` | W | `uck_node_info` | sets local identity, starts the listener, then heartbeat + loadbal (`uck_main.c:715-737`) |
| `UCK_IOC_ADD_NODE` | W | `uck_node_info` | |
| `UCK_IOC_CREATE_REGION` | W | `uck_region_info` | size must be non-zero and page-aligned (`:752-754`) |
| `UCK_IOC_JOIN_REGION` | W | `uck_region_info` | currently aliases create (`uck_region.c:54`) |
| `UCK_IOC_GET_STATUS` | R | `uck_node_info` | ORs in `SUSPECT`/`ALIVE` (`uck_main.c:886-898`) |
| `UCK_IOC_MIGRATE_PROC` | W | `uck_migrate_req` | |
| `UCK_IOC_GET_CLUSTER` | R | `uck_cluster_info` | |
| `UCK_IOC_REMOTE_EXEC` | R/W | `uck_remote_exec_req` | the job id comes back in `dest_node` (`:795-806`) |
| `UCK_IOC_GET_JOBS` | R/W | `uck_job_query` | |
| `UCK_IOC_ENABLE_SMP` | W | `uck_smp_req` | opts a pid into fork distribution; `pid == 0` means self |
| `UCK_IOC_FUTEX` | R/W | `uck_futex_req` | |
| `UCK_IOC_NODE_LEAVE` | IO | — | graceful departure (`uck_join.c`) |
| `UCK_IOC_GET_CGROUP` | R | `uck_cgroup_stats` | |
| `UCK_IOC_SET_REGION_ACL` | W | `uck_region_acl` | root or the region owner only (`uck_main.c:862-883`) |
| `UCK_IOC_FORCE_NODE_STATE` | W | `uck_node_info` | test / fault injection |
| `UCK_IOC_EXECD_POLL` | R/W | `uck_execd_req` | `uck_execd`'s job queue |

`uck_ioctl` applies two **cross-cutting gates** before the dispatch switch:

1. **Rate limit.** `uck_ratelimit_check_ioctl()`; over budget → `-EBUSY`
   (`uck_main.c:662-666`).
2. **Quorum fencing.** While `uck_quorum_is_degraded()`, the eight mutating
   ioctls (`CREATE_REGION`, `JOIN_REGION`, `MIGRATE_PROC`, `REMOTE_EXEC`,
   `ENABLE_SMP`, `FUTEX`, `NODE_LEAVE`, `SET_REGION_ACL`) return `-EACCES`, so a
   minority partition cannot diverge (`uck_main.c:673-692`).
3. **Capability gate.** `SET_NODE`, `ADD_NODE`, `NODE_LEAVE`,
   `FORCE_NODE_STATE` and `EXECD_POLL` require `CAP_SYS_ADMIN`, else `-EPERM`
   plus an `auth` audit record (`uck_main.c:695-710`).

Anything else returns `-ENOTTY` (`uck_main.c:924-925`).

`uck_mmap` (`uck_main.c:611-657`) encodes the region id in `vm_pgoff`: a
process does `mmap(NULL, size, …, fd, region_id * PAGE_SIZE)`. It resolves the
region, enforces the size, checks the ACL (logging an `acl` audit record on
denial), sets `VM_DONTEXPAND|VM_DONTDUMP|VM_DONTCOPY|VM_IO`, installs
`uck_vm_ops`, and records the region's `mapping`/`mmap_pgoff`. Nothing is
pre-populated.

---

## 4. The DSM fault path

`uck_vm_ops` is `.fault = uck_fault` and `.page_mkwrite = uck_page_mkwrite`.

`uck_fault` (`uck_main.c:175-503`), in order:

1. Reject a fault past the end of the region with `SIGBUS` (`:195-199`).
2. **Degraded quorum**: a *write* fault is rejected with `SIGBUS` so divergent
   copies cannot be created in a minority partition; read faults still serve
   from cache (`:203-214`).
3. Take `region->lock` and look the page up in the region's RB tree
   (`uck_page_lookup`, `uck_page.c:51`).
4. **If the entry is `UCK_PAGE_IN_TRANSIT`**, drop the lock and
   `uck_wait_in_transit()` (`uck_main.c:153-171`) — a *bounded*, interruptible
   wait (`UCK_FAULT_WAIT_MS = 2000`, `:139`) whose predicate also watches
   `uck_state.shutting_down`. On expiry it returns `VM_FAULT_NOPAGE` (the fault
   is retryable); on a signal it returns `VM_FAULT_SIGBUS` (`:222-250`). This is
   what stops a partitioned peer, or a module unload, hanging the faulting
   thread forever.
5. A **write fault on a `UCK_PAGE_SHARED`** page runs the coherence step: mark
   `IN_TRANSIT`, unlock, `uck_invalidate_remote_copies()` (a synchronous
   `UCK_MSG_INVALIDATE` to every alive peer, `:510-528`), relock, promote to
   `UCK_PAGE_EXCLUSIVE` (`:281-319`). The lock is dropped around the
   invalidation specifically to avoid distributed deadlock.
6. A hit with a resident page is served straight from cache (`:322-328`).
7. **A miss** allocates an entry (`uck_page_alloc_entry`), checks the memory
   budget via `uck_memctl_can_alloc(1)`, and allocates a NUMA-local page
   (`:330-351`).
8. **Fetch.** If `uck_rdma_available()`, use RDMA (`:371-374`) — but that flag
   is a hardcoded `false`, so in practice the TCP path always runs. Otherwise
   build a prefetch list with `uck_build_prefetch_list()` and try
   `uck_net_fetch_pages_batch()`; on a full round trip the whole window is
   installed and the fault returns (`:375-447`). Anything shorter — an error or
   a partial fill — falls through to the single-page `uck_net_fetch_page()`,
   which has its own 3-attempt retry with 100/200/400 ms backoff (`:361-369`,
   `:444-447`).
9. Record a **latency histogram bucket** (8 power-of-two buckets from 16 µs,
   `:414-427` and `:474-485`; surfaced by `/proc/uck/latency`), publish the
   page, notify `UCK_EVENT_PAGE_FAULT`, and return.

`uck_page_mkwrite` (`uck_main.c:531-598`) is the write-notify half: it honours
degraded quorum, returns `NOPAGE` when the cached page is not the one being
written, and performs the `SHARED → EXCLUSIVE` downgrade only when needed.

### Batch transfer and the adaptive prefetch window

`uck_build_prefetch_list` (`uck_batch.c:301`) always puts the faulting page
first, then extends forward over pages that are neither cached nor owned by a
different node. The window is **per region and adaptive**: a sequential run of
more than four faults doubles `region->prefetch_window` (`uck_batch.c:326-331`),
a non-sequential fault halves it (`:334-335`). The floor is
`UCK_PREFETCH_WINDOW = 8` (`uck.h:29`) and the ceiling is
`UCK_BATCH_MAX_PAGES = 32` (`uck.h:28`), which is also the maximum number of
page offsets in one `uck_batch_page_req`. The current value is initialised at
`uck_main.c:949` and published as `prefetch_window` in `/proc/uck/config`
(`uck_sysinfo.c:274`).

`uck_net_fetch_pages_batch` (`uck_batch.c:22`) allocates the pages first, sends
one `UCK_MSG_BATCH_PAGE_REQ`, reads a `uck_batch_page_resp` header and then
`nr_pages` page payloads, and only *then* takes `region->lock` to insert them —
a deliberate ordering to respect the lock hierarchy. The server side is
`uck_handle_batch_page_req` (`uck_batch.c:211`), which sends a zero page for
anything it does not have and downgrades an `EXCLUSIVE` page to `SHARED` (with
an `unmap_mapping_range` so remote CPUs re-fault it).

### Page-entry lifetime

`uck_page.c` documents the invariant at the top of the file: the RB tree holds
the entry's reference, `uck_page_alloc_entry()` hands that reference back to the
caller (`uck_page.c:87`, `kref_init` at `:103`), and every other caller either
hands it back or holds it only under `region->lock`. Because the tree's
reference is the last one standing, teardown (`uck_page_free_all`,
`uck_page.c:141`) can free every entry unconditionally, so an entry's address
stays valid for a long-lived `mmap` instead of being freed out from under it.

### Lock ordering

Documented at `uck_internal.h:52` and load-bearing:

```
1. uck_state.lock               (global state)
2. region->lock                 (per-region)
3. uck_state.jobs_lock          (job table)
4. uck_state.nodes[i].sock_lock (per-node socket)
5. page tree spinlock
```

Never hold a socket lock while acquiring `uck_state.lock`; never hold a region
lock while acquiring `uck_state.lock`; no network I/O under spinlocks. The BDD
suite has a lockdep scenario that exercises it
(`tests/features/concurrency.feature`).

---

## 5. Fork interception — the "SMP hypervisor"

`uck_hyper.c` registers a **kretprobe** on `kernel_clone` (falling back to
`_do_fork` on older kernels) plus one on `do_exit` (`uck_hyper.c:414`, `:420`,
`:432`; torn down at `:462-464`).

1. A process opts in with `UCK_IOC_ENABLE_SMP`, which calls
   `uck_hyper_register_pid()` (`uck_hyper.c:93`) and adds it to a 256-bucket
   hashtable (`UCK_TRACKED_HASH_BITS 8`, `:62-63`).
2. `uck_fork_entry` records the parent pid in the kretprobe instance data;
   `uck_fork_handler` (`uck_hyper.c:293`) reads the return value with
   `regs_return_value()` and ignores `<= 0` — i.e. failures, and the child's own
   view of the world.
3. `uck_hyper_should_distribute()` (`uck_hyper.c:222`) decides: it requires an
   initialised cluster with peers, requires quorum, and requires the parent (or
   its thread-group leader) to be tracked. It registers the child too, and
   **keeps the first fork local** — only `fork_count > 1` is distributed.
4. `uck_hyper_pick_node()` chooses a destination, and because a probe cannot
   block, `uck_hyper_schedule_migration()` (`uck_hyper.c:358`, called from
   `:318`) queues the real work on a dedicated workqueue.

`max_tasks_per_node` (`uck_hyper.c:44-46`, default 0 = unlimited) is the cap
that keeps forks local when a node is full.

The receiving side is `uck_migrate.c`: incoming state is validated (payload
size bounded by `sizeof(struct uck_proc_state_hdr)` and 16 MiB,
`uck_migrate.c:186-198`), written to **`/run/uck/uck_migrate_state` mode 0600**
(`uck_write_state_file`, `:81`, `filp_open` at `:88`), and `/usr/sbin/uck_restore`
is launched with `call_usermodehelper(…, UMH_WAIT_EXEC)` (`:131`, `:146`). The
stub rebuilds the process from `mmap` + `setcontext`, re-opens file-backed
descriptors **by path**, and installs a seccomp-bpf filter blocking `ptrace`,
`mount`, `reboot` and `kexec_load` (`uck_apply_seccomp_filter`,
`uck_restore.c:36`).

---

## 6. The migration pipeline

Sender side: `uck_proc.c` captures registers (`uck_arch_capture_regs`), walks
the VMA maple tree, and serialises FDs and threads into
`uck_proc_state_hdr` + descriptors + pages. That header carries the source node,
pid, VMA/page counts, the full x86_64 `pt_regs` subset (RIP/RSP plus all GPRs
and CS/SS), the FD/thread counts and a **CRC-32** of the payload
(`uck.h:275`).

Compatibility check: `uck_arch_features_compatible()` requires
`(src & dst) == src`, so a node missing a feature the source used rejects the
migration (`arch/uck_arch.h`, `arch/x86_64/uck_arch.c:48`). That is what the
"destination lacks AVX" scenario tests.

Receiver side: `uck_handle_proc_state` (`uck_migrate.c:177`) → staging file →
`uck_launch_restored_process` (`:131`, called at `:347`). A failure replies
`UCK_MSG_MIGRATE_ABORT` and frees the incoming record; a CRC mismatch aborts
rather than restoring corrupt state.

The load balancer drives the same pipeline automatically:
`LOAD_THRESHOLD_PCT = 150`, i.e. migrate away when local load exceeds 1.5× the
cluster average (`uck_load.c:21`, tested at `:174-178`). `uck_pick_migratable()`
(`uck_load.c:95`) only picks UCK-tracked, single-threaded, non-session-leader
user processes and deliberately skips `uckd`/`uck_test` so the infrastructure
itself does not wander. The balancer kthread is started at `uck_load.c:216`.

---

## 7. The wire protocol

Everything is TCP. Two ports matter:

* **9999** — `uck.ko`'s own kernel listener, bound by
  `uck_net_start_listener()` (`uck_net.c:586`) with `SO_REUSEADDR` (`:602`) and
  a backlog of 16 (`kernel_listen`, `:619`). The port comes from
  `uckd --port` (default 9999, `UCK_PORT_DEFAULT` at `uck.h:23`).
* **9998** — `uck_netd`'s userspace proxy, which authenticates and relays to the
  kernel listener (`uck_netd.c:430-440`).

Each accepted connection gets a kthread running `uck_handle_client`
(`uck_net.c:396`, started at `:570`): read a `uck_msg_hdr`, rate-limit it per
source node (`:409`), validate the cluster epoch (`:421`), then dispatch.
`uck_drain_payload` (`uck_net.c:382`, used at `:430` and `:480`) keeps the
shared connection framed — this matters because **the connection is shared and
multi-useful**, so one handler returning early without draining its payload
desynchronises every message after it.

`struct uck_msg_hdr` (`uck.h:259-268`) is 40 bytes:

```c
struct uck_msg_hdr {
    __u32 type;          /* enum uck_msg_type */
    __u32 src_node;
    __u64 region_id;
    __u64 page_offset;   /* page-aligned */
    __u32 payload_len;   /* bytes following the header */
    __u32 flags;
    __u32 epoch;         /* cluster epoch, for fencing */
};
#define UCK_MSG_HDR_SIZE sizeof(struct uck_msg_hdr)   /* uck.h:269 */
```

Message types (`enum uck_msg_type`, `uck.h:142`) are grouped by numeric range:

| Range | Types |
|-------|-------|
| 1-8 | `PAGE_REQ`, `PAGE_RESP`, `INVALIDATE`, `INVALIDATE_ACK`, `PAGE_WRITE_REQ`, `PAGE_WRITE_RESP`, `NODE_JOIN`, `NODE_JOIN_ACK` |
| 10-11 | `BATCH_PAGE_REQ`, `BATCH_PAGE_RESP` |
| 20 | `HEARTBEAT` |
| 30-36 | `MIGRATE_REQ`/`ACCEPT`/`REJECT`, `PROC_STATE`, `PROC_PAGES`, `MIGRATE_DONE`, `MIGRATE_FAIL` |
| 40-42 | `EXEC_REQ`, `EXEC_STARTED`, `EXEC_DONE` |
| 50-53 | `NODE_ANNOUNCE`, `NODE_ANNOUNCE_ACK`, `NODE_LEAVE`, `NODE_LEAVE_ACK` |
| 60-63 | `FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_WAKE_RESP`, `FUTEX_WAKE_ACK` |
| 70 | `CGROUP_STATS` |
| 80-81 | `FUTEX_WAKE_NACK`, `MIGRATE_ABORT` |
| 90 | `EPOCH_UPDATE` |

`UCK_PROTOCOL_VERSION` is **2** (`uck.h:31`), reported by `/proc/uck/config` and
by `uckctl --version`.

Epoch fencing: every message carries `hdr.epoch`; `uck_handle_client` rejects
one that fails `uck_epoch_validate()` unless the type is
`NODE_ANNOUNCE`/`NODE_ANNOUNCE_ACK`/`EPOCH_UPDATE` (`uck_net.c:418-431`). That
is what lets a partitioned node rejoin without resurrecting stale state.

---

## 8. Userspace

Eight binaries, all built by `make tools` (`Makefile:79`):

| Tool | Role |
|------|------|
| `uckd` | configures the module by ioctl: `--node-id`, `--ip`, `--port`, `--remote ID:IP:PORT`, `--create-region ID:SIZE`, `--join-region ID:SIZE:OWNER`, `--daemon`, `-f/--foreground` (`uckd.c:77-85`, `:120`). Flags only — there is no config file, which is why `packaging/systemd/uckd.defaults` exists |
| `uckctl` | `status`, `nodes`, `jobs`, `stats [entry…]`, `exec`, `migrate`, `version` (`uckctl.c:212-262`) |
| `uck_smp` | registers the process for SMP distribution, then execs the target (`uck_smp.c:1-45`) |
| `uck_run` | `-n <node>`, `-p <N>`, `jobs`, `wait <job>` (`uck_run.c:1-40`) |
| `uck_test` | 64 MB DSM read/write check on region 1 (`uck_test.c:26-28`) |
| `uck_restore` | the migration restore stub, plus `--test-seccomp` and `--validate-only` (`uck_restore.c:1-12`) |
| `uck_execd` | privilege-separated execution daemon; polls `UCK_IOC_EXECD_POLL`, `setuid`s to the requesting user (`drop_privileges`, `uck_execd.c:114`) and `execl("/bin/sh", "sh", "-c", command)` (`:175`). Tracks at most `UCK_EXECD_MAX_JOBS = 64` (`:32`) |
| `uck_netd` | authenticated proxy: HMAC-SHA256 handshake (`"UCKT"` + 8-byte nonce + 32-byte tag; `"UCKA"` + 32-byte ack, `uck_netd.c:35-36`) over a shared PSK (`:276`), then an HMAC-SHA256-CTR stream cipher (`:255`) |

Two daemons, one trust story: `uckd` talks to the kernel directly over
`/dev/uck`; `uck_netd` is the *peer-facing* path, so unauthenticated peers never
reach the kernel TCB.

Local job execution never interpolates the command into a shell string:
`uck_local_exec_thread` (`uck_exec.c:304`) builds an argv array and, for
non-root jobs, prefixes `/usr/bin/setpriv --reuid U --regid G --clear-groups --`
(`:320`) before `/bin/sh -c`, then waits with
`call_usermodehelper(…, UMH_WAIT_PROC)` (`:348`).

---

## 9. Kernel-version compatibility

The module builds on 6.1 LTS through 6.19+. The shims live in `uck_internal.h`
and one place in `uck_main.c`:

| Concern | Shim |
|---------|------|
| `vm_flags_set()` added in 6.3 | `uck_vm_flags_set()` (`uck_internal.h:25`) |
| `class_create()` gained a single argument in 6.4 | `uck_class_create()` (`:30`) |
| `get_user_pages_remote()` dropped `vmas` in 6.5 | `uck_get_user_pages_remote()` (`:37`) |
| `kernel_bind`/`kernel_connect` switched to `struct sockaddr_unsized` in 6.19 | `uck_sockaddr_t` (`:46`) |
| `devnode()` prototype gained `const struct device *` in 6.2 | `uck_devnode` (`uck_main.c:115`, `:117`) |

CI builds all of it on 6.1 (bookworm), 6.6 (trixie) and sid
(`.github/workflows/ci.yml:66-78`).

---

## 10. Known limits (as of 0.2.0)

* **RDMA is a stub.** `uck_rdma_available()` is always false, so the RDMA
  branch in `uck_fault` is dead code today.
* **Single-threaded migration only**; file descriptors are re-opened by path,
  so pipes, sockets and anonymous descriptors are skipped.
* **Compile-time caps**: 16 nodes, 64 regions, 256 jobs, 32 pages per batch
  (`uck.h:21`, `:22`, `:114`, `:28`), and 64 jobs in `uck_execd`
  (`uck_execd.c:32`).
* **`nr_running` is an approximation** — `nr_running()` is not exported to
  modules, so the heartbeat reports `num_online_cpus()` (`uck_heartbeat.c:78`)
  and the load balancer's task-density term is driven by that constant.
* **`/proc/uck/audit` is mode 0400** (`uck_audit.c:102`), so it is root-read
  only; every other `/proc/uck` entry is 0444.
* **arm64 and riscv HALs exist and compile** but are neither packaged nor
  tested by CI (`Architecture: amd64` in `debian/control:21`).
* No tracepoints, debugfs or sysfs interface — diagnostics are procfs, `dmesg`
  and `/proc/uck/audit`.