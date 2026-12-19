# UCK SMP Hypervisor — Operations

Running, tuning and reading a live cluster. Companions:
[architecture.md](architecture.md), [testing.md](testing.md), and the repo
`README.md`.

---

## 1. Bringing a cluster up

`uck.ko` must be loaded before anything else; `uckd` then configures it purely
by ioctl.

```bash
insmod uck.ko                 # or: modprobe uck  (DKMS installs it)
/usr/sbin/uckd \
  --node-id 1 --ip 10.4.4.100 --port 9999 \
  --remote 2:10.4.4.101:9999 \
  --create-region 1:67108864 \
  --daemon &
```

`uckd`'s options (`uckd.c:77-85`): `--node-id N`, `--ip ADDR`, `--port PORT`
(default 9999), `--remote ID:IP:PORT` (repeatable), `--create-region ID:SIZE`,
`--join-region ID:SIZE:OWNER`, `--daemon`, `-f/--foreground`, `-h/--help`.
There is **no config file** — `uckd` takes flags only. That is why
`packaging/systemd/uckd.service` exists: it expands a `/etc/default/uckd`
environment file into the command line
(`packaging/systemd/uckd.defaults`).

Under systemd the unit runs `uckd -f` deliberately: `-f` skips `daemon(0,0)`,
which would otherwise redirect stdout to `/dev/null` and lose every
"configuration complete" line from journald. `packaging/systemd/` holds
`uckd.service`, `uckd.defaults`, `uck-netd.service`, `uck-netd.defaults` and
`uck-execd.service`.

`UCK_IOC_SET_NODE` is what actually starts the machinery: it sets the local
identity, calls `uck_net_start_listener()`, and only then starts the heartbeat
and load-balancer threads (`uck_main.c:715-737`). Until it has run, the module
is loaded but inert — `UCK_IOC_GET_STATUS` reports neither `ALIVE` nor
`SUSPECT`.

Verify:

```bash
uckctl status                 # cluster summary
uckctl nodes                  # per-node table
uckctl stats config           # protocol version, arch, epoch, quorum state
cat /proc/uck/nodes
```

`uckctl`'s commands (`uckctl.c:212-262`): `status`, `nodes`, `jobs`,
`stats [entry…]`, `exec <command…>`, `migrate <pid> <node>`, `version`.
`stats` with no entry dumps everything; entries are `pages`, `latency`,
`errors`, `migrations`, `config`, or any other `/proc/uck` name.

---

## 2. Module parameters

Every parameter is `0644` except `cluster_secret` (`0600` — it is a secret), so
all of them are writable at runtime and take effect without a module reload.
Read them under `/sys/module/uck/parameters/`.

| Parameter | Type | Default | Scope | Source |
|-----------|------|---------|-------|--------|
| `enabled_subsys` | string | `all` | `0444` — **load-time only** | `uck_main.c:43` |
| `tls_enabled` | bool | `true` | `0644` | `uck_main.c:49` |
| `heartbeat_interval_ms` | uint | `2000` | `0644` | `uck_heartbeat.c:24` |
| `cluster_secret` | string | `uck-default-secret-change-me` | `0600` | `uck_heartbeat.c:30` |
| `max_tasks_per_node` | uint | `0` (unlimited) | `0644` | `uck_hyper.c:44` |
| `uck_max_pages_pct` | ulong | `80` | `0644` | `uck_memctl.c:18` |
| `max_pages` | ulong | `0` (use the percentage) | `0644` | `uck_memctl.c:25` |
| `uck_quorum_pct` | uint | `50` | `0644` | `uck_quorum.c:19` |
| `uck_page_req_rate` | uint | `1000` per node per second | `0644` | `uck_ratelimit.c:37` |
| `uck_ioctl_rate` | uint | `10000` per process per second | `0644` | `uck_ratelimit.c:39` |

Notes that matter in practice:

* **`enabled_subsys` is `0444`** because `uck_subsys_enabled()` is consulted
  during `uck_init()` and again when a node is configured; it is read as a
  comma-separated list, and `"all"` (or an empty value) means everything
  (`uck_main.c:61-81`). Recognised names: `core`, `heartbeat`, `quorum`,
  `memctl`, `exec`, `hyper`, `futex`, `cgroup`, `loadbal`.
* **`max_pages` overrides `uck_max_pages_pct`** when non-zero
  (`uck_memctl.c:22-27`). `uck_memctl_can_alloc()` reads the override with
  `READ_ONCE`, so setting either at runtime is race-free.
* **`max_tasks_per_node`** falls back to `uck_state.max_tasks_per_node` when 0
  (`uck_get_max_tasks_per_node`, `uck_hyper.c:48-55`).
* **`heartbeat_interval_ms`** is the heartbeat period; the failure-detection
  budget is three missed beats (`uck_heartbeat.c:165-190`), not
  `UCK_HEARTBEAT_TIMEOUT_MS`. Changing it at runtime is exercised by the
  "Live parameter updates" scenario in `tests/features/operational.feature`.
* **`cluster_secret`** is the HMAC-SHA256 key for heartbeat auth
  (`uck_compute_hmac`, `uck_heartbeat.c:34`) and its default value is the same
  string `uck_netd` uses as its PSK (`uck_netd.c:276`) and
  `UCK_DEFAULT_PSK` in the test helpers (`tests/helpers/uck_common.go:27`).
  Change one, change the other.

```bash
# Runtime tuning
echo 500 | sudo tee /sys/module/uck/parameters/heartbeat_interval_ms
echo 16  | sudo tee /sys/module/uck/parameters/max_tasks_per_node
echo 60  | sudo tee /sys/module/uck/parameters/uck_quorum_pct

# Load-time subsystem selection
sudo insmod uck.ko enabled_subsys=core,heartbeat,quorum,memctl
```

---

## 3. `/proc/uck/*`

The whole interface is procfs. `/proc/uck` itself is created by
`uck_sysinfo_init()` (`uck_sysinfo.c:281`), and — since the init error path was
fixed — a failed `proc_mkdir` is now **fatal** to module load (`uck_main.c`
`err_sysinfo` label), because the audit ring, cgroup table, futex table and job
list are all only reachable through it.

| File | Mode | Contents |
|------|------|----------|
| `nodes` | 0444 | `NODE CPUs TOTAL_MEM FREE_MEM LOAD RUNNING ALIVE`; memory in kB; the local row's ALIVE column reads `local` |
| `cpuinfo` | 0444 | `Cluster CPUs`, `Active Nodes`, `Total Running` |
| `meminfo` | 0444 | `ClusterTotal`, `ClusterFree` (kB), `ClusterNodes` |
| `status` | 0444 | one-line cluster summary: nodes, CPUs, total/free MB, running |
| `jobs` | 0444 | `JOB NODE STATE EXIT COMMAND`; states `empty/pending/running/done/failed`, command truncated to 30 chars |
| `latency` | 0444 | page-fetch latency histogram, 8 power-of-two buckets from `<16 µs` |
| `pages` | 0444 | `Total allocated`, `Shared`, `Exclusive`, `In-transit` |
| `errors` | 0444 | `auth`, `migrate`, `ratelimit`, `futex`, `page_fault`, `page_fetch` |
| `migrations` | 0444 | `total`, `failed` |
| `config` | 0444 | `protocol_version`, `arch`, `cpu_features`, `cluster_epoch`, `quorum_state`, `heartbeat_interval_ms`, `tls_enabled`, `max_tasks/node`, `max_pages`, `prefetch_window`, `subsystems` |
| `audit` | **0400** | ring buffer of 256 audit records, newest first: `[timestamp_ns] event: message` |
| `cgroup` | 0444 | per-node cgroup usage plus a `--- TOTAL ---` row (tasks, CPU ms, memory MB) |
| `futex` | 0444 | cross-node futex waiter state |

Three of these are worth reading when something is wrong:

* **`config` → `quorum_state`**: `active` or `degraded`. A `degraded` node
  rejects all eight mutating ioctls with `-EACCES` and all write faults with
  `SIGBUS`.
* **`errors`**: `page_fetch` climbing means the owning peer is unreachable;
  `auth` climbing means either a capability failure or an epoch mismatch.
* **`audit`**: only root can read it (mode 0400, `uck_audit.c:102`). It records
  `acl` denials, `auth` denials, `quorum` rejections, epoch updates and futex
  timeouts.

The first nine entries are created by `uck_sysinfo.c:284-306`; `audit`,
`cgroup` and `futex` are created by their own subsystems
(`uck_audit.c:102`, `uck_cgroup.c:183`, `uck_futex.c:472`). `uckctl stats
<name>` reads any of them through the same `cat` path.

---

## 4. Runtime tunables that are *not* module parameters

| Knob | Value | Where |
|------|-------|-------|
| Prefetch window, initial | `UCK_PREFETCH_WINDOW` = 8 pages | `uck.h:29`; seeded at `uck_main.c:949` |
| Prefetch window, ceiling | `UCK_BATCH_MAX_PAGES` = 32 | `uck.h:28` |
| Prefetch adaptation | grow after 4+ sequential faults, shrink on any non-sequential fault | `uck_batch.c:326-335` |
| Fault wait on `IN_TRANSIT` | `UCK_FAULT_WAIT_MS` = 2000 ms | `uck_main.c:139` |
| Wake-ACK timeout | `UCK_WAKE_ACK_TIMEOUT_MS` = 5000 ms | `uck_futex.c:159` |
| Load-balancer trigger | `LOAD_THRESHOLD_PCT` = 150 (1.5× cluster average) | `uck_load.c:21` |
| Rate-limit slot table | `UCK_RATELIMIT_SLOTS` = 128 | `uck_ratelimit.c:27` |
| Audit ring | `UCK_AUDIT_RING_SIZE` = 256 | `uck_audit.c:16` |
| Migration staging file | `/run/uck/uck_migrate_state`, mode 0600 | `uck_migrate.c:88` |
| Listener backlog | 16 | `uck_net.c:619` |

The prefetch window is **per region and adaptive**, so it is not a knob you set
— you observe it in `/proc/uck/config` → `prefetch_window` and infer the access
pattern from it.

---

## 5. Failure modes and what you will see

| Symptom | Cause | Evidence |
|---------|-------|----------|
| Write faults return `SIGBUS`, reads fine | node is in a minority partition | `config` → `quorum_state: degraded`; mutating ioctls return `-EACCES`; `audit` has `quorum` records |
| `uckctl exec` prints `-EBUSY` | per-process ioctl token bucket exhausted | `errors` → nothing directly; `dmesg` says "ioctl rate limit exceeded" |
| Page faults stall, then succeed | batch prefetch fell back to the single-page path | `latency` skewed to the high buckets; `pages` → `In-transit` non-zero |
| A fault hangs for ~2 s then retries | another thread was mid-transition and the wait expired | `pr_warn_ratelimited("uck: fault wait on page … timed out")`; `errors` → `page_fault` |
| Peer marked `no` in `/proc/uck/nodes` | 3 consecutive missed heartbeats | `nodes` ALIVE column; `audit`/`dmesg` |
| Futex wake never lands | target node partitioned | `/proc/uck/futex`; `errors` → `futex`; a `UCK_MSG_FUTEX_WAKE_NACK` after 5 s |
| Migration aborts | CRC mismatch or a peer that dropped the connection | `migrations` → `failed`; `dmesg` |
| `/proc/uck` missing entirely | module loaded without `/proc/uck` being created | module load now fails outright rather than loading silently incomplete |

Shutdown is deliberately ordered (`uck_exit`, `uck_main.c:1088`): it sets
`shutting_down`, notifies `UCK_EVENT_SHUTDOWN`, does a graceful node leave if
peers are active, stops every subsystem, and only *then* `cdev_del()` before
tearing down the internals — so an ioctl in flight cannot race a freed
`uck_state`. The bounded fault wait above is what makes that ordering actually
terminate.

---

## 6. Building, packaging, deploying

```bash
make                     # kernel module + the eight userspace tools
make tools               # userspace only
make install DESTDIR=/mnt/node1
make test                # -> tests/Makefile (the Go BDD suite)
```

`make clean` deliberately preserves `tests/go.mod` across the kernel build's
own clean, because the in-tree `*.mod` pattern in `.gitignore` would otherwise
let the kernel build's artefacts collide with it.

Versioning has a single source of truth: the `VERSION` file at the repo root
(currently **0.2.0**). It feeds

* `MODULE_VERSION` for `uck.ko` via `Kbuild:23-29` (`-D'UCK_VERSION=…'`),
* `UCK_VERSION` for the eight userspace tools via the top-level `Makefile`
  (`uckctl.c:25`, `uckd.c:42` both define an `"unknown"` fallback),
* the DKMS source-tree directory and `PACKAGE_VERSION`,
* both Debian packages and `scripts/build-deb.sh`.

Bump `VERSION` and nothing else needs to change.

Packages: `ucksmp-dkms` (the module, rebuilt per kernel) and `ucksmp-tools`
(the eight binaries in `/usr/sbin`), built by `scripts/build-deb.sh [version]`.
`debian/control:21` pins `ucksmp-tools` to `Architecture: amd64`.

Deployment on a Debian/QEMU node:

```bash
# rc.local style (README, fix_rclocal.sh)
insmod /lib/modules/6.1.0-42-amd64/extra/uck.ko
uckd --node-id 1 --ip 10.4.4.100 --port 9999 \
     --remote 2:10.4.4.101:9999 --create-region 1:67108864 --daemon &
```

---

## 7. Observability gaps worth naming

* **No tracepoints.** Diagnostics are `dmesg` (`pr_info`/`pr_warn_ratelimited`)
  plus procfs. If you need per-fault tracing you are reading `dmesg`.
* **No debugfs, no sysfs interface** for the tunables above — only the ten
  module parameters in §2.
* **`nr_running` is not real.** `nr_running()` is not exported to modules, so
  the heartbeat reports `num_online_cpus()` as an approximation
  (`uck_heartbeat.c:78`) and the load balancer's task-density term inherits
  that.
* **`/proc/uck/jobs` truncates** the command to 30 characters and `uck/audit`
  messages to 128 bytes (`uck_audit.c:19`), so long commands are cut.
* **`/proc/uck/audit` is root-only** (0400), which is the right default for a
  security log but means an operator without `sudo` cannot read it.