# Security policy

## Reporting a vulnerability

Please **do not** open a public issue for a security report. Email
`amosdavis@users.noreply.github.com`, or use GitHub's
[private vulnerability reporting](https://github.com/amosdavis/uckSMP-hypervisor/security/advisories)
on this repository.

Expected response: an acknowledgement within about a week, a severity
assessment, and — if accepted — a fix on `main` plus a GHSA advisory credited
to the reporter.

Because the module is a kernel module, "one CVE" here means "one kernel ABI
surface that every node in a cluster shares". Reports that describe a cluster-level
failure (a partition, a stale peer, a bad epoch) are just as welcome as ones
that describe a single-node one.

## What is actually in the trust boundary

`uckSMP-hypervisor` moves four kinds of untrusted input: **pages from peers**,
**wire messages from peers**, **command strings from local users**, and
**process state from a migrating peer**. Each has its own control.

### 1. `/dev/uck` is mode 0666 — the device is not the access control

`uck_devnode()` forces `*mode = 0666` (`uck_main.c:114-127`), so any local
user can open the character device. Everything interesting is gated *inside*
the ioctl dispatcher instead:

| Gate | Where | Effect |
|------|-------|--------|
| Rate limit | `uck_ratelimit_check_ioctl()` (`uck_main.c:662-666`) | over budget → `-EBUSY` |
| Quorum fence | `uck_main.c:673-692` | the 8 mutating ioctls → `-EACCES` while degraded |
| Capability | `uck_main.c:695-710` | `SET_NODE`, `ADD_NODE`, `NODE_LEAVE`, `FORCE_NODE_STATE`, `EXECD_POLL` need `CAP_SYS_ADMIN`, else `-EPERM` |
| Region ACL | `uck_region_check_access()` (`uck_region.c:62-91`) | per-region `rwxrwxrwx`, checked at `mmap` (`uck_main.c:637-641`) |

So the threat model for a multi-tenant box is: **a local user can mmap any
region they have ACL permission for, and can fault pages, but cannot
reconfigure the cluster.**

### 2. Per-region ACL defaults to 0600

`uck_create_region()` initialises the ACL from the *creating* process's
credentials with `mode = 0600` (`uck_region.c:41-45`). Two consequences worth
stating plainly:

* A region created by root is **owner-only** until someone calls
  `UCK_IOC_SET_REGION_ACL`.
* `UCK_IOC_SET_REGION_ACL` is itself restricted to root or the region owner
  (`uck_main.c:862-883`), and every ACL change is audited.

`uck_region_check_access()` gives root an unconditional pass
(`uck_region.c:68-70`).

### 3. The peer path is authenticated, but by HMAC/PSK — not TLS

`tls_enabled` (`uck_main.c:49-52`, default `true`) is a slightly misleading
name: the userspace proxy `uck_netd` implements an **HMAC-SHA256 handshake
over a shared pre-shared key**, then an HMAC-SHA256-CTR stream cipher —
not TLS. The wire format is `"UCKT"` + 8-byte nonce + 32-byte tag for the
handshake and `"UCKA"` + 32-byte tag for the ack (`uck_netd.c:35-36`).

| Secret | Default | Where |
|--------|---------|-------|
| `cluster_secret` (module param, mode 0600) | `uck-default-secret-change-me` | `uck_heartbeat.c:30-32` — keys the heartbeat HMAC |
| `--psk SECRET` (`uck_netd`) | `uck-default-secret-change-me` | `uck_netd.c:276` — keys the proxy handshake |

**Both default to the same placeholder.** Two clusters that forget to set them
will authenticate each other happily. Changing `cluster_secret` at runtime is
live (mode 0600); changing the `uck_netd` PSK requires a restart.

Heartbeat authentication is enforced in-kernel: a heartbeat whose
`hmac[32]` does not match the recomputed digest is dropped with a warning and
an `auth` audit record (`uck_heartbeat.c:234-248`).

### 4. Epoch fencing rejects stale peers

Every wire message carries `hdr.epoch`; `uck_handle_client` rejects one that
fails `uck_epoch_validate()` unless it is a `NODE_ANNOUNCE`,
`NODE_ANNOUNCE_ACK` or `EPOCH_UPDATE` (`uck_net.c:369-385`). This is the
defence against a partitioned node returning and resurrecting state that was
fenced while it was away. Payload lengths are additionally bounded
(`hdr.payload_len > PAGE_SIZE * 2` breaks the connection) so a peer cannot
make the kernel allocate absurd buffers.

### 5. Command execution: a shell, but not an interpolated one

Two exec paths, both running `/bin/sh -c <command>`:

* **`uck_execd`** (the preferred path) polls `UCK_IOC_EXECD_POLL`, `fork`s,
  drops to the *requesting* user's uid/gid, closes stray descriptors, then
  `execl("/bin/sh", "sh", "-c", job->command)` (`uck_execd.c:147-176`).
  Privilege separation happens in userspace, so the command string never
  enters the kernel TCB. The daemon tracks at most `UCK_EXECD_MAX_JOBS = 64`
  jobs (`uck_execd.c:32`).
* **Local fallback** (`uck_exec.c:303-341`) builds an **argv array** rather
  than interpolating into a shell string, and prefixes
  `/usr/bin/setpriv --reuid U --regid G --clear-groups --` for non-root jobs.

The command string itself is a 512-byte `char[]` (`uck.h:117`), NUL-terminated
defensively on the way in (`uck_main.c:796-798`, `:906-908`). It is still
interpreted by a shell, so a caller who controls it controls the command —
that is the design, not a leak. `workdir` is `chdir`'d, not interpolated.

### 6. Restored processes get a seccomp filter

A migrated process is rebuilt by `uck_restore` and installed with a seccomp-bpf
filter that blocks `ptrace`, `mount`, `reboot` and `kexec_load`
(`uck_restore.c:35-70`). The intent is that a process which spent its life on
another node cannot reach back into host-level operations.

### 7. Migration state is staged 0600 and removed

Incoming process state is written to `/run/uck/uck_migrate_state` with mode
**0600** (`uck_migrate.c:87`) — so another local user cannot read the migrated
registers and pages off disk — and is deleted after restore
(`uck_migrate.c:147-151`).

### 8. Freed pages are scrubbed

`uck_page_account_drop()` calls `memzero_explicit()` on the page before
`put_page()` (`uck_page.c:105-113`), so a recycled UCK page cannot leak the
previous tenant's bytes. This is the mitigation the BDD suite calls the
"KSM side-channel" scenario (`tests/features/memory.feature`).

### 9. Audit ring

`uck_audit_log()` records up to 256 entries in a fixed ring
(`UCK_AUDIT_RING_SIZE 256`, `uck_audit.c:16`), each with a timestamp, an event
name and a 128-byte message, and mirrors them into the kernel audit subsystem
when it is present (`uck_audit.c:48-58`).

**`/proc/uck/audit` is mode 0400** (`uck_audit.c:101`) — root-read only, unlike
the other twelve `/proc/uck` entries which are 0444. Events are tagged `acl`,
`auth`, `quorum`, `epoch`, `futex_timeout`, `init` and friends; grep the ring
first when something was denied and you cannot see why.

### 10. Rate limiting

Two token buckets, both live-tunable at mode 0644:

| Param | Default | Scope |
|-------|---------|-------|
| `uck_page_req_rate` | 1000/s | per remote node (`uck_ratelimit.c:34`) |
| `uck_ioctl_rate` | 10000/s | per process (`uck_ratelimit.c:35`) |

Exceeding either is counted (`err_ratelimit`) and logged, never fatal — a
flooding peer costs throughput, not the module. The per-node bucket table has
`UCK_RATELIMIT_SLOTS = 128` slots against a `UCK_MAX_NODES` of 16.

## Known rough edges

* **`cluster_secret` and `--psk` both ship a placeholder default.** Set both.
* **The PSK is a symmetric secret**, so it authenticates peers to each other
  rather than proving identity; there is no key rotation and no per-node key.
* **`/dev/uck` is world-writable**, so region ACLs are the only real per-user
  boundary. A region left at 0600 by root is invisible to everyone else —
  usually what you want, occasionally surprising.
* **No tracepoints, debugfs or sysfs.** Diagnostics are procfs + `dmesg` +
  `/proc/uck/audit`.
* **The audit ring is 256 entries and non-persistent.** A busy cluster wraps it
  in seconds; it is a forensic window, not a log.

## Supported versions

Security fixes land on `main` and are backported to the last released minor
version. See `CHANGELOG.md` for what shipped when, and `VERSION` for the
current version.