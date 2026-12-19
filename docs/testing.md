# UCK SMP Hypervisor — Testing

The BDD suite and how to run it. Companions: [architecture.md](architecture.md)
(how `uck.ko` fits together), [operations.md](operations.md) (running and
tuning a live cluster), and the repo `README.md` (overview, install, quick
start).

---

## 1. What the suite is

`tests/` is a Go + [godog](https://github.com/cucumber/godog) suite: **46
scenarios across 9 feature files**, each feature file tagged on line 1 with
the tag its `tests/Makefile` target runs. The scenarios are the
specification: a behaviour change without a scenario tends to come back
(CONTRIBUTING.md, "Where to start").

| Feature file | Tag | Scenarios | What it covers |
|--------------|-----|-----------|----------------|
| `architecture.feature` | `@architecture` | 3 | Split architecture, the x86_64 HAL, modular subsystem loading |
| `concurrency.feature` | `@concurrency` | 6 | Concurrent faults, lock ordering, futex cross-node waits |
| `memory.feature` | `@memory` | 6 | CoW across nodes, NUMA placement, overcommit protection, adaptive prefetch, KSM side-channel |
| `migration.feature` | `@migration` | 5 | Checkpoint/restore, CRC integrity, stop-copy transfer |
| `networking.feature` | `@networking` | 4 | Listener/client threads, retry/backoff, invalidation ACKs |
| `operational.feature` | `@operational` | 4 | Live parameter updates, `/proc/uck` entries, audit ring |
| `reliability.feature` | `@reliability` | 6 | Heartbeat suspect/dead detection, quorum fencing, epoch handling |
| `scheduling.feature` | `@scheduling` | 3 | Fork distribution, load-aware placement, task ceilings |
| `security.feature` | `@security` | 9 | ACLs, CAP_SYS_ADMIN gating, seccomp on restore, rate limiting, HMAC auth |

CI runs the whole suite against a **live** `uck.ko`
(`.github/workflows/ci.yml`, job `run-bdd-live`) — not a mock — because the
module, not a fake, is what regresses.

---

## 2. Running it

Full pass (needs **root**, a built `uck.ko`, `uck_execd` and `uck_netd`
running, and ports 9998/9999 free):

```bash
make                                  # builds uck.ko + the eight tools
sudo install -d -m 0700 /run/uck
sudo insmod uck.ko
sudo /usr/sbin/uck_execd &
sudo /usr/sbin/uck_netd --listen 9998 --backend 127.0.0.1:9999 --daemon

cd tests
sudo -E env UCK_KO_PATH=$PWD/../uck.ko go test -v -count=1 ./...
```

`make test` at the repo root delegates to `tests/Makefile`. Per-tag targets
run a single feature:

```bash
make -C tests test-security           # or test-concurrency, test-memory,
                                      # test-migration, test-networking,
                                      # test-operational, test-reliability,
                                      # test-scheduling, test-architecture
```

(The per-tag targets live in `tests/Makefile`, not the root Makefile — run
them with `make -C tests …` or from inside `tests/`.)

### Environment variables

| Variable | Meaning |
|----------|---------|
| `UCK_KO_PATH` | path to a `uck.ko` to insmod instead of the installed one |
| `UCK_SUBPROC_MODE` | runs the test binary as a fault-isolating child (`mmap`, `read`, `overcommit`, `concurrent_read`, `seq_read`, `rand_read`, `sleep_mt`); when set, the parent suite skips itself |
| `UCK_SUBPROC_REGION` / `UCK_SUBPROC_SIZE` / `UCK_SUBPROC_THREADS` | parameters for that child |

The subprocess mode exists because some faults deadlock against the Go
runtime's `mmap_lock` when run in-process; the child isolates them
(commit `c1490e0`).

### Requirements, all of them real

* **root** — the suite opens `/dev/uck`, issues admin ioctls that need
  `CAP_SYS_ADMIN`, and reads `dmesg`.
* **`uck.ko` loaded** — `sudo insmod ../uck.ko`, or point `UCK_KO_PATH` at it
  and let the suite insmod it.
* **`uck_execd` and `uck_netd` running** — 9999 for the kernel listener, 9998
  for the proxy.
* **a Linux host with kernel headers** — the module does not build on
  Windows/macOS; `tests/` itself vets and compiles anywhere Go does.

---

## 3. A green run can mean "nothing ran"

The suite has env-gated tests that return silently when their precondition is
missing (no peer node, no root, no `uck.ko`). If you add one, make it *say
so* — print what was skipped and why. The same applies to the six root
checks that currently **fail** instead of returning `godog.ErrSkip`; that is
known debt, not a design.

`UCK_SUBPROC_MODE` is the one gate that works the other way: set, the parent
suite skips *itself* and the child does the work.

---

## 4. What the suite does **not** cover

Stated plainly, because a 46-scenario green run invites over-claiming:

* **`uck_rdma.c`** — unreachable; the hardware probe is hardcoded `false`, so
  the RDMA branch of the fault handler is dead code and no scenario reaches
  it.
* **`arch/arm64` and `arch/riscv`** — no CI job, and the architecture feature
  explicitly requires `arch=x86_64`. Both HALs compile; neither is tested.
* **Throughput/benchmarks** — the "all 16,384 pages transferred correctly"
  claim for the 64 MB DSM test is a correctness check in `uck_test`, not a
  benchmark. Nothing measures pages/sec or migration latency.
* **Genuine pre-copy migration** — the transfer loop breaks on the first
  iteration (stop-copy), so the pre-copy machinery is exercised but never
  actually pre-copies.
* **Split-brain under real partitions** — `UCK_IOC_FORCE_NODE_STATE` drives
  the failure scenarios deterministically; there is no test that actually
  cuts a network.

---

## 5. Layout

```
tests/
├── Makefile            go test wrappers, per-tag targets
├── go.mod / go.sum     godog v0.14.1, go 1.21
├── features/           9 .feature files, each tagged on line 1
├── helpers/            uck_common.go (wire constants, proc parsing),
│                       uck_helper.go (device/proc accessors),
│                       uck_helper_other.go (build-tagged fallbacks)
└── steps/              one *_steps.go per feature domain,
                        steps_test.go (godog suite entry + subprocess mode)
```

Conventions (CONTRIBUTING.md, "Go"): `gofmt` clean, `go vet` clean, prefer
`helpers.ParseProcCounter`/`ParseProcString` over hand-rolled parsing and
**check the return values** — six places still discard a `fmt.Sscanf` result
so a parse failure silently yields 0.

---

## 6. Ways CI fails

The design rules for `.github/workflows/`. Each one cost a red, or worse a
green, run on PR #2; a change that brings one back should not merge.

* **C1. A build step that builds nothing passes.** `help` was the first rule in
  the Makefile, so a bare `make` printed usage and exited 0. `build-tools`
  went green with no binaries, `upload-artifact` only warned, and
  `run-bdd-live` failed later with `install: cannot stat 'uckd'`. Guard: the
  Makefile sets `.DEFAULT_GOAL := all`, CI names its target (`make tools`,
  `make all`), and every upload sets `if-no-files-found: error`.
* **C2. A copy of the VERSION pipeline is mistyped and the error is
  swallowed.** The shell form ends `'s/[ \t\r]*$//'`; in make every `$`
  doubles, giving `$$//`. Copying the make form into a shell and halving
  `$$//` to `$/` drops a slash: sed stops with `unterminated 's' command`,
  but the pipeline's status is `tail`'s and make's copies send stderr to
  `/dev/null`, so the result is an empty version, not an error. That empty
  version reached `build-deb.sh` and broke `build-packages`; in `Kbuild`
  it would have built `uck.ko` with `MODULE_VERSION("")`. Guard: each
  consumer refuses an empty version (`Kbuild` falls back to `unknown`), and
  `VERSION`'s header shows the shell form.
* **C3. `tr -d` over VERSION.** It folds the explanatory header into the
  version string. `deploy-apt.yml` did this, and it only runs on `main`, so
  PR CI could not catch it. Guard: both workflows use the same pipeline as
  `build-deb.sh`.
* **C4. A job that only runs on `main` or on a tag is untested by PR CI.**
  `deploy-apt.yml` and `publish-release` run after merge. Guard: a change to
  either is checked by reading it against C1-C3, and its first run after
  merge is watched.
