# Contributing

Thanks for looking at `uckSMP-hypervisor`. This document is about *how to work
on it*; [README.md](README.md) is about *what it is*, and
[docs/](docs/) has the detail.

---

## The one thing to know first

**There is no local build path on Windows.** This repo is developed on a
Windows checkout but builds on Linux only: the kernel module needs
`$(KDIR)/Makefile` (kernel build system), and the BDD suite needs a *loaded*
`uck.ko` plus root. Go 1.21+ is the one exception — `tests/` vets and compiles
natively on Windows, so you can at least check your Go before pushing.

If you are on Windows, either use WSL or let CI tell you. Everything below
assumes a Linux shell with kernel headers installed.

---

## Building

### Prerequisites

```bash
sudo apt install build-essential kmod linux-headers-$(uname -r)   # module + tools
# and, for the BDD suite:
sudo apt install golang-go util-linux iproute2 procps
```

### The four targets you will actually use

```bash
make                  # tools + uck.ko against the running kernel
make tools            # the eight userspace tools only (no kernel headers needed)
make test             # the godog BDD suite (needs root + a loaded uck.ko)
make install DESTDIR=/mnt/node1   # stage module + tools into an image
```

Other targets: `make help` lists everything, `make version` prints the version
this tree reports, `make clean` / `make distclean` remove artefacts, and
`make uninstall DESTDIR=…` reverses an install.

To build against a *specific* kernel (the common case in CI, where the build
kernel and the running kernel differ):

```bash
make KDIR=/lib/modules/6.6.0-amd64/build
# or invoke kbuild directly, as .github/workflows/ci.yml does:
make -C /lib/modules/6.1.0-amd64/build M=$PWD modules
```

`KVER` defaults to `uname -r`; override both if you need to.

### The version comes from one file

`VERSION` at the repo root is the **single source of truth**. The Makefile
reads it, generates `uck_version.h`, and passes `-D'UCK_VERSION="X.Y.Z"'` to
both the kernel module and the eight userspace tools. `debian/rules`,
`debian/dkms.conf.in` and `scripts/build-deb.sh` read the same file. **Do not
hand-edit a version number anywhere else** — if you find a second copy, that is
a bug worth fixing in the same PR.

---

## Running the tests

```bash
cd tests
sudo -E env UCK_KO_PATH=$PWD/../uck.ko go test -v -count=1 ./...
```

Requirements, all of them real:

* **root** — the suite opens `/dev/uck`, issues admin ioctls that need
  `CAP_SYS_ADMIN`, and reads `dmesg`.
* **`uck.ko` loaded** — `sudo insmod ../uck.ko`, or point `UCK_KO_PATH` at it
  and let the suite insmod it.
* **`uck_execd` and `uck_netd` running** — `uck_netd --listen 9998 --backend
  127.0.0.1:9999`.
* **ports 9998 and 9999 free** — 9999 is the kernel listener, 9998 the proxy.

Environment variables the suite understands:

| Variable | Meaning |
|----------|---------|
| `UCK_KO_PATH` | path to a `uck.ko` to insmod instead of the installed one (`tests/steps/architecture_steps.go:59`) |
| `UCK_SUBPROC_MODE` | runs the test binary as a fault-isolating child (`mmap`, `read`, `overcommit`, `concurrent_read`, `seq_read`, `rand_read`, `sleep_mt`); set, the parent suite skips itself (`tests/steps/steps_test.go:22`, `:136`) |
| `UCK_SUBPROC_REGION` / `UCK_SUBPROC_SIZE` / `UCK_SUBPROC_THREADS` | parameters for that child |

Per-tag targets exist (`make -C tests test-security`,
`make -C tests test-concurrency`, …, see `tests/Makefile`). See
[docs/testing.md](docs/testing.md) for what the 46
scenarios cover and, more usefully, what they do **not**.

**A green run can mean "nothing ran".** The suite has env-gated tests that
return silently; if you add one, make it say so.

---

## Code conventions

### C (kernel module and the eight tools)

The C sources are hand-formatted in the **Linux kernel style**:

* **Tabs** for indentation, not spaces. 8-column tabs.
* **~80-column wrapping** with the kernel's continuation rules — a hung
  argument lines up under the opening paren.
* `// SPDX-License-Identifier: GPL-2.0` as **line 1** of every `.c` file (the
  kernel convention); `.h` files use the block form
  `/* SPDX-License-Identifier: GPL-2.0 */` as line 1, matching
  `uck_subsys.h`. Every new file needs one. `scripts/add_spdx.py --check`
  reports what is missing.
* Kernel error style: negative errno returns, `pr_err`/`pr_warn`/`pr_info`
  (use the `_ratelimited` variants in hot paths — the fault handler and the
  wire dispatcher both do).
* `MODULE_PARM_DESC` for every `module_param`, and a comment explaining a
  non-obvious constant. Several constants carry a "why this value" comment
  (`UCK_FAULT_WAIT_MS` in `uck_main.c`, `LOAD_THRESHOLD_PCT` in `uck_load.c`) —
  keep that habit.

`.clang-format` exists but is deliberately **conservative**: neither LLVM nor
the stock kernel style reproduces this tree's formatting, so a `clang-format -i`
would rewrite ~10k lines for a cosmetic change. Run it in **check mode**
(`clang-format --dry-run -Werror`); do not run `-i` across the tree casually.

### The lock order is load-bearing

`uck_internal.h:52-67` documents it. Read it before you add a lock:

```
1. uck_state.lock   2. region->lock   3. jobs_lock
4. nodes[i].sock_lock   5. page tree spinlock
```

Never hold a socket lock while taking `uck_state.lock`; never hold a region
lock while taking `uck_state.lock`; **no network I/O under spinlocks** — the
batch path in `uck_batch.c:113-144` deliberately receives its payload *before*
taking `region->lock` for exactly this reason. The BDD suite has a lockdep
scenario that will find you if you get it wrong.

### Kernel-version shims

The module must build on **6.1 LTS through 6.19+**. Where the API moved, there
is a named shim in `uck_internal.h` (`uck_vm_flags_set`, `uck_class_create`,
`uck_get_user_pages_remote`, `uck_sockaddr_t`) or a `LINUX_VERSION_CODE` block
(`uck_devnode` in `uck_main.c`). **Follow the pattern**: add a shim rather than
an inline `#if` at the call site, so the next kernel bump touches one line.

CI builds 6.1 (bookworm), 6.6 (trixie) and sid
(`.github/workflows/ci.yml:66-78`), so a change that only compiles on your
kernel will be caught.

### Go (the BDD suite)

* `gofmt` clean — CI's `test-bdd` job builds and vets the suite; run
  `gofmt -l tests` before pushing (there is no pre-commit hook yet).
* `go vet ./...` clean.
* godog steps: prefer `helpers.ParseProcCounter`/`ParseProcString` over
  hand-rolled parsing, and **check the return values** — six places in the tree
  currently discard a `fmt.Sscanf` result so a parse failure silently yields 0.
* A scenario that cannot run on this machine should `return godog.ErrSkip`, not
  fail. Six root checks in the tree still *fail* instead; that is known debt.
* `tests/features/*.feature` files carry a `@tag` on line 1 matching the
  target name in `tests/Makefile`.

### Documentation

Every user-visible thing needs a doc home:

| Change | Also update |
|--------|-------------|
| new `module_param` | `docs/operations.md` (params table) |
| new `/proc/uck/*` entry | `docs/operations.md` |
| new ioctl | `docs/architecture.md` (ioctl table) + `uck.h` |
| new wire message type | `docs/architecture.md` (message-type ranges) |
| new userspace tool | `Makefile` `UCK_TOOLS`, `README.md`, `docs/architecture.md` |
| a limit you just removed | `README.md` "Limitations" **and** `docs/architecture.md` §10 |

The README's tables have gone stale before (line counts rot); when in doubt,
cite `file:line` rather than a count.

---

## Commit and PR conventions

* **Imperative-mood subject, ≤ 72 chars.** The history is mixed
  (`fix: close ACL helper…`, `Implement 7 major UCK enhancements`); the
  conventional-commits prefix (`fix:`, `feat:`, `docs:`, `test:`, `ci:`) is the
  direction of travel.
* **One logical change per commit.** The kernel-side and test-side halves of a
  behaviour change are two commits.
* **A PR body that says what and why**, and — for anything touching the fault
  path, the wire protocol or the lock order — *how to verify it*, because CI is
  the only compiler most of us have. The `What and why` / `Verification` /
  `How to verify behaviour` headings below are the template — fill them in
  rather than deleting them. (A `.github/PULL_REQUEST_TEMPLATE.md` is a known
  gap; until one exists, GitHub pre-fills nothing.)

### What CI will check for you

| Job | What it proves |
|-----|----------------|
| `build-tools` | the eight tools compile in `debian:bookworm` |
| `build-module` | `uck.ko` compiles on 6.1, 6.6 and sid |
| `test-bdd` | the Go suite builds, vets, and compiles its step definitions |
| `run-bdd-live` | the 46 scenarios actually run, against a real loaded module |
| `build-packages` | both `.deb`s build and their contents are sane |
| `publish-release` | on `v*` tags only |

`run-bdd-live` is the slow one and the one that catches real regressions. If
your change touches behaviour, expect it to be the interesting job.

---

## Where to start

* **A bug in behaviour?** Reproduce it as a godog scenario *first*, then fix it.
  The suite is the specification; a fix without a scenario tends to come back.
* **A new kernel version?** Only `uck_internal.h` and `uck_main.c` should move.
* **A new subsystem?** Register it in `uck_subsys.c`'s framework and give it a
  priority in `uck_main.c`'s init — the table in
  [docs/architecture.md](docs/architecture.md) §2 lists the current nine.
* **Docs?** [docs/architecture.md](docs/architecture.md) is the most
  citation-heavy document here; match its style.