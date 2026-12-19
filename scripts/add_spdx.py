#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Add SPDX tags to the UCK C/H sources, and wire up uck_version.h.

Idempotent, byte-exact apart from the inserted lines, LF-preserving.
Run from the repo root:

  python scripts/add_spdx.py            # apply
  python scripts/add_spdx.py --check    # report only

Rules
-----
* A `.c`/`.h` file that already carries an SPDX line inside its first ten
  lines is left completely alone - including `uck_subsys.h`, whose tag is the
  kernel's `/* ... */` form rather than `//`.
* A `.c` file gets `// SPDX-License-Identifier: GPL-2.0` as line 1, above its
  existing file-header block comment (the kernel convention).
* A `.h` file gets the block form `/* SPDX-License-Identifier: GPL-2.0 */` as
  line 1, matching `uck_subsys.h`.
* `uck_internal.h` additionally gets `#include "uck_version.h"` immediately
  after its last `#include`, so that `UCK_VERSION` is defined for every
  kernel-side translation unit even when the module is built without
  `-DUCK_VERSION`.
"""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(os.path.dirname(__file__)))
SPDX_C = "// SPDX-License-Identifier: GPL-2.0\n"
SPDX_H = "/* SPDX-License-Identifier: GPL-2.0 */\n"
VERSION_INCLUDE = '#include "uck_version.h"\n'

SKIP_DIRS = {".git", "build-deb", "apt-repo", ".debhelper"}
SKIP_NAMES = {"uck.mod.c"}


def source_files():
    out = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if not fn.endswith((".c", ".h")) or fn in SKIP_NAMES:
                continue
            out.append(os.path.join(dirpath, fn))
    return sorted(out)


def has_spdx(lines):
    return any("SPDX-License-Identifier" in ln for ln in lines[:10])


def patch(path, check_only):
    with open(path, "rb") as fh:
        text = fh.read().decode("utf-8")
    if not text.endswith("\n"):
        text += "\n"
    lines = text.splitlines(keepends=True)

    added = []
    if not has_spdx(lines):
        lines.insert(0, SPDX_H if path.endswith(".h") else SPDX_C)
        added.append("SPDX tag")

    if os.path.basename(path) == "uck_internal.h":
        if not any(VERSION_INCLUDE in ln for ln in lines):
            last = None
            for i, ln in enumerate(lines):
                if ln.startswith("#include"):
                    last = i
            if last is None:
                raise SystemExit("no #include found in " + path)
            lines.insert(last + 1, VERSION_INCLUDE)
            added.append('include "uck_version.h"')

    if not added:
        return added

    if not check_only:
        with open(path, "wb") as fh:
            fh.write("".join(lines).encode("utf-8"))
    return added


def main():
    check_only = "--check" in sys.argv[1:]
    n = 0
    for path in source_files():
        added = patch(path, check_only)
        if added:
            rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
            print(("would patch " if check_only else "patched ")
                  + rel + "  [" + ", ".join(added) + "]")
            n += 1
    print("total: %d %s" % (n, "file(s) to patch" if check_only else "file(s) patched"))
    return 0


if __name__ == "__main__":
    sys.exit(main())