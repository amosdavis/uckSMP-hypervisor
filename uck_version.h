/* SPDX-License-Identifier: GPL-2.0 */
/*
 * uck_version.h - Build-time version macro for the UCK SMP Hypervisor.
 *
 * This header exists so that UCK_VERSION is always defined.  Its real value is
 * injected on the command line by both build systems:
 *
 *   Makefile  -D'UCK_VERSION="X.Y.Z"'   for the eight userspace tools
 *   Kbuild    -D'UCK_VERSION="X.Y.Z"'   for uck.ko (MODULE_VERSION)
 *
 * Both read the VERSION file at the repository root, which is the single source
 * of truth for the version reported by `modinfo uck`, by the .deb packages, by
 * the DKMS configuration and by `uckctl --version`.  The fallback below only
 * applies to builds that compile a UCK translation unit without going through
 * either makefile (a manual gcc invocation, an IDE indexer), so that "unknown"
 * in the output always means "not built by make".
 *
 * Editing VERSION is therefore enough to bump the whole tree; nothing else
 * carries a copy of the number.
 */

#ifndef _UCK_VERSION_H
#define _UCK_VERSION_H

#ifndef UCK_VERSION
#define UCK_VERSION "unknown"
#endif

#endif /* _UCK_VERSION_H */