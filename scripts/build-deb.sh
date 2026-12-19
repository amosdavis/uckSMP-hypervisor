#!/bin/bash
# build-deb.sh - Build ucksmp-dkms and ucksmp-tools .deb packages
#
# Usage: ./scripts/build-deb.sh [version]
#
# The version defaults to the contents of the VERSION file at the repository
# root, which is the single source of truth shared with the Makefile, Kbuild,
# debian/rules and debian/dkms.conf.in.  It used to default to a hardcoded
# 0.1.0 here while MODULE_VERSION said 0.2.
#
# Requires: build-essential, debhelper, dkms, fakeroot
set -euo pipefail

SRCDIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILDDIR="${SRCDIR}/build-deb"

if [ -n "${1:-}" ]; then
    VERSION="$1"
else
    # Strip comments and blank lines exactly like the top-level Makefile does —
    # VERSION carries a 28-line explanatory header, so a bare `tr -d` would
    # swallow it into the version string.
    VERSION="$(sed -e 's/#.*//' -e 's/[ \t\r]*$//' "${SRCDIR}/VERSION" \
               | grep -v '^$' | tail -n 1)"
fi
[ -n "${VERSION}" ] || { echo "empty version" >&2; exit 1; }

# The DKMS source-tree directory name; shared with debian/rules (DKMS_TREE) and
# the Makefile (DKMS_SRC) so all three agree.
DKMS_SRC="ucksmp-${VERSION}"

rm -rf "${BUILDDIR}"
mkdir -p "${BUILDDIR}"

echo "=== Building ucksmp ${VERSION} ==="

# --- ucksmp-dkms ---
DKMS_PKG="ucksmp-dkms_${VERSION}_all"
DKMS_DIR="${BUILDDIR}/${DKMS_PKG}"

mkdir -p "${DKMS_DIR}/DEBIAN"
mkdir -p "${DKMS_DIR}/usr/src/${DKMS_SRC}"

# Copy kernel module sources.  VERSION and uck_version.h travel with them so
# that Kbuild can recover the same version when DKMS builds out of tree.
cp "${SRCDIR}"/uck_main.c "${SRCDIR}"/uck_region.c "${SRCDIR}"/uck_page.c \
   "${SRCDIR}"/uck_net.c "${SRCDIR}"/uck_heartbeat.c "${SRCDIR}"/uck_sysinfo.c \
   "${SRCDIR}"/uck_proc.c "${SRCDIR}"/uck_migrate.c "${SRCDIR}"/uck_load.c \
   "${SRCDIR}"/uck_exec.c "${SRCDIR}"/uck_hyper.c "${SRCDIR}"/uck_batch.c \
   "${SRCDIR}"/uck_futex.c "${SRCDIR}"/uck_cgroup.c "${SRCDIR}"/uck_rdma.c \
   "${SRCDIR}"/uck_join.c "${SRCDIR}"/uck_audit.c "${SRCDIR}"/uck_ratelimit.c \
   "${SRCDIR}"/uck_quorum.c "${SRCDIR}"/uck_memctl.c \
   "${SRCDIR}"/uck_subsys.c "${SRCDIR}"/uck_subsys.h \
   "${SRCDIR}"/uck.h "${SRCDIR}"/uck_internal.h \
   "${SRCDIR}"/uck_version.h "${SRCDIR}"/VERSION \
   "${SRCDIR}"/Kbuild "${SRCDIR}"/Makefile \
   "${DKMS_DIR}/usr/src/${DKMS_SRC}/"
cp -r "${SRCDIR}/arch" "${DKMS_DIR}/usr/src/${DKMS_SRC}/"

# dkms.conf is a template; substitute the version rather than sed-ing a literal
# in place, so the checked-in file stays a template (debian/rules does the same).
sed "s/@VERSION@/${VERSION}/g" "${SRCDIR}/debian/dkms.conf.in" \
    > "${DKMS_DIR}/usr/src/${DKMS_SRC}/dkms.conf"

cat > "${DKMS_DIR}/DEBIAN/control" <<EOF
Package: ucksmp-dkms
Version: ${VERSION}
Architecture: all
Maintainer: Amos Davis <amosdavis@users.noreply.github.com>
Depends: dkms
Section: kernel
Priority: optional
Homepage: https://github.com/amosdavis/uckSMP-hypervisor
Description: UCK SMP Hypervisor - kernel module (DKMS)
 A Linux kernel module that turns multiple QEMU VMs into a single SMP-like
 system with transparent shared memory, automatic fork distribution across
 nodes, distributed command execution, and unified resource reporting.
 .
 This package provides the kernel module source and DKMS configuration to
 automatically build and install uck.ko for your running kernel.
EOF

cat > "${DKMS_DIR}/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
PACKAGE_NAME="ucksmp"
PACKAGE_VERSION="__VERSION__"
if [ "$1" = "configure" ]; then
    dkms add -m "${PACKAGE_NAME}" -v "${PACKAGE_VERSION}" || true
    dkms build -m "${PACKAGE_NAME}" -v "${PACKAGE_VERSION}" || true
    dkms install -m "${PACKAGE_NAME}" -v "${PACKAGE_VERSION}" || true
fi
POSTINST
sed -i "s/__VERSION__/${VERSION}/" "${DKMS_DIR}/DEBIAN/postinst"
chmod 755 "${DKMS_DIR}/DEBIAN/postinst"

cat > "${DKMS_DIR}/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
PACKAGE_NAME="ucksmp"
PACKAGE_VERSION="__VERSION__"
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    dkms remove -m "${PACKAGE_NAME}" -v "${PACKAGE_VERSION}" --all || true
fi
PRERM
sed -i "s/__VERSION__/${VERSION}/" "${DKMS_DIR}/DEBIAN/prerm"
chmod 755 "${DKMS_DIR}/DEBIAN/prerm"

dpkg-deb --build --root-owner-group "${DKMS_DIR}"
echo "Built: ${DKMS_DIR}.deb"

# --- ucksmp-tools ---
TOOLS_PKG="ucksmp-tools_${VERSION}_amd64"
TOOLS_DIR="${BUILDDIR}/${TOOLS_PKG}"

mkdir -p "${TOOLS_DIR}/DEBIAN"
mkdir -p "${TOOLS_DIR}/usr/sbin"
mkdir -p "${TOOLS_DIR}/lib/systemd/system"

# Build userspace tools.  The tool list comes from the Makefile so that this
# script and `make install` can never drift apart again - they used to, and the
# package was missing uck_execd and uck_test.
make -C "${SRCDIR}" tools
for tool in $(make -C "${SRCDIR}" -s print-tools 2>/dev/null || \
              echo uckd uckctl uck_smp uck_run uck_test uck_restore uck_execd); do
    install -m 755 "${SRCDIR}/${tool}" "${TOOLS_DIR}/usr/sbin/${tool}"
done

# systemd units
for unit in uckd.service uck_execd.service; do
    install -m 644 "${SRCDIR}/debian/${unit}" "${TOOLS_DIR}/lib/systemd/system/${unit}"
done

cat > "${TOOLS_DIR}/DEBIAN/control" <<EOF
Package: ucksmp-tools
Version: ${VERSION}
Architecture: amd64
Maintainer: Amos Davis <amosdavis@users.noreply.github.com>
Depends: libc6
Recommends: ucksmp-dkms, pool
Section: admin
Priority: optional
Homepage: https://github.com/amosdavis/uckSMP-hypervisor
Description: UCK SMP Hypervisor - userspace tools
 Userspace tools for the UCK SMP Hypervisor:
  - uckd: daemon that configures the kernel module via ioctls at boot
  - uckctl: CLI for cluster status, jobs, exec, migrate
  - uck_smp: SMP wrapper that registers a process for fork distribution
  - uck_run: parallel runner for distributed command execution
  - uck_test: shared memory test tool
  - uck_restore: process restore stub for migrated processes
  - uck_execd: privilege-separated execution daemon
EOF

dpkg-deb --build --root-owner-group "${TOOLS_DIR}"
echo "Built: ${TOOLS_DIR}.deb"

echo ""
echo "=== Packages built ==="
ls -lh "${BUILDDIR}"/*.deb
