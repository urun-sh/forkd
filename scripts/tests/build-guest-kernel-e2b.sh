#!/usr/bin/env bash
# The E2B dev guest kernel, built with scripts/guest-kernel-e2b.config, must
# resolve CONFIG_NFS_V3=y: envd's volume mounts use nfsvers=3 against ZeroFS,
# which is NFSv3-only. NFSv4 must stay built in.
#
# This checks the RESOLVED .config, not the fragment, because `make olddefconfig`
# silently drops an option whose dependencies are unmet. Needs network (kernel
# source clone, ~250 MB) the first time, plus gcc/make/bc/flex/bison; set
# WORK_DIR to reuse a tree.
#
#   scripts/tests/build-guest-kernel-e2b.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
version="${KERNEL_BRANCH:-microvm-kernel-6.1.141-8.249.amzn2023}"
work="${WORK_DIR:-$(mktemp -d /var/tmp/forkd-kconfig-e2b.XXXXXX)}"
cfg="$work/linux-${version#v}/.config"

# CONFIG_ONLY=1 must stop after the config is resolved and verified; a script
# that ignores it starts a ~1 h compile, which the timeout turns into a failure.
rc=0
KERNEL_FRAGMENT="$root/scripts/guest-kernel-e2b.config" \
    KERNEL_BRANCH="$version" WORK_DIR="$work" OUT_PATH="" CONFIG_ONLY=1 \
    timeout 900 bash "$root/scripts/build-guest-kernel.sh" >"$work/build.log" 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    echo "FAIL: build-guest-kernel.sh CONFIG_ONLY=1 exited $rc (124 = ignored CONFIG_ONLY and started compiling)" >&2
    tail -5 "$work/build.log" >&2
fi

fail=0
for opt in NFS_FS NFS_V3 NFS_V4 LOCKD SUNRPC; do
    if ! grep -qx "CONFIG_${opt}=y" "$cfg" 2>/dev/null; then
        echo "FAIL: CONFIG_${opt}=y missing from resolved $cfg" >&2
        fail=1
    fi
done
[ "$rc" -eq 0 ] && [ "$fail" -eq 0 ] || exit 1
echo "ok: NFSv3 + NFSv4 options resolved =y in ${cfg}"
