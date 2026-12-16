#!/usr/bin/env bash
# The guest kernel built by build-guest-kernel.sh must carry the desktop
# options (DRM + VKMS + VGEM for a Wayland compositor, FUSE_FS for the xdg
# document portal / flatpak, SND_ALOOP for desktop audio) AND keep the
# entropy options that make a restored guest's CRNG initialize.
#
# `make olddefconfig` silently drops an option whose dependencies are unmet,
# so this checks the RESOLVED .config, not the fragment. Needs network (kernel
# source clone, ~250 MB) the first time; set WORK_DIR to reuse a tree.
#
#   scripts/tests/build-guest-kernel-desktop.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
version="${KERNEL_BRANCH:-microvm-kernel-6.1.141-8.249.amzn2023}"
work="${WORK_DIR:-$(mktemp -d /var/tmp/forkd-kconfig-test.XXXXXX)}"
cfg="$work/linux-${version#v}/.config"

# CONFIG_ONLY=1 must stop after the config is resolved and verified; a script
# that ignores it starts a ~1 h compile, which the timeout turns into a failure.
rc=0
KERNEL_BRANCH="$version" WORK_DIR="$work" OUT_PATH="" CONFIG_ONLY=1 \
    timeout 900 bash "$root/scripts/build-guest-kernel.sh" >"$work/build.log" 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
    echo "FAIL: build-guest-kernel.sh CONFIG_ONLY=1 exited $rc (124 = ignored CONFIG_ONLY and started compiling)" >&2
    tail -5 "$work/build.log" >&2
fi

fail=0
for opt in DRM DRM_VKMS DRM_VGEM FUSE_FS SND_ALOOP \
           HW_RANDOM_VIRTIO RANDOM_TRUST_CPU VMGENID SYSGENID; do
    if ! grep -qx "CONFIG_${opt}=y" "$cfg" 2>/dev/null; then
        echo "FAIL: CONFIG_${opt}=y missing from resolved $cfg" >&2
        fail=1
    fi
done
[ "$rc" -eq 0 ] && [ "$fail" -eq 0 ] || exit 1
echo "ok: desktop + entropy options resolved =y in ${cfg}"
