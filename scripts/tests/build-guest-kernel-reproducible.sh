#!/usr/bin/env bash
# Two builds of the guest kernel from the same recipe must be byte-identical.
# Nodes pin the published vmlinux by sha256 (skypilot-controller
# runner/bootstrap.py _FORKD_KERNEL_SHA256), so anyone rebuilding it with
# build-guest-kernel.sh must get the pinned bytes back. The two builds use
# different work dirs and run at different times, so neither the path nor the
# clock may reach the image.
#
# Full compiles (~10 min each on 20 cores) and network (kernel source clone).
# Set WORK_DIR to keep both trees; KEEP=1 leaves them for inspection.
#
#   scripts/tests/build-guest-kernel-reproducible.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="${WORK_DIR:-$(mktemp -d /var/tmp/forkd-krepro-test.XXXXXX)}"
mkdir -p "$work"

for copy in a b; do
    if ! WORK_DIR="$work/$copy" OUT_PATH="$work/vmlinux-$copy" \
            bash "$root/scripts/build-guest-kernel.sh" >"$work/build-$copy.log" 2>&1; then
        echo "FAIL: build $copy failed" >&2
        tail -5 "$work/build-$copy.log" >&2
        exit 1
    fi
done

sha_a="$(sha256sum "$work/vmlinux-a" | cut -d' ' -f1)"
sha_b="$(sha256sum "$work/vmlinux-b" | cut -d' ' -f1)"
echo "a: $sha_a"
echo "b: $sha_b"
if [ "$sha_a" != "$sha_b" ]; then
    echo "FAIL: two builds of the same recipe differ; the build stamp reached the image:" >&2
    for copy in a b; do
        strings "$work/vmlinux-$copy" | grep -m1 '^Linux version ' >&2 || true
    done
    exit 1
fi
[ -n "${KEEP:-}" ] || rm -rf "$work/a" "$work/b"
echo "ok: vmlinux reproducible, sha256 $sha_a ($(stat -c %s "$work/vmlinux-a") bytes)"
