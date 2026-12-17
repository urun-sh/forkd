#!/bin/bash
# Build a forkd-compatible vmlinux from a recent Linux LTS source.
#
# This is the build recipe behind `/var/lib/forkd/kernels/vmlinux`
# shipped with forkd v0.5.1 and later. Reproducible: the same inputs
# (kernel branch + FC reference config + fragment) built with the same
# compiler give a byte-identical vmlinux. The build stamp below is fixed
# for that; the compiler version is still part of the bytes.
#
# Why this exists
# ---------------
#
# forkd v0.5.0 and earlier shipped a Linux 4.14.174 vmlinux built in
# 2021. That kernel predated:
#
#   - CONFIG_HW_RANDOM_VIRTIO=y      (virtio-rng driver binding)
#   - CONFIG_RANDOM_TRUST_CPU=y      (RDRAND CRNG init)
#   - random.trust_cpu= cmdline      (Linux 4.19+)
#   - CONFIG_VMGENID=y               (Linux 5.20+, VM-restore CRNG re-seed)
#
# Symptom: `getrandom(2)` blocks forever after FC restore — anything
# that touches OpenSSL (`pip install`, `urllib` HTTPS, `requests`)
# hangs. See #218 + #225.
#
# Linux 6.1 LTS has all three options enabled in FC's reference
# microvm config and Linux 5.20+ includes VMGENID, so a straight rebuild
# from upstream closes the bug.
#
# Usage
# -----
#
#   # Default: Linux 6.1.141 (the pinned guest kernel, Amazon microvm tree) plus
#   # the desktop options in scripts/guest-kernel-desktop.config, installed to
#   # /var/lib/forkd/kernels/vmlinux
#   sudo ./scripts/build-guest-kernel.sh
#
#   # Override target version / work dir / install path:
#   KERNEL_REPO=https://github.com/gregkh/linux.git KERNEL_BRANCH=v6.6 \
#   WORK_DIR=/tmp/my-kbuild \
#   OUT_PATH=/tmp/vmlinux \
#     ./scripts/build-guest-kernel.sh
#
#   # Resolve + verify the config only (seconds, no compile):
#   CONFIG_ONLY=1 OUT_PATH= ./scripts/build-guest-kernel.sh
#
#   # Stock Firecracker reference config, no extra options:
#   KERNEL_FRAGMENT= ./scripts/build-guest-kernel.sh
#
#   # E2B dev sandbox kernel: reference config + NFSv3 for volume mounts:
#   KERNEL_FRAGMENT=scripts/guest-kernel-e2b.config OUT_PATH=/tmp/vmlinux-e2b \
#     ./scripts/build-guest-kernel.sh
#
# Requires
# --------
#
#   gcc make bc flex bison libelf-dev libssl-dev cpio git curl
#
# Disk + time
# -----------
#
#   ~5 GB free under WORK_DIR (Linux source ~3 GB, build artifacts ~1.5 GB)
#   ~10 min on a 20-core x86_64 host. Mostly bound by file I/O during the
#   initial git clone, not the actual compile.

set -euo pipefail

# Firecracker's CI vmlinux is built from Amazon's microvm kernel tree (it carries
# CONFIG_SYSGENID / AMAZON_DRIVER_UPDATES, which mainline lacks), so the default
# source is that tag, not gregkh/linux. Mainline works too: KERNEL_REPO=
# https://github.com/gregkh/linux.git KERNEL_BRANCH=v6.1.141.
KERNEL_REPO="${KERNEL_REPO:-https://github.com/amazonlinux/linux.git}"
KERNEL_BRANCH="${KERNEL_BRANCH:-microvm-kernel-6.1.141-8.249.amzn2023}"
KERNEL_FRAGMENT="${KERNEL_FRAGMENT-$(dirname "${BASH_SOURCE[0]}")/guest-kernel-desktop.config}"
CONFIG_ONLY="${CONFIG_ONLY:-}"
WORK_DIR="${WORK_DIR:-/tmp/forkd-kernel-build}"
# Reference-config ref. v1.13.0, not the v1.12.0 runtime pin: the shipped
# vmlinux-6.1.141 is Firecracker's v1.13 CI artifact (install-guest-kernel.sh),
# which is the reference config + pcie.config + ci.config; v1.12.0 has no
# pcie.config/ci.config. Only config files are read from this ref; it does
# not change the runtime Firecracker pin.
FC_VERSION="${FC_VERSION:-v1.13.0}"
OUT_PATH="${OUT_PATH-/var/lib/forkd/kernels/vmlinux}"   # OUT_PATH= (empty) builds without installing
ARCH="${ARCH:-x86_64}"
# Fixed build stamp (UTS_VERSION, LINUX_COMPILE_BY/HOST, the build counter):
# otherwise the date and the build host land in the image, and a sha256 pin on
# a published vmlinux (forkd release asset, node bootstrap) cannot match a
# rebuild. Override any of them to stamp a local build.
export KBUILD_BUILD_TIMESTAMP="${KBUILD_BUILD_TIMESTAMP:-2025-01-01 00:00:00 UTC}"
export KBUILD_BUILD_USER="${KBUILD_BUILD_USER:-forkd}"
export KBUILD_BUILD_HOST="${KBUILD_BUILD_HOST:-forkd}"
export KBUILD_BUILD_VERSION="${KBUILD_BUILD_VERSION:-1}"

# v6.6 -> 6.6; microvm-kernel-6.1.141-8.249.amzn2023 -> 6.1.141
VERSION_NUMBER="${KERNEL_BRANCH#v}"
VERSION_NUMBER="${VERSION_NUMBER#microvm-kernel-}"
VERSION_NUMBER="${VERSION_NUMBER%%-*}"
SRC_DIR="${WORK_DIR}/linux-${KERNEL_BRANCH#v}"
# FC publishes one reference config per major.minor (…-6.1.config), not per
# patch release: v6.1.141 -> 6.1.
FC_CONFIG_VERSION="$VERSION_NUMBER"
[[ "$VERSION_NUMBER" == *.*.* ]] && FC_CONFIG_VERSION="${VERSION_NUMBER%.*}"
FC_CONFIG_BASE="https://raw.githubusercontent.com/firecracker-microvm/firecracker/${FC_VERSION}/resources/guest_configs"
CONFIG_URL="${FC_CONFIG_BASE}/microvm-kernel-ci-${ARCH}-${FC_CONFIG_VERSION}.config"
[ -z "$KERNEL_FRAGMENT" ] || KERNEL_FRAGMENT="$(realpath "$KERNEL_FRAGMENT")"

echo "==> forkd guest-kernel build"
echo "    kernel:      ${KERNEL_BRANCH}"
echo "    arch:        ${ARCH}"
echo "    fc config:   ${FC_VERSION}"
echo "    fragment:    ${KERNEL_FRAGMENT:-<none>}"
echo "    work dir:    ${WORK_DIR}"
echo "    install to:  ${OUT_PATH}"

# Sanity-check the toolchain so the failure mode below is "missing
# dep" not "make exit 2 on line 731".
for bin in gcc make bc flex bison cpio git curl; do
    command -v "$bin" >/dev/null 2>&1 || {
        echo "ERROR: missing build dependency: $bin" >&2
        echo "Ubuntu/Debian: sudo apt install gcc make bc flex bison libelf-dev libssl-dev cpio" >&2
        exit 2
    }
done
[ -f /usr/include/libelf.h ] || {
    echo "ERROR: libelf-dev not installed (no /usr/include/libelf.h)" >&2
    echo "Ubuntu/Debian: sudo apt install libelf-dev" >&2
    exit 2
}
[ -f /usr/include/openssl/ssl.h ] || {
    echo "ERROR: libssl-dev not installed (no /usr/include/openssl/ssl.h)" >&2
    echo "Ubuntu/Debian: sudo apt install libssl-dev" >&2
    exit 2
}

mkdir -p "$WORK_DIR"

if [ ! -d "$SRC_DIR" ]; then
    echo "==> cloning ${KERNEL_BRANCH} (shallow, ~5 min)"
    git clone --depth 1 --branch "$KERNEL_BRANCH" \
        "$KERNEL_REPO" "$SRC_DIR"
fi

cd "$SRC_DIR"
echo "==> fetching FC reference config"
curl -sSL --fail -o .config "$CONFIG_URL" || {
    echo "ERROR: failed to download FC reference config from $CONFIG_URL" >&2
    echo "Pick a different KERNEL_BRANCH or FC_VERSION (must have a matching config)." >&2
    exit 2
}

# Sanity-check the entropy-relevant configs are in place. FC's reference
# already sets them since v1.10ish, but we re-assert in case a future
# config drops them.
for opt in CONFIG_HW_RANDOM_VIRTIO CONFIG_RANDOM_TRUST_CPU CONFIG_VMGENID; do
    if ! grep -q "^$opt=y" .config; then
        echo "    enabling $opt (not set in upstream FC config)"
        scripts/config --file .config -e "${opt#CONFIG_}"
    fi
done

# FC's CI vmlinux = reference config + pcie.config + ci.config (PCI, IKCONFIG,
# i8042 for ctrl-alt-del); then our desktop delta.
frags=()
for f in pcie.config ci.config; do
    curl -sSL --fail -o "$WORK_DIR/fc-$f" "${FC_CONFIG_BASE}/$f" || {
        echo "ERROR: failed to download ${FC_CONFIG_BASE}/$f" >&2
        exit 2
    }
    frags+=("$WORK_DIR/fc-$f")
done
[ -z "$KERNEL_FRAGMENT" ] || { echo "==> applying ${KERNEL_FRAGMENT}"; frags+=("$KERNEL_FRAGMENT"); }
KCONFIG_CONFIG=.config scripts/kconfig/merge_config.sh -m .config "${frags[@]}" >/dev/null

echo "==> reconciling config"
make olddefconfig >/dev/null

# olddefconfig silently drops an option whose dependencies are unmet, so check
# the RESOLVED config: every fragment line and every entropy option must be =y.
missing=0
for name in CONFIG_HW_RANDOM_VIRTIO CONFIG_RANDOM_TRUST_CPU CONFIG_VMGENID \
            $( [ -z "$KERNEL_FRAGMENT" ] || sed -n 's/^\(CONFIG_[A-Z0-9_]*\)=y$/\1/p' "$KERNEL_FRAGMENT" ); do
    grep -qx "${name}=y" .config || { echo "ERROR: ${name}=y did not survive olddefconfig" >&2; missing=1; }
done
[ "$missing" -eq 0 ] || exit 1

if [ -n "$CONFIG_ONLY" ]; then
    echo "==> CONFIG_ONLY: resolved config at ${SRC_DIR}/.config"
    exit 0
fi

echo "==> building vmlinux on $(nproc) cores"
time make vmlinux -j"$(nproc)" 2>&1 | tail -3

[ -f vmlinux ] || { echo "ERROR: build did not produce vmlinux" >&2; exit 1; }

# Check the linked image itself, not only the resolved .config: FC's ci.config
# sets CONFIG_IKCONFIG, so the vmlinux carries the config it was built from.
if [ -n "$KERNEL_FRAGMENT" ]; then
    "$SRC_DIR/scripts/extract-ikconfig" vmlinux > "$WORK_DIR/vmlinux.config"
    for name in $(sed -n 's/^\(CONFIG_[A-Z0-9_]*\)=y$/\1/p' "$KERNEL_FRAGMENT"); do
        grep -qx "${name}=y" "$WORK_DIR/vmlinux.config" \
            || { echo "ERROR: ${name}=y missing from the built vmlinux" >&2; exit 1; }
    done
    echo "==> vmlinux carries every ${KERNEL_FRAGMENT##*/} option =y"
fi

echo "==> built:"
ls -la vmlinux
command -v file >/dev/null && file vmlinux | head -1 || true

if [ "$OUT_PATH" != "" ]; then
    INSTALL_DIR="$(dirname "$OUT_PATH")"
    if [ ! -d "$INSTALL_DIR" ]; then
        sudo mkdir -p "$INSTALL_DIR"
    fi
    sudo cp vmlinux "$OUT_PATH"
    sudo chmod 644 "$OUT_PATH"
    echo "==> installed to $OUT_PATH"
    echo ""
    echo "Verify in a new guest:"
    echo "    forkd from-image python:3.12-slim --tag test-pyt"
    echo "    forkd fork --tag test-pyt -n 1"
    echo "    # then in the child: python3 -c 'import ssl; ssl.create_default_context()'"
fi
