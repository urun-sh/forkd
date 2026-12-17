# Workflow patches waiting for a human push

`guest-kernel-release-lane.patch` adds `.github/workflows/guest-kernel.yml` (two builds of
`scripts/build-guest-kernel.sh` in the jammy container, fail unless byte-identical) and makes
`release.yml` attach `vmlinux-6.1.141-desktop-x86_64` plus its `SHA256SUMS` line to every `v*` release.

The urun-sandbox GitHub App has no `workflows` permission, so it cannot push files under
`.github/workflows/`. Someone with that permission applies it on a branch off `dev`:

```sh
git am docs/patches/guest-kernel-release-lane.patch
git rm -r docs/patches && git commit -m "docs: drop applied workflow patch"
```

Until then the guest kernel is published by hand from a sandbox build (release
`guest-kernel-6.1.141-desktop.1`, built in an `ubuntu-base 22.04.5` rootfs with jammy's gcc-11). The
build is reproducible (`scripts/tests/build-guest-kernel-reproducible.sh`), so the workflow's jammy
container gives the same bytes as long as it resolves the same compiler and binutils versions.

`guest-kernel-e2b.yml` is the E2B dev kernel lane. It is not a patch: copy it to `.github/workflows/guest-kernel-e2b.yml`. It builds `scripts/guest-kernel-e2b.config`, fails unless the image has every fragment option `=y`, releases the image, and opens a PR that moves `scripts/install-guest-kernel.sh` to it.
