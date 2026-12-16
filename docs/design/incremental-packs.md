# Incremental pause packs for long-lived sandboxes

Status: design. A first cut (single-pass hash+compress, see "Phase 0") ships alongside this note.

## Goal

A bot computer is a sandbox that lives for weeks and pauses and resumes many times a day. Its
disk drifts away from its template, a few GB at a time. Today every pause re-ships the whole
machine. Pause→resumable should cost about the bytes that changed since the last pause, not
the size of the disk.

## What a pause costs today (dev sea2, 2026-12-16)

Sandbox `s2f67748270213313d6f393730265461c` (template `omp-19-1-1-8g`: 20 GiB rootfs, 8 GiB RAM)
had 7.5 GB used on disk: an Arch chroot with a desktop stack, about 5.9 GB more than the template.

`forkd pack` of one branch does this, in order and on one core:

| step | bytes read | cost |
|---|---|---|
| memory.bin + vmstate → tar.zst (zstd 3), sha256 of memory.bin | 8 GiB | 63 s on the node |
| sha256 of rootfs.ext4 (content address for the sidecar) | 20 GiB | 21.9 s (980 MB/s, measured in the guest on `/dev/vda`) |
| rootfs.ext4 → `<sha>.rootfs.zst` | 20 GiB | zstd 19: 2.0 MB/s on dense data (1 GiB slice: 529 s). zstd 3: 250 MB/s (1 GiB slice: 4.3 s) |
| urun-python: sha256 of the pack, then serial upload of sidecar + pack | compressed | not reached on dev (see below) |

At zstd 19 (forkd ≤ v0.5.3-urun.5, which dev sea2 still pinned) the pack timed out after 600 s.
The hub lapsed the pause at 360 s, so a 7.5 GB computer could not pause at all. At zstd 3
(v0.5.3-urun.6, `FORKD_PACK_ROOTFS_ZSTD_LEVEL=3`) the same machine packs in minutes. The
cost is still linear in disk size plus RAM size, and it is paid again on every pause even
when nothing changed.

The resume side is also linear: list, fetch the pack and the full sidecar, unpack memory,
then decompress 20 GiB sparse-aware into a fresh rootfs.

## Design

### Rootfs: chunked, content-addressed, deduplicated against the store

Split the rootfs into fixed 4 MiB chunks, aligned to 4 MiB offsets. Each chunk with any data
is addressed by `sha256(chunk)` and stored compressed (zstd 3) under
`forkd-chunks/<sha[0:2]>/<sha>.zst`. A pause writes a small manifest instead of a sidecar:

```toml
# <pack>/rootfs.manifest.toml
format = 1
size = 21474836480          # logical rootfs bytes
chunk = 4194304
base = "<template tag>"     # informational; the chunks are self-describing
# one entry per non-hole chunk: index → sha256
chunks = [[0, "ab12…"], [1, "cd34…"], …]
```

- **Holes cost nothing.** Walk the file with `SEEK_DATA`/`SEEK_HOLE`. A chunk that is all
  hole is not listed, and an all-zero chunk is dropped. The 20 GiB disk with 7.5 GB used
  produces at most about 1,900 chunks, not 5,120.
- **Unchanged chunks are never uploaded.** Before uploading, the packer asks the store which
  chunk keys exist: one `HEAD` per chunk, in parallel, or a check against the previous
  pause's manifest when the resident still has it. The template's chunks are published once
  when the template is baked. So the first pause of a computer ships only what differs from
  the template, and later pauses ship only the chunks dirtied since.
- **Finding dirty chunks without reading the disk** (optimization, phase 2). The child's
  rootfs is a reflink clone of its parent: the template on first boot, the restored rootfs
  after a resume. On a reflink filesystem, `FIEMAP` reports `FIEMAP_EXTENT_SHARED` for every
  extent the guest has not written. Only chunks that overlap an unshared extent need to be
  read and hashed. Every other chunk inherits its hash from the parent manifest. Without
  reflink, fall back to read+hash of the data extents, which costs bandwidth but no upload.
- **Parallel.** Hashing, compressing and uploading run as a bounded worker pool over chunks.
  Today everything is one serial stream on a 22-vCPU node.

Restore: fetch the manifest, create a sparse file of `size`, reflink the parent rootfs when
the node holds it (the template is always present), then fetch in parallel only the chunks
whose hash differs from the parent's, and write them in place. A node-local chunk cache keyed
by sha makes a resume on the same node free.

### Memory: zero-skipping chunks first, diff snapshots later

Memory is 8 GiB per pause and dominates small-disk packs (63 s of the pack). Two steps:

1. Apply the same chunk store to `memory.bin` (2 MiB chunks, hugepage-aligned). Free guest
   pages are zero and are skipped. Kernel and page-cache pages that did not change since the
   last pause dedupe against the previous manifest.
2. Later: forkd's diff snapshots (`docs/design/diff-snapshots.md`; `snapshot_diff_to`, pack
   format v2 chains) give the dirty-page set directly, with no full read. The chunk store is
   the transport for those diffs too, so chains never need to be bundled whole.

### Format and compatibility

- A pack that carries `rootfs.manifest.toml` has no `.rootfs.zst` sidecar. `manifest.toml`
  gets `rootfs_format = "chunks-v1"`. Old unpackers refuse it by version check, never by
  failing halfway.
- Packers keep emitting v1 sidecar packs unless `--rootfs-chunks` is given. The urun-python
  resident turns it on per node with the forkd pin, so mixed fleets keep working.
- GC: chunks are shared, so deleting a pause pack no longer deletes its data. A chunk is
  garbage when no live manifest references it. A daily mark-and-sweep over
  `forkd-checkpoints/*/rootfs.manifest.toml` plus template manifests is enough, because
  chunks are immutable and a sweep never races a writer that re-uploads the same content.

## Expected effect (7.5 GB computer, 8 GiB RAM)

| | today (zstd 3) | chunks, first pause | chunks, later pause (100 MB dirtied) |
|---|---|---|---|
| rootfs bytes read | 2 × 20 GiB | ≈ 7.5 GB (data extents only) | ≈ 100 MB with FIEMAP; 7.5 GB without |
| rootfs bytes uploaded | whole sidecar | ≈ 5.9 GB raw, ≈ 2 GB compressed | ≈ 100 MB raw |
| resume fetch | whole sidecar | delta vs template | delta vs template (cached on node) |

## Phasing

0. **Single-pass sidecar** (first cut, small): hash the rootfs while compressing it, so the
   20 GiB file is read once, not twice. Saves the 21.9 s sha256 pass on this machine. No
   format change.
1. Rootfs chunk store + manifest, behind `--rootfs-chunks`, with HEAD-dedupe. Resume fetches
   chunks in parallel.
2. FIEMAP-shared dirty detection, and a node-local chunk cache.
3. Memory chunks (zero skip + dedupe), then diff-snapshot transport.

## Out of scope

Live (copy-on-write) packing while the guest keeps running already exists as BRANCH. This note
is only about what happens to the branch's bytes afterwards.
