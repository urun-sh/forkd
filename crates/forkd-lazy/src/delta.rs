//! Rootfs deltas against a lazily served template.
//!
//! A sandbox's disk is its template's rootfs plus what the guest wrote. A
//! pause that ships the whole disk re-sends the template every time (7.9 of
//! the 8.3 GB of a measured Omarchy pause). A delta ships only the 4 KiB
//! blocks that differ from the template, and names the template by tag and
//! by [`LazyManifest::rootfs_digest`]; the restoring node rebuilds the disk
//! as a reflink of its local copy of the template plus the delta.
//!
//! The delta is always taken against the template, never against the last
//! pause, so a restore needs one base and one delta, never a chain:
//!
//! - a branch of a child of lazily served tag `T` records base `T`;
//! - a tag restored from a delta pack keeps that base in
//!   [`BASE_FILE`], and a branch of its child inherits it.
//!
//! Stream format (one zstd frame with its checksum on):
//!
//! ```text
//! MAGIC  size:u64le
//! { offset:u64le  len:u64le  bytes[len] }*
//! END:u64le
//! ```

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::{read_manifest, MANIFEST};

/// Granularity of a delta: one guest filesystem block.
pub const BLOCK: u64 = 4096;
/// Bytes compared per read, and the longest record.
const WINDOW: u64 = 1 << 20;
const MAGIC: &[u8; 8] = b"FKDRDL01";
const END: u64 = u64::MAX;

/// Beside a snapshot's files: the template its rootfs deltas against.
pub const BASE_FILE: &str = "rootfs-base.json";

/// The template a rootfs (and memory) delta is taken against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsBase {
    /// Lazily served template tag.
    pub tag: String,
    /// [`crate::LazyManifest::rootfs_digest`] of the template's manifest.
    pub digest: String,
    /// [`crate::LazyManifest::memory_digest`] of the template's manifest.
    /// `None` in a base recorded before memory deltas: its packs ship the
    /// whole memory image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_digest: Option<String>,
}

/// Where a daemon whose snapshots live in `snapshot_root` keeps its lazy
/// tags (beside the snapshot root, so a hydrated rootfs reflinks into child
/// disks).
pub fn lazy_root_of(snapshot_root: &Path) -> PathBuf {
    snapshot_root.parent().unwrap_or(snapshot_root).join("lazy")
}

/// The base a branch of a child spawned from `source_tag` deltas against:
/// the tag itself when it is a lazily served template, else the base the tag
/// was restored onto. `None` when the tag's rootfs has no template under it.
/// A restored save is not a template: no other node can be asked for it, so
/// a pause of its child stays self-contained.
pub fn base_of_source(snapshot_root: &Path, source_tag: &str) -> Option<RootfsBase> {
    let manifest = lazy_root_of(snapshot_root).join(source_tag).join(MANIFEST);
    if manifest.exists() {
        let m = read_manifest(&manifest).ok()?;
        if m.save.is_none() {
            return Some(RootfsBase {
                tag: source_tag.to_string(),
                digest: m.rootfs_digest()?,
                memory_digest: Some(m.memory_digest()),
            });
        }
    }
    read_base(&snapshot_root.join(source_tag))
}

/// The base recorded in a snapshot dir, if any.
pub fn read_base(snap_dir: &Path) -> Option<RootfsBase> {
    let raw = std::fs::read(snap_dir.join(BASE_FILE)).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn write_base(snap_dir: &Path, base: &RootfsBase) -> Result<()> {
    let path = snap_dir.join(BASE_FILE);
    std::fs::write(&path, serde_json::to_vec_pretty(base)?)
        .with_context(|| format!("write {}", path.display()))
}

/// This node's complete local copy of `base`'s rootfs. Refuses when the
/// template is not registered here, still has chunks in the store, or
/// serves other bytes than the delta was taken against (its digest moved).
pub fn base_rootfs(snapshot_root: &Path, base: &RootfsBase) -> Result<PathBuf> {
    base_cache(snapshot_root, base, "rootfs.ext4", |_| Ok(()))
}

/// This node's complete local copy of `base`'s memory image, on the terms
/// of [`base_rootfs`] plus a matching memory digest.
pub fn base_memory(snapshot_root: &Path, base: &RootfsBase) -> Result<PathBuf> {
    let Some(want) = &base.memory_digest else {
        bail!("base '{}' records no memory digest", base.tag);
    };
    base_cache(snapshot_root, base, "memory.bin", |m| {
        let have = m.memory_digest();
        if &have != want {
            bail!(
                "base '{}' serves memory digest {have}; the delta was taken against {want}",
                base.tag
            );
        }
        Ok(())
    })
}

fn base_cache(
    snapshot_root: &Path,
    base: &RootfsBase,
    name: &str,
    check: impl FnOnce(&crate::LazyManifest) -> Result<()>,
) -> Result<PathBuf> {
    let dir = lazy_root_of(snapshot_root).join(&base.tag);
    let m = read_manifest(&dir.join(MANIFEST)).with_context(|| {
        format!(
            "rootfs base '{}' is not served lazily on this node (pull the template first)",
            base.tag
        )
    })?;
    match m.rootfs_digest() {
        Some(d) if d == base.digest => {}
        Some(d) => bail!(
            "rootfs base '{}' serves digest {d}; the delta was taken against {}",
            base.tag,
            base.digest
        ),
        None => bail!("rootfs base '{}' has no rootfs", base.tag),
    }
    check(&m)?;
    if !dir.join("complete").exists() {
        bail!(
            "rootfs base '{}' still has chunks in the store; wait for it to hydrate",
            base.tag
        );
    }
    Ok(dir.join("cache").join(name))
}

/// What [`write_delta`] found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeltaStats {
    /// Logical size of the child disk.
    pub size: u64,
    /// Bytes recorded in the delta (uncompressed).
    pub changed_bytes: u64,
    /// Bytes read from both files and compared.
    pub compared_bytes: u64,
    /// Bytes skipped because both files map the same physical blocks.
    pub shared_bytes: u64,
}

#[cfg(target_os = "linux")]
pub use engine::{apply_delta, write_delta};

/// Reading, comparing and writing disk images: Linux only (`SEEK_DATA`,
/// `FIEMAP`, positional I/O).
#[cfg(target_os = "linux")]
mod engine {
    use super::*;
    use std::fs::File;
    use std::io::{BufWriter, Read, Write};
    use std::os::unix::fs::FileExt;
    use std::os::unix::io::AsRawFd;

    /// Write the blocks of `child` that differ from `base` to `out`.
    ///
    /// Holes in both files are skipped. On a reflink filesystem the ranges both
    /// files map to the same physical blocks are skipped unread (the child is a
    /// reflink of the base, so that is everything the guest never wrote); the
    /// rest is read and compared block by block.
    pub fn write_delta(child: &Path, base: &Path, out: &Path, level: i32) -> Result<DeltaStats> {
        let c = File::open(child).with_context(|| format!("open {}", child.display()))?;
        let b = File::open(base).with_context(|| format!("open {}", base.display()))?;
        let size = c.metadata()?.len();
        let base_size = b.metadata()?.len();
        let shared = shared_ranges(&c, &b);
        let mut enc = zstd::Encoder::new(
            BufWriter::new(File::create(out).with_context(|| format!("create {}", out.display()))?),
            level,
        )?;
        enc.include_checksum(true)?;
        enc.write_all(MAGIC)?;
        enc.write_all(&size.to_le_bytes())?;

        let mut stats = DeltaStats {
            size,
            ..Default::default()
        };
        let mut cbuf = vec![0u8; WINDOW as usize];
        let mut bbuf = vec![0u8; WINDOW as usize];
        let mut si = 0;
        let mut pos = 0u64;
        while pos < size {
            // Where either file next holds data; both are zeros before it.
            let next = match (
                next_data(&c, pos, size),
                next_data(&b, pos, base_size.min(size)),
            ) {
                (None, None) => break,
                (x, y) => x.unwrap_or(u64::MAX).min(y.unwrap_or(u64::MAX)),
            };
            let start = next / BLOCK * BLOCK;
            while si < shared.len() && shared[si].1 <= start {
                si += 1;
            }
            if let Some(&(s, e)) = shared.get(si) {
                let skip_to = (e / BLOCK * BLOCK).min(size);
                if s <= start && skip_to > start {
                    stats.shared_bytes += skip_to - start;
                    pos = skip_to;
                    continue;
                }
            }
            let mut end = (start + WINDOW).min(size);
            if let Some(&(s, _)) = shared.get(si) {
                let s = s.div_ceil(BLOCK) * BLOCK;
                if s > start && s < end {
                    end = s;
                }
            }
            let n = (end - start) as usize;
            c.read_exact_at(&mut cbuf[..n], start)
                .with_context(|| format!("read {} at {start}", child.display()))?;
            let in_base = base_size.saturating_sub(start).min(n as u64) as usize;
            b.read_exact_at(&mut bbuf[..in_base], start)
                .with_context(|| format!("read {} at {start}", base.display()))?;
            bbuf[in_base..n].fill(0);
            stats.compared_bytes += n as u64;

            let mut run: Option<usize> = None;
            let mut off = 0usize;
            loop {
                let differs = off < n && {
                    let e = (off + BLOCK as usize).min(n);
                    cbuf[off..e] != bbuf[off..e]
                };
                if differs {
                    run.get_or_insert(off);
                } else if let Some(r) = run.take() {
                    let len = off.min(n) - r;
                    enc.write_all(&(start + r as u64).to_le_bytes())?;
                    enc.write_all(&(len as u64).to_le_bytes())?;
                    enc.write_all(&cbuf[r..r + len])?;
                    stats.changed_bytes += len as u64;
                }
                if off >= n {
                    break;
                }
                off += BLOCK as usize;
            }
            pos = end;
        }
        enc.write_all(&END.to_le_bytes())?;
        enc.finish()?
            .into_inner()
            .map_err(|e| e.into_error())?
            .sync_all()?;
        Ok(stats)
    }

    /// Lay the delta at `delta` over `dst` (a copy of the base): resize it to
    /// the child's size and write every recorded block. Returns that size.
    pub fn apply_delta(delta: &Path, dst: &File) -> Result<u64> {
        let mut dec = zstd::Decoder::new(
            File::open(delta).with_context(|| format!("open {}", delta.display()))?,
        )?;
        let mut magic = [0u8; 8];
        dec.read_exact(&mut magic)
            .context("read the delta header")?;
        if &magic != MAGIC {
            bail!("{} is not a forkd rootfs delta", delta.display());
        }
        let size = read_u64(&mut dec)?;
        dst.set_len(size)?;
        let mut buf = Vec::new();
        loop {
            let offset = read_u64(&mut dec)?;
            if offset == END {
                break;
            }
            let len = read_u64(&mut dec)?;
            if len == 0 || len > WINDOW || offset.checked_add(len).is_none_or(|e| e > size) {
                bail!("rootfs delta record {offset}+{len} is outside a {size}-byte disk");
            }
            buf.resize(len as usize, 0);
            dec.read_exact(&mut buf)
                .with_context(|| format!("read delta record at {offset}"))?;
            dst.write_all_at(&buf, offset)?;
        }
        if dec.read(&mut [0u8; 1])? != 0 {
            bail!("{} has bytes after its end record", delta.display());
        }
        dst.sync_all()?;
        Ok(size)
    }

    fn read_u64(r: &mut impl Read) -> Result<u64> {
        let mut b = [0u8; 8];
        r.read_exact(&mut b).context("truncated rootfs delta")?;
        Ok(u64::from_le_bytes(b))
    }

    /// First offset at or after `pos` (below `limit`) where `f` holds data.
    /// A filesystem that cannot answer `SEEK_DATA` reports all of it as data.
    fn next_data(f: &File, pos: u64, limit: u64) -> Option<u64> {
        if pos >= limit {
            return None;
        }
        // SAFETY: lseek(2) on an open fd; moves only this descriptor's offset,
        // and every read here is positional.
        let off = unsafe { libc::lseek(f.as_raw_fd(), pos as libc::off_t, libc::SEEK_DATA) };
        if off < 0 {
            return match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::ENXIO) => None,
                _ => Some(pos),
            };
        }
        let off = off as u64;
        (off < limit).then_some(off)
    }

    const FS_IOC_FIEMAP: u64 = 0xC020_660B;
    const FIEMAP_FLAG_SYNC: u32 = 0x1;
    const FIEMAP_EXTENT_LAST: u32 = 0x1;
    /// Extents whose physical address says nothing about their bytes:
    /// UNKNOWN, DELALLOC, ENCODED, DATA_ENCRYPTED, NOT_ALIGNED, DATA_INLINE,
    /// DATA_TAIL, UNWRITTEN.
    const FIEMAP_EXTENT_OPAQUE: u32 = 0x2 | 0x4 | 0x8 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800;
    const FIEMAP_BATCH: usize = 512;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FiemapExtent {
        logical: u64,
        physical: u64,
        length: u64,
        reserved64: [u64; 2],
        flags: u32,
        reserved: [u32; 3],
    }

    #[repr(C)]
    struct Fiemap {
        start: u64,
        length: u64,
        flags: u32,
        mapped_extents: u32,
        extent_count: u32,
        reserved: u32,
        extents: [FiemapExtent; FIEMAP_BATCH],
    }

    /// (logical, physical, length) of every extent of `f` whose physical
    /// address identifies its bytes. Empty when the filesystem has no FIEMAP.
    fn extents(f: &File) -> Vec<(u64, u64, u64)> {
        let mut out = Vec::new();
        let mut map = Box::new(Fiemap {
            start: 0,
            length: u64::MAX,
            flags: FIEMAP_FLAG_SYNC,
            mapped_extents: 0,
            extent_count: FIEMAP_BATCH as u32,
            reserved: 0,
            extents: [FiemapExtent::default(); FIEMAP_BATCH],
        });
        loop {
            map.length = u64::MAX - map.start;
            map.mapped_extents = 0;
            // SAFETY: FS_IOC_FIEMAP fills at most `extent_count` extents of the
            // struct it is handed, which is sized for FIEMAP_BATCH.
            let rc =
                unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FIEMAP as _, &mut *map as *mut Fiemap) };
            if rc != 0 {
                return Vec::new();
            }
            let n = map.mapped_extents as usize;
            if n == 0 {
                return out;
            }
            for e in &map.extents[..n] {
                if e.flags & FIEMAP_EXTENT_OPAQUE == 0 {
                    out.push((e.logical, e.physical, e.length));
                }
            }
            let last = map.extents[n - 1];
            if last.flags & FIEMAP_EXTENT_LAST != 0 {
                return out;
            }
            map.start = last.logical + last.length;
        }
    }

    /// Logical ranges, sorted and disjoint, where `a` and `b` map the same
    /// offset to the same physical block, so they hold the same bytes there.
    fn shared_ranges(a: &File, b: &File) -> Vec<(u64, u64)> {
        let (ea, eb) = (extents(a), extents(b));
        let mut out: Vec<(u64, u64)> = Vec::new();
        let (mut i, mut j) = (0, 0);
        while i < ea.len() && j < eb.len() {
            let (la, pa, na) = ea[i];
            let (lb, pb, nb) = eb[j];
            let (s, e) = (la.max(lb), (la + na).min(lb + nb));
            if s < e && pa.wrapping_sub(la) == pb.wrapping_sub(lb) {
                match out.last_mut() {
                    Some(last) if last.1 == s => last.1 = e,
                    _ => out.push((s, e)),
                }
            }
            if la + na <= lb + nb {
                i += 1;
            } else {
                j += 1;
            }
        }
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{ChunkRef, LazyFile, LazyManifest, Prefetch, SCHEMA};

        const MIB: u64 = 1 << 20;

        /// Deterministic incompressible bytes, so a delta's compressed size
        /// tracks the bytes it carries.
        fn noise(seed: u64, len: usize) -> Vec<u8> {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect()
        }

        /// A 64 MiB sparse disk with data in its first 16 MiB and at 40 MiB.
        fn base_disk(path: &Path) {
            let f = File::create(path).unwrap();
            f.set_len(64 * MIB).unwrap();
            f.write_all_at(&noise(1, 16 * MIB as usize), 0).unwrap();
            f.write_all_at(&noise(2, 2 * MIB as usize), 40 * MIB)
                .unwrap();
        }

        fn copy(src: &Path, dst: &Path) -> File {
            std::fs::copy(src, dst).unwrap();
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(dst)
                .unwrap()
        }

        #[test]
        fn a_delta_carries_only_the_changed_blocks_and_rebuilds_the_disk() {
            let td = tempfile::tempdir().unwrap();
            let (base, child) = (td.path().join("base"), td.path().join("child"));
            base_disk(&base);
            let c = copy(&base, &child);
            // 1 MiB rewritten inside the template's data, 4 KiB written into
            // one of its holes, one block zeroed, and the disk grown.
            c.write_all_at(&noise(3, MIB as usize), 5 * MIB + 512)
                .unwrap();
            c.write_all_at(&noise(4, 4096), 30 * MIB).unwrap();
            c.write_all_at(&[0u8; 4096], 41 * MIB).unwrap();
            c.set_len(72 * MIB).unwrap();
            c.write_all_at(b"tail", 72 * MIB - 4).unwrap();
            drop(c);

            let out = td.path().join("rootfs.delta");
            let stats = write_delta(&child, &base, &out, 3).unwrap();
            assert_eq!(stats.size, 72 * MIB);
            // The unaligned 1 MiB write touches 257 blocks; plus 3 single blocks.
            assert_eq!(stats.changed_bytes, (257 + 3) * BLOCK);
            let shipped = std::fs::metadata(&out).unwrap().len();
            assert!(
                shipped < MIB + 64 * 1024,
                "a ~1 MiB change shipped {shipped} bytes"
            );

            let rebuilt = td.path().join("rebuilt");
            let r = copy(&base, &rebuilt);
            assert_eq!(apply_delta(&out, &r).unwrap(), 72 * MIB);
            drop(r);
            assert!(std::fs::read(&rebuilt).unwrap() == std::fs::read(&child).unwrap());
        }

        #[test]
        fn an_unchanged_disk_has_an_empty_delta() {
            let td = tempfile::tempdir().unwrap();
            let (base, child) = (td.path().join("base"), td.path().join("child"));
            base_disk(&base);
            copy(&base, &child);
            let out = td.path().join("rootfs.delta");
            let stats = write_delta(&child, &base, &out, 3).unwrap();
            assert_eq!(stats.changed_bytes, 0);
            assert!(std::fs::metadata(&out).unwrap().len() < 256);
        }

        #[test]
        fn a_hole_punched_over_template_data_is_carried_as_zeros() {
            let td = tempfile::tempdir().unwrap();
            let (base, child) = (td.path().join("base"), td.path().join("child"));
            base_disk(&base);
            let c = copy(&base, &child);
            // SAFETY: fallocate(2) on an open fd.
            let rc = unsafe {
                libc::fallocate(
                    c.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    (8 * MIB) as libc::off_t,
                    (2 * MIB) as libc::off_t,
                )
            };
            assert_eq!(rc, 0);
            drop(c);
            let out = td.path().join("rootfs.delta");
            let stats = write_delta(&child, &base, &out, 3).unwrap();
            assert_eq!(stats.changed_bytes, 2 * MIB);
            let r = copy(&base, &td.path().join("rebuilt"));
            apply_delta(&out, &r).unwrap();
            let mut got = vec![1u8; (2 * MIB) as usize];
            r.read_exact_at(&mut got, 8 * MIB).unwrap();
            assert!(got.iter().all(|&b| b == 0));
        }

        #[test]
        fn apply_refuses_a_record_outside_the_disk() {
            let td = tempfile::tempdir().unwrap();
            let out = td.path().join("bad.delta");
            let mut enc = zstd::Encoder::new(File::create(&out).unwrap(), 3).unwrap();
            enc.write_all(MAGIC).unwrap();
            enc.write_all(&(8 * BLOCK).to_le_bytes()).unwrap();
            enc.write_all(&(7 * BLOCK).to_le_bytes()).unwrap();
            enc.write_all(&(2 * BLOCK).to_le_bytes()).unwrap();
            enc.write_all(&vec![7u8; 2 * BLOCK as usize]).unwrap();
            enc.write_all(&END.to_le_bytes()).unwrap();
            enc.finish().unwrap();
            let dst = File::create(td.path().join("dst")).unwrap();
            let err = apply_delta(&out, &dst).unwrap_err();
            assert!(format!("{err:#}").contains("outside"), "{err:#}");
        }

        fn chunk(len: u32) -> ChunkRef {
            ChunkRef {
                len,
                ..Default::default()
            }
        }

        fn manifest(tag: &str, chunk: ChunkRef) -> LazyManifest {
            LazyManifest {
                schema: SCHEMA,
                tag: tag.into(),
                chunk_size: 4 * MIB,
                rootfs_target: Some("/var/cache/forkd/t.ext4".into()),
                memory: LazyFile {
                    object: "memory.chunks".into(),
                    size: 4 * MIB,
                    chunks: vec![None],
                },
                rootfs: Some(LazyFile {
                    object: "rootfs.chunks".into(),
                    size: 4 * MIB,
                    chunks: vec![Some(chunk)],
                }),
                prefetch: Prefetch::default(),
                save: None,
            }
        }

        /// Lay out `<root>/lazy/<tag>` as a registered template would.
        fn served(root: &Path, m: &LazyManifest, complete: bool) -> PathBuf {
            let dir = lazy_root_of(&root.join("snapshots")).join(&m.tag);
            std::fs::create_dir_all(dir.join("cache")).unwrap();
            crate::write_manifest(&dir.join(MANIFEST), m).unwrap();
            std::fs::write(dir.join("cache").join("rootfs.ext4"), b"base").unwrap();
            if complete {
                std::fs::write(dir.join("complete"), b"").unwrap();
            }
            dir
        }

        #[test]
        fn the_base_digest_ignores_prefetch_and_follows_the_rootfs_chunks() {
            let m = manifest("t", chunk(10));
            let mut re_traced = m.clone();
            re_traced.prefetch.rootfs = vec![0];
            assert_eq!(m.rootfs_digest(), re_traced.rootfs_digest());
            let repacked = manifest("t", chunk(11));
            assert_ne!(m.rootfs_digest(), repacked.rootfs_digest());
        }

        #[test]
        fn a_branch_deltas_against_its_lazy_tag_or_the_base_its_tag_was_restored_onto() {
            let td = tempfile::tempdir().unwrap();
            let snaps = td.path().join("snapshots");
            let m = manifest("omarchy", chunk(10));
            served(td.path(), &m, true);
            let base = base_of_source(&snaps, "omarchy").unwrap();
            assert_eq!(base.tag, "omarchy");
            assert_eq!(Some(base.digest.clone()), m.rootfs_digest());

            let restored = snaps.join("rst-abc");
            std::fs::create_dir_all(&restored).unwrap();
            write_base(&restored, &base).unwrap();
            assert_eq!(base_of_source(&snaps, "rst-abc"), Some(base));
            std::fs::create_dir_all(snaps.join("plain")).unwrap();
            assert_eq!(base_of_source(&snaps, "plain"), None);
        }

        #[test]
        fn the_base_rootfs_is_refused_when_its_digest_moved_or_it_is_not_hydrated() {
            let td = tempfile::tempdir().unwrap();
            let snaps = td.path().join("snapshots");
            let m = manifest("omarchy", chunk(10));
            let dir = served(td.path(), &m, false);
            let base = base_of_source(&snaps, "omarchy").unwrap();
            let err = base_rootfs(&snaps, &base).unwrap_err();
            assert!(format!("{err:#}").contains("hydrate"), "{err:#}");

            std::fs::write(dir.join("complete"), b"").unwrap();
            assert_eq!(
                base_rootfs(&snaps, &base).unwrap(),
                dir.join("cache").join("rootfs.ext4")
            );

            let moved = RootfsBase {
                digest: "0".repeat(64),
                ..base
            };
            let err = base_rootfs(&snaps, &moved).unwrap_err();
            assert!(
                format!("{err:#}").contains("delta was taken against"),
                "{err:#}"
            );

            let missing = RootfsBase {
                tag: "gone".into(),
                digest: moved.digest,
                memory_digest: None,
            };
            assert!(base_rootfs(&snaps, &missing).is_err());
        }

        #[test]
        fn the_base_memory_is_refused_when_its_memory_moved_or_was_never_recorded() {
            let td = tempfile::tempdir().unwrap();
            let snaps = td.path().join("snapshots");
            let m = manifest("omarchy", chunk(10));
            let dir = served(td.path(), &m, true);
            let base = base_of_source(&snaps, "omarchy").unwrap();
            assert_eq!(
                base_memory(&snaps, &base).unwrap(),
                dir.join("cache").join("memory.bin")
            );

            // The template re-snapshotted: same disk, other memory.
            let mut resnap = m.clone();
            resnap.memory.chunks = vec![Some(chunk(7))];
            served(td.path(), &resnap, true);
            assert_eq!(
                base_rootfs(&snaps, &base).unwrap(),
                dir.join("cache").join("rootfs.ext4")
            );
            let err = base_memory(&snaps, &base).unwrap_err();
            assert!(format!("{err:#}").contains("memory digest"), "{err:#}");

            let old = RootfsBase {
                memory_digest: None,
                ..base_of_source(&snaps, "omarchy").unwrap()
            };
            assert!(base_memory(&snaps, &old).is_err());
        }
    }
}
