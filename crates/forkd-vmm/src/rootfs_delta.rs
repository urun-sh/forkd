//! The rootfs of a snapshot taken from a child of a lazily served template,
//! stored as a delta: the blocks the child wrote, plus a reference to the
//! template they sit on (item 4314).
//!
//! A child of a lazy template runs on a copy-on-write disk in the template's
//! FUSE view (`forkd-lazy`); the template's chunks come from the store on
//! first read. Copying that disk into a snapshot read it whole through the
//! view, which pulled every unhydrated template chunk while the guest was
//! paused. The child's own writes are already on the node, in the view's
//! sparse local delta file, so a snapshot keeps those and names the base:
//!
//! ```text
//! <snap>/rootfs.ext4              symlink to the template's recorded rootfs path
//! <snap>/rootfs.ext4.delta        the written blocks, concatenated
//! <snap>/rootfs.ext4.delta.json   RootfsDelta: base, size, and where each block run goes
//! ```
//!
//! A child restored from such a snapshot gets the same disk a lazy create
//! gives it (a view clone, or a reflink of the template once it is local),
//! and then the delta's blocks written over it. The template is the node's
//! own lazily served copy, found in the node's lazy store by the sha256 of
//! its uncompressed rootfs, never a path the snapshot names. Neither side
//! reads a block of the template the child did not write.
//!
//! Layout this relies on (`forkd_lazy::serve`): the view is mounted at
//! `<tagdir>/mnt`, a child's disk is `<tagdir>/mnt/clones/<n>`, its written
//! blocks are in `<tagdir>/clones/<n>` (written in whole 4 KiB blocks, so
//! the file's data extents are exactly the written blocks), and
//! `<tagdir>/manifest.json` records the template's rootfs path as
//! `rootfs_target` and its content hash as `rootfs.sha256`.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Copy-on-write block of a lazy view clone (`forkd_lazy::serve::CLONE_BLOCK`).
pub const BLOCK: u64 = 4096;
/// [`RootfsDelta::format`] this forkd writes and reads.
pub const FORMAT: u32 = 2;

const LAZY_VIEW_MARKER: &str = ".forkd-lazy";
const LAZY_MANIFEST: &str = "manifest.json";

/// Suffix of the delta's index beside the snapshot's rootfs path.
pub const JSON_SUFFIX: &str = ".delta.json";
/// Suffix of the delta's block data beside the snapshot's rootfs path.
pub const DATA_SUFFIX: &str = ".delta";

/// `<rootfs>.delta.json`, beside the snapshot's rootfs path.
pub fn json_path(rootfs: &Path) -> PathBuf {
    suffixed(rootfs, JSON_SUFFIX)
}

/// `<rootfs>.delta`, beside the snapshot's rootfs path.
pub fn data_path(rootfs: &Path) -> PathBuf {
    suffixed(rootfs, DATA_SUFFIX)
}

fn suffixed(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Make the snapshot's rootfs path `rootfs` a symlink to `base`, the node's
/// own template rootfs, replacing an older link atomically. Firecracker
/// reopens that path when it loads the snapshot. Refuses a real file there.
#[cfg(unix)]
pub fn link_to_base(rootfs: &Path, base: &Path) -> Result<()> {
    match std::fs::symlink_metadata(rootfs) {
        Ok(m) if !m.file_type().is_symlink() => bail!(
            "{} is a file, not a link to the template its delta was written over",
            rootfs.display()
        ),
        Ok(_) if std::fs::read_link(rootfs).ok().as_deref() == Some(base) => return Ok(()),
        _ => {}
    }
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = suffixed(
        rootfs,
        &format!(
            ".link-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ),
    );
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(base, &tmp)
        .with_context(|| format!("link {} -> {}", tmp.display(), base.display()))?;
    std::fs::rename(&tmp, rootfs).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("replace {}", rootfs.display())
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsDelta {
    pub format: u32,
    /// Lazy tag the child's disk sat on (informational).
    pub base_tag: String,
    /// The template's recorded rootfs path (its manifest's `rootfs_target`)
    /// where the snapshot was taken. Informational: a restore finds the
    /// template by [`Self::base_digest`], never by this path.
    pub base_rootfs: PathBuf,
    /// sha256 of the template's uncompressed rootfs (its lazy manifest's
    /// `rootfs.sha256`): the delta is only valid over exactly those bytes,
    /// and a restore finds the template on the node by it
    /// ([`RootfsDelta::resolve_base`]).
    pub base_digest: String,
    /// Logical size of the disk.
    pub size: u64,
    /// `(offset, len)` runs, ascending and `BLOCK`-aligned; their bytes are
    /// concatenated in `<rootfs>.delta`.
    pub extents: Vec<(u64, u64)>,
}

/// A running child's disk in a lazy view, found from its backing symlink.
#[derive(Debug)]
pub(crate) struct LazyChild {
    tagdir: PathBuf,
    /// The view's local file with this child's written blocks.
    written: PathBuf,
}

impl LazyChild {
    /// `None` when `backing` is not a disk in a lazy view.
    pub(crate) fn of(backing: &Path) -> Option<Self> {
        let disk = std::fs::read_link(backing).ok()?;
        let name = disk.file_name()?;
        let clones = disk.parent()?;
        let view = clones.parent()?;
        if clones.file_name()? != "clones" || !view.join(LAZY_VIEW_MARKER).exists() {
            return None;
        }
        let tagdir = view.parent()?.to_path_buf();
        // A template packed before its manifest recorded a content hash
        // cannot key a delta: take the full copy instead.
        if let Err(e) = read_manifest(&tagdir).and_then(|m| rootfs_digest(&m)) {
            tracing::warn!(
                template = %tagdir.display(),
                "lazy template has no rootfs content hash ({e:#}); copying the whole disk"
            );
            return None;
        }
        let written = tagdir.join("clones").join(name);
        let meta = std::fs::metadata(&written).ok()?;
        // A file system block larger than the view's block could hold an
        // unwritten block inside a data extent: take the full copy instead.
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::blksize(&meta) > BLOCK {
            tracing::warn!(
                delta = %written.display(),
                "lazy child delta on a file system with blocks over 4 KiB; copying the whole disk"
            );
            return None;
        }
        meta.is_file().then_some(Self { tagdir, written })
    }

    /// Write this child's delta for a snapshot whose rootfs is `rootfs`, and
    /// make `rootfs` a symlink to the template's rootfs. Reads only the
    /// child's local written blocks. Returns the bytes stored.
    pub(crate) fn write_delta(&self, rootfs: &Path) -> Result<u64> {
        let manifest = read_manifest(&self.tagdir)?;
        let base_rootfs = manifest["rootfs_target"]
            .as_str()
            .map(PathBuf::from)
            .with_context(|| {
                format!(
                    "lazy template {} has no rootfs_target",
                    self.tagdir.display()
                )
            })?;
        let src = std::fs::File::open(&self.written)
            .with_context(|| format!("open child delta {}", self.written.display()))?;
        let size = src.metadata()?.len();
        let data = data_path(rootfs);
        let out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&data)
            .with_context(|| format!("create {}", data.display()))?;
        let extents = copy_written(&src, &out, size)
            .with_context(|| format!("copy written blocks of {}", self.written.display()))?;
        out.sync_all()?;
        let stored: u64 = extents.iter().map(|&(_, l)| l).sum();
        let delta = RootfsDelta {
            format: FORMAT,
            base_tag: self
                .tagdir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            base_rootfs: base_rootfs.clone(),
            base_digest: rootfs_digest(&manifest)?,
            size,
            extents,
        };
        let json = json_path(rootfs);
        std::fs::write(&json, serde_json::to_vec_pretty(&delta)?)
            .with_context(|| format!("write {}", json.display()))?;
        let _ = std::fs::remove_file(rootfs);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&base_rootfs, rootfs).with_context(|| {
            format!(
                "link {} -> template rootfs {}",
                rootfs.display(),
                base_rootfs.display()
            )
        })?;
        Ok(stored)
    }
}

fn read_manifest(tagdir: &Path) -> Result<serde_json::Value> {
    let path = tagdir.join(LAZY_MANIFEST);
    let raw = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&raw).with_context(|| format!("parse {}", path.display()))
}

/// sha256 of the template's uncompressed rootfs, as `forkd lazy-pack`
/// recorded it in the manifest's `rootfs.sha256`. The chunk index alone is
/// no identity: it records only where each compressed frame sits.
fn rootfs_digest(manifest: &serde_json::Value) -> Result<String> {
    let sha = manifest["rootfs"]["sha256"]
        .as_str()
        .context("lazy manifest records no rootfs sha256 (packed by an older forkd)")?;
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("lazy manifest rootfs sha256 {sha:?} is not a sha256");
    }
    Ok(sha.to_ascii_lowercase())
}

/// Append `src`'s data extents, widened to whole blocks, to `out`.
#[cfg(target_os = "linux")]
fn copy_written(
    src: &std::fs::File,
    out: &std::fs::File,
    size: u64,
) -> std::io::Result<Vec<(u64, u64)>> {
    use std::io::Write;
    use std::os::unix::fs::FileExt;
    use std::os::unix::io::AsRawFd;
    let fd = src.as_raw_fd();
    let mut w = std::io::BufWriter::with_capacity(1 << 20, out);
    let mut buf = vec![0u8; 1 << 20];
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut pos: u64 = 0;
    while pos < size {
        // SAFETY: lseek on an open fd; no memory is passed.
        let data = unsafe { libc::lseek(fd, pos as libc::off_t, libc::SEEK_DATA) };
        if data < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(e);
        }
        // SAFETY: as above.
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // A file system block smaller than BLOCK can end an extent inside a
        // written block; the whole block is written (the view copies the
        // base into a block before a partial write), so widen to it.
        let start = (data as u64 / BLOCK * BLOCK).max(pos);
        let end = (hole as u64)
            .div_ceil(BLOCK)
            .saturating_mul(BLOCK)
            .min(size);
        let mut off = start;
        while off < end {
            let n = buf.len().min((end - off) as usize);
            src.read_exact_at(&mut buf[..n], off)?;
            w.write_all(&buf[..n])?;
            off += n as u64;
        }
        match extents.last_mut() {
            Some((o, l)) if *o + *l == start => *l += end - start,
            _ => extents.push((start, end - start)),
        }
        pos = end;
    }
    w.flush()?;
    Ok(extents)
}

#[cfg(not(target_os = "linux"))]
fn copy_written(
    _src: &std::fs::File,
    _out: &std::fs::File,
    _size: u64,
) -> std::io::Result<Vec<(u64, u64)>> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

impl RootfsDelta {
    /// The delta beside a snapshot's rootfs path, if it has one.
    pub fn beside(rootfs: &Path) -> Result<Option<Self>> {
        let json = json_path(rootfs);
        let raw = match std::fs::read(&json) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("read {}", json.display())),
        };
        let d: Self =
            serde_json::from_slice(&raw).with_context(|| format!("parse {}", json.display()))?;
        d.validate()
            .with_context(|| format!("rootfs delta {}", json.display()))?;
        Ok(Some(d))
    }

    fn validate(&self) -> Result<()> {
        if self.format != FORMAT {
            bail!("format {} (this forkd reads {FORMAT})", self.format);
        }
        if self.base_digest.len() != 64 || !self.base_digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            bail!("base_digest {:?} is not a sha256", self.base_digest);
        }
        let mut next = 0u64;
        for &(o, l) in &self.extents {
            if o < next || o % BLOCK != 0 || l == 0 || o.saturating_add(l) > self.size {
                bail!("bad extent ({o}, {l}) for a {}-byte disk", self.size);
            }
            next = o + l;
        }
        Ok(())
    }

    /// Bytes of written blocks the delta holds.
    pub fn stored_bytes(&self) -> u64 {
        self.extents.iter().map(|&(_, l)| l).sum()
    }

    /// The node's own copy of the template this delta was written over: the
    /// rootfs of the tag in the node's lazy store `lazy_root` whose rootfs
    /// content hash is [`Self::base_digest`], where that tag's own manifest
    /// records it (`rootfs_target`, resolving into the tag's view or
    /// hydrated cache).
    /// Never [`Self::base_rootfs`]: a pack carries that, and a crafted one
    /// could name any file on the host. Fails closed when no tag matches or
    /// its rootfs is not the delta's size.
    pub fn resolve_base(&self, lazy_root: &Path) -> Result<PathBuf> {
        let not_served = || {
            anyhow::anyhow!(
                "template `{}` (rootfs sha256 {}) that this snapshot's rootfs delta \
                 was written over is not served on this node; serve template `{}` here first",
                self.base_tag,
                self.base_digest,
                self.base_tag
            )
        };
        let entries = match std::fs::read_dir(lazy_root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(not_served()),
            Err(e) => return Err(e).with_context(|| format!("list {}", lazy_root.display())),
        };
        for entry in entries.flatten() {
            let tagdir = entry.path();
            let Ok(manifest) = read_manifest(&tagdir) else {
                continue;
            };
            if rootfs_digest(&manifest).ok().as_deref() != Some(self.base_digest.as_str()) {
                continue;
            }
            let Some(target) = manifest["rootfs_target"].as_str() else {
                continue;
            };
            let (Ok(real), Ok(tagdir)) = (
                std::fs::canonicalize(target),
                std::fs::canonicalize(&tagdir),
            ) else {
                continue;
            };
            if !real.starts_with(tagdir.join("mnt")) && !real.starts_with(tagdir.join("cache")) {
                continue;
            }
            let len = std::fs::metadata(&real)
                .with_context(|| format!("stat {}", real.display()))?
                .len();
            if len != self.size {
                bail!(
                    "template `{}` at {} is {len} bytes; this snapshot's rootfs delta was \
                     written over {} bytes",
                    self.base_tag,
                    real.display(),
                    self.size
                );
            }
            return Ok(real);
        }
        Err(not_served())
    }

    /// Write the delta's blocks over `disk` (a fresh child disk of the base).
    /// Whole, aligned blocks only, so a view clone never reads its base.
    pub fn apply(&self, data: &Path, disk: &Path) -> Result<u64> {
        use std::os::unix::fs::FileExt;
        let src = std::fs::File::open(data).with_context(|| format!("open {}", data.display()))?;
        if src.metadata()?.len() != self.stored_bytes() {
            bail!(
                "{} holds {} bytes; its delta.json lists {}",
                data.display(),
                src.metadata()?.len(),
                self.stored_bytes()
            );
        }
        let dst = std::fs::OpenOptions::new()
            .write(true)
            .open(disk)
            .with_context(|| format!("open child disk {}", disk.display()))?;
        let mut buf = vec![0u8; 1 << 20];
        let mut at = 0u64;
        for &(off, len) in &self.extents {
            let mut done = 0u64;
            while done < len {
                let n = buf.len().min((len - done) as usize);
                src.read_exact_at(&mut buf[..n], at)?;
                dst.write_all_at(&buf[..n], off + done)
                    .with_context(|| format!("write {}", disk.display()))?;
                done += n as u64;
                at += n as u64;
            }
        }
        dst.sync_data()
            .with_context(|| format!("sync {}", disk.display()))?;
        Ok(at)
    }
}
