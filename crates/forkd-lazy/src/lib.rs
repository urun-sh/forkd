//! Lazy-loaded templates.
//!
//! A template published whole (a `tar.zst` pack plus a whole-file zstd
//! rootfs sidecar) can only be used once every byte is on the node: for an
//! 8 GiB / 40 GiB desktop that is ~7 GB of download and ~48 GiB of
//! decompression before the first child boots. The lazy form stores the
//! same `memory.bin` and `rootfs.ext4` as fixed-size chunks, each its own
//! zstd frame, in one object per file, with a JSON index. A node can then
//! fetch any chunk with one HTTP range read.
//!
//! Store layout (one directory per template, beside today's `packs/`):
//!
//! ```text
//! manifest.json   — LazyManifest (chunk index, rootfs target, prefetch list)
//! vmstate         — Firecracker vmstate, small, fetched whole
//! memory.chunks   — memory.bin, chunk by chunk
//! rootfs.chunks   — rootfs.ext4, chunk by chunk
//! ```
//!
//! An all-zero chunk is never stored (its index entry is `null`): most of an
//! idle guest's RAM and most of a sparse rootfs are zeros.
//!
//! The node side lives in [`serve`]: a FUSE view whose files fetch a chunk
//! the first time anything reads it, so Firecracker restores from the
//! template at once and the guest pulls only what it touches.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
pub mod serve;

#[cfg(target_os = "linux")]
mod fuse;

pub mod delta;

/// Format version of [`LazyManifest`].
pub const SCHEMA: u32 = 1;

/// Default chunk size: 4 MiB. Big enough that one range read amortizes the
/// store's per-request latency; small enough that a fault on a cold chunk
/// costs a few milliseconds of transfer.
pub const DEFAULT_CHUNK_SIZE: u64 = 4 << 20;

pub const MANIFEST: &str = "manifest.json";
pub const VMSTATE: &str = "vmstate";
pub const MEMORY_OBJECT: &str = "memory.chunks";
pub const ROOTFS_OBJECT: &str = "rootfs.chunks";

/// One stored chunk: its byte range inside the file's object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    pub offset: u64,
    pub len: u32,
}

/// One lazily served file (`memory.bin` or `rootfs.ext4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LazyFile {
    /// Object name in the template's store directory.
    pub object: String,
    /// Logical size of the file in bytes.
    pub size: u64,
    /// One entry per chunk; `None` is an all-zero chunk, never stored.
    pub chunks: Vec<Option<ChunkRef>>,
    /// sha256 of the file's uncompressed bytes: its content identity. The
    /// chunk list only says where frames sit, so two files whose chunks
    /// compress to the same lengths share it. Absent in manifests packed
    /// before item 4314.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl LazyFile {
    /// Uncompressed length of chunk `idx`; the last chunk may be short.
    pub fn chunk_len(&self, chunk_size: u64, idx: usize) -> u64 {
        let start = idx as u64 * chunk_size;
        chunk_size.min(self.size.saturating_sub(start))
    }

    /// Bytes stored for this file (the sum of its chunk lengths).
    pub fn stored_bytes(&self) -> u64 {
        self.chunks.iter().flatten().map(|c| c.len as u64).sum()
    }
}

/// Chunks to fetch ahead of demand, in order: the chunks a guest touched
/// from restore to its first exec, recorded on a build node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prefetch {
    #[serde(default)]
    pub memory: Vec<u32>,
    #[serde(default)]
    pub rootfs: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LazyManifest {
    pub schema: u32,
    /// Tag the template was packed from (informational; the node registers
    /// it under the tag it is asked for).
    pub tag: String,
    pub chunk_size: u64,
    /// Absolute rootfs path baked into the vmstate. Firecracker reopens it
    /// verbatim at restore, so the node must present the rootfs there.
    pub rootfs_target: Option<PathBuf>,
    pub memory: LazyFile,
    pub rootfs: Option<LazyFile>,
    #[serde(default)]
    pub prefetch: Prefetch,
}

impl LazyManifest {
    /// Structural checks a node runs before trusting a manifest.
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA {
            bail!(
                "lazy manifest schema {} (this forkd reads {SCHEMA})",
                self.schema
            );
        }
        if self.chunk_size == 0
            || !self.chunk_size.is_multiple_of(4096)
            || self.chunk_size > 64 << 20
        {
            bail!(
                "lazy manifest chunk_size {} is not a 4 KiB multiple up to 64 MiB",
                self.chunk_size
            );
        }
        for (name, f) in self.files() {
            let want = f.size.div_ceil(self.chunk_size);
            if f.chunks.len() as u64 != want {
                bail!(
                    "lazy manifest {name}: {} chunks for {} bytes (want {want})",
                    f.chunks.len(),
                    f.size
                );
            }
            if f.object.contains('/') || f.object.is_empty() {
                bail!("lazy manifest {name}: bad object name {:?}", f.object);
            }
        }
        if self.rootfs.is_some() != self.rootfs_target.is_some() {
            bail!("lazy manifest: rootfs and rootfs_target must both be set or both absent");
        }
        let check = |list: &[u32], f: Option<&LazyFile>, name: &str| -> Result<()> {
            let n = f.map(|f| f.chunks.len()).unwrap_or(0);
            if let Some(bad) = list.iter().find(|&&i| i as usize >= n) {
                bail!("lazy manifest prefetch.{name}: chunk {bad} out of range ({n} chunks)");
            }
            Ok(())
        };
        check(&self.prefetch.memory, Some(&self.memory), "memory")?;
        check(&self.prefetch.rootfs, self.rootfs.as_ref(), "rootfs")?;
        Ok(())
    }

    pub fn files(&self) -> Vec<(&'static str, &LazyFile)> {
        let mut v = vec![("memory", &self.memory)];
        if let Some(r) = &self.rootfs {
            v.push(("rootfs", r));
        }
        v
    }

    /// Identity of the rootfs bytes this manifest serves: the sha256 of the
    /// uncompressed rootfs, recorded by [`pack_reader`]. A lazy child's
    /// rootfs delta names its template by it, so a republished template with
    /// other bytes never matches, whatever its chunk layout. `None` for a
    /// template without a rootfs, or one packed before the hash was recorded.
    pub fn rootfs_digest(&self) -> Option<String> {
        Some(self.rootfs.as_ref()?.sha256.as_ref()?.to_ascii_lowercase())
    }

    /// sha256 over the chunk size, the rootfs size and its chunk index: what
    /// a v3 pack (`delta::RootfsBase::digest`) names its template by. It
    /// follows the chunk layout, not the bytes, so it only checks v3 packs,
    /// which record nothing stronger.
    pub(crate) fn rootfs_layout_digest(&self) -> Option<String> {
        use std::fmt::Write as _;
        let r = self.rootfs.as_ref()?;
        let index = serde_json::to_vec(&(self.chunk_size, r.size, &r.chunks)).ok()?;
        let mut hex = String::with_capacity(64);
        for b in Sha256::digest(index) {
            let _ = write!(hex, "{b:02x}");
        }
        Some(hex)
    }
}

/// Split `src` into `chunk_size` chunks, zstd each non-zero chunk at `level`
/// (with the frame checksum on, so a corrupted chunk fails to decode rather
/// than reaching a guest), and append the frames to `out`.
pub fn pack_file(
    src: &Path,
    out: &Path,
    object: &str,
    chunk_size: u64,
    level: i32,
) -> Result<LazyFile> {
    let size = std::fs::metadata(src)
        .with_context(|| format!("stat {}", src.display()))?
        .len();
    let input = std::fs::File::open(src).with_context(|| format!("open {}", src.display()))?;
    pack_reader(input, size, out, object, chunk_size, level)
        .with_context(|| format!("pack {}", src.display()))
}

/// [`pack_file`] over a stream of exactly `size` bytes (a tar entry, a
/// decompressing reader), so a published pack converts without first
/// unpacking a 40 GiB rootfs to disk.
pub fn pack_reader(
    mut input: impl Read,
    size: u64,
    out: &Path,
    object: &str,
    chunk_size: u64,
    level: i32,
) -> Result<LazyFile> {
    let mut output = std::io::BufWriter::new(
        std::fs::File::create(out).with_context(|| format!("create {}", out.display()))?,
    );
    let n = size.div_ceil(chunk_size) as usize;
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(16);
    let mut chunks = Vec::with_capacity(n);
    let mut sha = Sha256::new();
    let mut offset = 0u64;
    let mut idx = 0usize;
    while idx < n {
        // Read one batch (one chunk per thread), compress it in parallel,
        // append in order.
        let batch: Vec<Vec<u8>> = (idx..n.min(idx + threads))
            .map(|i| {
                let len = chunk_size.min(size - i as u64 * chunk_size) as usize;
                let mut buf = vec![0u8; len];
                input.read_exact(&mut buf).map(|()| buf)
            })
            .collect::<std::io::Result<_>>()
            .context("read input")?;
        let frames: Vec<Option<Vec<u8>>> = std::thread::scope(|s| {
            // Hash the batch in order beside its compression.
            let sha = &mut sha;
            let batch = &batch;
            let hashing = s.spawn(move || batch.iter().for_each(|buf| sha.update(buf)));
            let handles: Vec<_> = batch
                .iter()
                .map(|buf| s.spawn(move || compress_chunk(buf, level)))
                .collect();
            let frames = handles
                .into_iter()
                .map(|h| h.join().expect("compress thread"))
                .collect::<Result<_>>();
            hashing.join().expect("hash thread");
            frames
        })?;
        for frame in frames {
            chunks.push(match frame {
                None => None,
                Some(f) => {
                    output
                        .write_all(&f)
                        .with_context(|| format!("write {}", out.display()))?;
                    let r = ChunkRef {
                        offset,
                        len: f.len() as u32,
                    };
                    offset += f.len() as u64;
                    Some(r)
                }
            });
        }
        idx += batch.len();
    }
    output.flush()?;
    Ok(LazyFile {
        object: object.to_string(),
        size,
        chunks,
        sha256: Some(format!("{:x}", sha.finalize())),
    })
}

fn compress_chunk(buf: &[u8], level: i32) -> Result<Option<Vec<u8>>> {
    if buf.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    let mut c = zstd::bulk::Compressor::new(level)?;
    c.set_parameter(zstd::zstd_safe::CParameter::ChecksumFlag(true))?;
    Ok(Some(c.compress(buf)?))
}

/// Decode one stored chunk; `raw_len` is its uncompressed length.
pub fn decode_chunk(frame: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    let out = zstd::bulk::decompress(frame, raw_len).context("zstd decode chunk")?;
    if out.len() != raw_len {
        bail!("chunk decoded to {} bytes, want {raw_len}", out.len());
    }
    Ok(out)
}

/// Write a template's lazy store directory into `out`: `vmstate`,
/// `memory.chunks`, `rootfs.chunks` (when the snapshot records a rootfs),
/// and `manifest.json` last.
pub fn pack_snapshot(
    tag: &str,
    vmstate: &Path,
    memory: &Path,
    rootfs: Option<&Path>,
    out: &Path,
    chunk_size: u64,
    level: i32,
) -> Result<LazyManifest> {
    std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    std::fs::copy(vmstate, out.join(VMSTATE))
        .with_context(|| format!("copy {}", vmstate.display()))?;
    let mem = pack_file(
        memory,
        &out.join(MEMORY_OBJECT),
        MEMORY_OBJECT,
        chunk_size,
        level,
    )?;
    let root = rootfs
        .map(|r| {
            pack_file(
                r,
                &out.join(ROOTFS_OBJECT),
                ROOTFS_OBJECT,
                chunk_size,
                level,
            )
        })
        .transpose()?;
    let manifest = LazyManifest {
        schema: SCHEMA,
        tag: tag.to_string(),
        chunk_size,
        rootfs_target: rootfs.map(Path::to_path_buf),
        memory: mem,
        rootfs: root,
        prefetch: Prefetch::default(),
    };
    manifest.validate()?;
    write_manifest(&out.join(MANIFEST), &manifest)?;
    Ok(manifest)
}

pub fn read_manifest(path: &Path) -> Result<LazyManifest> {
    let raw = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let m: LazyManifest =
        serde_json::from_slice(&raw).with_context(|| format!("parse {}", path.display()))?;
    m.validate()?;
    Ok(m)
}

pub fn write_manifest(path: &Path, m: &LazyManifest) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(m)?)
        .with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("rename {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterned(len: usize, zero_ranges: &[(usize, usize)]) -> Vec<u8> {
        let mut v: Vec<u8> = (0..len).map(|i| (i * 7 + i / 4096) as u8 | 1).collect();
        for &(a, b) in zero_ranges {
            v[a..b].fill(0);
        }
        v
    }

    #[test]
    fn pack_round_trips_and_skips_zero_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let cs = 64 * 1024u64;
        // 5.5 chunks: chunk 1 and 3 all zero, the last chunk short.
        let data = patterned(
            5 * cs as usize + 4096 * 3,
            &[
                (cs as usize, 2 * cs as usize),
                (3 * cs as usize, 4 * cs as usize),
            ],
        );
        let src = dir.path().join("memory.bin");
        std::fs::write(&src, &data).unwrap();
        let f = pack_file(&src, &dir.path().join("m.chunks"), "m.chunks", cs, 3).unwrap();
        assert_eq!(f.size, data.len() as u64);
        assert_eq!(f.chunks.len(), 6);
        assert!(f.chunks[1].is_none() && f.chunks[3].is_none());
        let blob = std::fs::read(dir.path().join("m.chunks")).unwrap();
        assert_eq!(blob.len() as u64, f.stored_bytes());
        let mut back = Vec::new();
        for (i, c) in f.chunks.iter().enumerate() {
            let len = f.chunk_len(cs, i) as usize;
            match c {
                None => back.extend(std::iter::repeat_n(0u8, len)),
                Some(c) => back.extend(
                    decode_chunk(&blob[c.offset as usize..][..c.len as usize], len).unwrap(),
                ),
            }
        }
        assert_eq!(back, data);
        assert_eq!(
            f.sha256.unwrap(),
            format!("{:x}", Sha256::digest(&data)),
            "the content hash covers every chunk, in order"
        );
    }

    #[test]
    fn rootfs_digest_moves_with_one_byte_of_the_rootfs_and_the_same_chunk_layout() {
        // Noise does not compress, so zstd stores each chunk raw: a changed
        // byte keeps every chunk's offset and length.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let a: Vec<u8> = (0..2 * 65536)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let mut b = a.clone();
        b[70_000] ^= 0x5A;
        let dir = tempfile::tempdir().unwrap();
        let manifest = |name: &str, data: &[u8]| {
            let src = dir.path().join(name);
            std::fs::write(&src, data).unwrap();
            let rootfs = pack_file(
                &src,
                &dir.path().join(format!("{name}.chunks")),
                "r",
                65536,
                3,
            )
            .unwrap();
            LazyManifest {
                schema: SCHEMA,
                tag: "tpl".into(),
                chunk_size: 65536,
                rootfs_target: None,
                memory: rootfs.clone(),
                rootfs: Some(rootfs),
                prefetch: Prefetch::default(),
            }
        };
        let (ma, mb) = (manifest("a", &a), manifest("b", &b));
        assert_eq!(
            serde_json::to_value(&ma.rootfs.as_ref().unwrap().chunks).unwrap(),
            serde_json::to_value(&mb.rootfs.as_ref().unwrap().chunks).unwrap(),
            "the same chunk layout"
        );
        assert_ne!(
            ma.rootfs_digest(),
            mb.rootfs_digest(),
            "a republished template with one byte changed must not match"
        );
    }

    #[test]
    fn corrupted_chunk_fails_to_decode() {
        let data = patterned(8192, &[]);
        let frame = compress_chunk(&data, 3).unwrap().unwrap();
        let mut bad = frame.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0xff;
        assert!(
            decode_chunk(&bad, data.len()).is_err(),
            "the frame checksum catches the flip"
        );
        assert_eq!(decode_chunk(&frame, data.len()).unwrap(), data);
    }

    #[test]
    fn validate_rejects_inconsistent_index() {
        let m = LazyManifest {
            schema: SCHEMA,
            tag: "t".into(),
            chunk_size: 4096,
            rootfs_target: None,
            memory: LazyFile {
                object: MEMORY_OBJECT.into(),
                size: 8193,
                chunks: vec![None, None],
                sha256: None,
            },
            rootfs: None,
            prefetch: Prefetch::default(),
        };
        assert!(m.validate().is_err(), "8193 bytes need 3 chunks");
        let mut ok = m.clone();
        ok.memory.chunks.push(None);
        ok.validate().unwrap();
        ok.prefetch.memory = vec![3];
        assert!(ok.validate().is_err(), "prefetch out of range");
    }
}
