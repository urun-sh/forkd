//! Incremental saves of a running sandbox.
//!
//! A save is a lazy manifest (schema [`SAVE_SCHEMA`]) of one branch snapshot:
//! memory and disk in [`SAVE_CHUNK_SIZE`] chunks, each named by its sha256.
//! Chunks that hash as they did in the previous save keep their reference to
//! the segment that already holds them; only the others (and the vmstate) go
//! into one new segment object. A save is therefore two uploads, and a node
//! restores it through the lazy view without downloading it first.
//!
//! Superseded data: [`SaveReport::stale_objects`] are the segments the
//! previous save read and this one does not. A segment under half live is
//! rewritten into the new one, and a manifest reads at most [`MAX_OBJECTS`]
//! segments, so a session's store stays bounded.

use crate::{
    hex, read_manifest, ChunkRef, LazyFile, LazyManifest, Prefetch, SaveIndex, SaveObject, Sha,
    SAVE_SCHEMA,
};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

/// Chunk size of a save: 1 MiB, so a scattered write re-uploads little.
pub const SAVE_CHUNK_SIZE: u64 = 1 << 20;

/// The most segments one save manifest reads: a restore presigns one URL
/// for each.
pub const MAX_OBJECTS: usize = 64;

/// Segment file written into [`SaveInput::out`].
pub const SEGMENT_FILE: &str = "segment";

pub struct SaveInput<'a> {
    pub tag: &'a str,
    pub vmstate: &'a Path,
    pub memory: &'a Path,
    pub rootfs: Option<&'a Path>,
    /// Manifest of the last save that is durably in the store.
    pub previous: Option<&'a Path>,
    pub out: &'a Path,
    /// zstd level per chunk.
    pub level: i32,
}

/// What a save wrote; `forkd save` prints it as JSON.
#[derive(Debug, Clone, Serialize)]
pub struct SaveReport {
    /// sha256 of the manifest's bytes.
    pub digest: String,
    pub manifest_path: PathBuf,
    pub segment_path: PathBuf,
    /// Store name of the segment, relative to the session's prefix.
    pub segment_object: String,
    pub segment_bytes: u64,
    pub manifest_bytes: u64,
    /// What the caller uploads: segment plus manifest.
    pub uploaded_bytes: u64,
    pub chunks: usize,
    /// Non-zero chunks whose bytes differ from the previous save's.
    pub changed_chunks: usize,
    /// Unchanged chunks moved out of a mostly dead or surplus segment.
    pub rewritten_chunks: usize,
    pub zero_chunks: usize,
    pub seconds: f64,
    /// Segments the previous save read and this one does not.
    pub stale_objects: Vec<String>,
}

/// One file being saved.
struct Input {
    file: File,
    path: PathBuf,
    size: u64,
    /// Per chunk; `None` is all zero.
    hashes: Vec<Option<Sha>>,
    /// Per chunk; `None` until written, unless kept from the previous save.
    refs: Vec<Option<ChunkRef>>,
}

impl Input {
    fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let size = file.metadata()?.len();
        let n = size.div_ceil(SAVE_CHUNK_SIZE) as usize;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            size,
            hashes: vec![None; n],
            refs: vec![None; n],
        })
    }

    fn chunk_len(&self, idx: usize) -> usize {
        SAVE_CHUNK_SIZE.min(self.size - idx as u64 * SAVE_CHUNK_SIZE) as usize
    }

    fn read<'b>(&self, idx: usize, buf: &'b mut [u8]) -> Result<&'b [u8]> {
        let buf = &mut buf[..self.chunk_len(idx)];
        let at = idx as u64 * SAVE_CHUNK_SIZE;
        self.file
            .read_exact_at(buf, at)
            .with_context(|| format!("read {} at {at}", self.path.display()))?;
        Ok(buf)
    }

    /// True when chunk `idx` lies in a hole, so it is zero without a read.
    fn is_hole(&self, idx: usize) -> bool {
        let start = idx as u64 * SAVE_CHUNK_SIZE;
        // SAFETY: lseek(2) on an open fd; every read of it is positional.
        let data =
            unsafe { libc::lseek(self.file.as_raw_fd(), start as libc::off_t, libc::SEEK_DATA) };
        if data < 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO);
        }
        data as u64 >= start + self.chunk_len(idx) as u64
    }

    fn hash(&mut self) -> Result<()> {
        let mut hashes = std::mem::take(&mut self.hashes);
        let this = &*self;
        let work = Mutex::new(hashes.chunks_mut(16).enumerate());
        parallel(|| {
            let mut buf = vec![0u8; SAVE_CHUNK_SIZE as usize];
            loop {
                let Some((group, slots)) = work.lock().unwrap().next() else {
                    return Ok(());
                };
                for (i, slot) in slots.iter_mut().enumerate() {
                    let idx = group * 16 + i;
                    if this.is_hole(idx) {
                        continue;
                    }
                    let data = this.read(idx, &mut buf)?;
                    if data.iter().any(|&b| b != 0) {
                        *slot = Some(Sha(Sha256::digest(data).into()));
                    }
                }
            }
        })?;
        self.hashes = hashes;
        Ok(())
    }

    /// Keep the previous save's reference for every chunk that did not change.
    fn keep(&mut self, previous: &LazyFile) {
        for idx in 0..self.hashes.len() {
            let Some(Some(old)) = previous.chunks.get(idx) else {
                continue;
            };
            if old.sha256 == self.hashes[idx]
                && previous.chunk_len(SAVE_CHUNK_SIZE, idx) as usize == self.chunk_len(idx)
            {
                self.refs[idx] = Some(*old);
            }
        }
    }

    fn into_lazy(self) -> LazyFile {
        LazyFile {
            object: String::new(),
            size: self.size,
            chunks: self.refs,
        }
    }
}

/// Run `work` on one thread per core, at most 16.
fn parallel(work: impl Fn() -> Result<()> + Sync) -> Result<()> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(16);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads).map(|_| s.spawn(&work)).collect();
        handles
            .into_iter()
            .try_for_each(|h| h.join().expect("save thread"))
    })
}

struct Segment {
    out: std::io::BufWriter<File>,
    len: u64,
    sha: Sha256,
}

impl Segment {
    fn append(&mut self, frame: &[u8]) -> std::io::Result<u64> {
        let offset = self.len;
        self.out.write_all(frame)?;
        self.sha.update(frame);
        self.len += frame.len() as u64;
        Ok(offset)
    }
}

fn compressor(level: i32) -> Result<zstd::bulk::Compressor<'static>> {
    let mut c = zstd::bulk::Compressor::new(level)?;
    c.set_parameter(zstd::zstd_safe::CParameter::ChecksumFlag(true))?;
    Ok(c)
}

/// Which of the previous save's segments this save keeps reading: not one
/// that is under half live, and at most `MAX_OBJECTS - 1` (the new segment
/// is one more), the most live first.
fn retained(objects: &[SaveObject], live: &[u64]) -> Vec<bool> {
    let mut order: Vec<usize> = (0..objects.len())
        .filter(|&i| live[i] > 0 && live[i] * 2 >= objects[i].bytes)
        .collect();
    order.sort_by_key(|&i| std::cmp::Reverse(live[i]));
    let mut keep = vec![false; objects.len()];
    for &i in order.iter().take(MAX_OBJECTS - 1) {
        keep[i] = true;
    }
    keep
}

/// Write `out/segment` and `out/manifest.json` for one save.
pub fn save(input: &SaveInput) -> Result<SaveReport> {
    let t0 = Instant::now();
    let previous = input
        .previous
        .map(|p| -> Result<LazyManifest> {
            let m = read_manifest(p)?;
            if m.save.is_none() || m.chunk_size != SAVE_CHUNK_SIZE {
                bail!("{} is not a save manifest", p.display());
            }
            Ok(m)
        })
        .transpose()?;
    let index = previous.as_ref().and_then(|m| m.save.as_ref());
    let objects: &[SaveObject] = index.map_or(&[], |s| &s.objects);

    let mut files = vec![Input::open(input.memory)?];
    if let Some(rootfs) = input.rootfs {
        files.push(Input::open(rootfs)?);
    }
    for (i, f) in files.iter_mut().enumerate() {
        f.hash()?;
        let old = previous.as_ref().and_then(|m| match i {
            0 => Some(&m.memory),
            _ => m.rootfs.as_ref(),
        });
        if let Some(old) = old {
            f.keep(old);
        }
    }
    let chunks: usize = files.iter().map(|f| f.hashes.len()).sum();
    let zero_chunks = files
        .iter()
        .flat_map(|f| &f.hashes)
        .filter(|h| h.is_none())
        .count();
    let unchanged = files.iter().flat_map(|f| &f.refs).flatten().count();
    let changed_chunks = chunks - zero_chunks - unchanged;

    let mut live = vec![0u64; objects.len()];
    for c in files.iter().flat_map(|f| &f.refs).flatten() {
        live[c.object.expect("validated save chunk") as usize] += u64::from(c.len);
    }
    let keep = retained(objects, &live);
    let mut new_objects = Vec::new();
    let renumber: Vec<Option<u32>> = objects
        .iter()
        .zip(&keep)
        .map(|(o, &keep)| {
            keep.then(|| {
                new_objects.push(o.clone());
                new_objects.len() as u32 - 1
            })
        })
        .collect();
    let new_idx = new_objects.len() as u32;
    let mut rewritten_chunks = 0;
    for f in &mut files {
        for r in &mut f.refs {
            if let Some(c) = r {
                match renumber[c.object.expect("validated save chunk") as usize] {
                    Some(i) => c.object = Some(i),
                    None => {
                        *r = None;
                        rewritten_chunks += 1;
                    }
                }
            }
        }
    }

    std::fs::create_dir_all(input.out)
        .with_context(|| format!("create {}", input.out.display()))?;
    let segment_path = input.out.join(SEGMENT_FILE);
    let segment = Mutex::new(Segment {
        out: std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&segment_path)
                .with_context(|| format!("create {}", segment_path.display()))?,
        ),
        len: 0,
        sha: Sha256::new(),
    });
    for f in &mut files {
        let mut refs = std::mem::take(&mut f.refs);
        let this = &*f;
        let work = Mutex::new(
            refs.iter_mut()
                .enumerate()
                .filter(|(i, r)| r.is_none() && this.hashes[*i].is_some()),
        );
        parallel(|| {
            let mut zstd = compressor(input.level)?;
            let mut buf = vec![0u8; SAVE_CHUNK_SIZE as usize];
            let mut frame =
                Vec::with_capacity(zstd::zstd_safe::compress_bound(SAVE_CHUNK_SIZE as usize));
            loop {
                let Some((idx, slot)) = work.lock().unwrap().next() else {
                    return Ok(());
                };
                let data = this.read(idx, &mut buf)?;
                frame.clear();
                zstd.compress_to_buffer(data, &mut frame)?;
                let offset = segment.lock().unwrap().append(&frame)?;
                *slot = Some(ChunkRef {
                    offset,
                    len: frame.len() as u32,
                    object: Some(new_idx),
                    sha256: this.hashes[idx],
                });
            }
        })?;
        f.refs = refs;
    }
    let mut segment = segment.into_inner().unwrap();
    let chunk_bytes = segment.len;

    let vmstate = std::fs::read(input.vmstate)
        .with_context(|| format!("read {}", input.vmstate.display()))?;
    let frame = compressor(input.level)?.compress(&vmstate)?;
    let vmstate_ref = ChunkRef {
        offset: segment.append(&frame)?,
        len: frame.len() as u32,
        object: Some(new_idx),
        sha256: Some(Sha(Sha256::digest(&vmstate).into())),
    };
    segment.out.flush()?;
    segment.out.get_ref().sync_all()?;
    let segment_object = format!("seg/{}", hex(&segment.sha.finalize()));
    new_objects.push(SaveObject {
        name: segment_object.clone(),
        bytes: chunk_bytes,
    });
    let stale_objects = objects
        .iter()
        .filter(|old| new_objects.iter().all(|new| new.name != old.name))
        .map(|old| old.name.clone())
        .collect();

    let mut files = files.into_iter().map(Input::into_lazy);
    let manifest = LazyManifest {
        schema: SAVE_SCHEMA,
        tag: input.tag.to_string(),
        chunk_size: SAVE_CHUNK_SIZE,
        rootfs_target: input.rootfs.map(Path::to_path_buf),
        memory: files.next().expect("memory is always saved"),
        rootfs: files.next(),
        prefetch: Prefetch::default(),
        save: Some(SaveIndex {
            seq: index.map_or(0, |s| s.seq) + 1,
            objects: new_objects,
            vmstate: vmstate_ref,
            vmstate_size: vmstate.len() as u64,
        }),
    };
    manifest.validate()?;
    let bytes = serde_json::to_vec(&manifest)?;
    let manifest_path = input.out.join(crate::MANIFEST);
    std::fs::write(&manifest_path, &bytes)
        .with_context(|| format!("write {}", manifest_path.display()))?;

    Ok(SaveReport {
        digest: hex(&Sha256::digest(&bytes)),
        manifest_path,
        segment_path,
        segment_object,
        segment_bytes: segment.len,
        manifest_bytes: bytes.len() as u64,
        uploaded_bytes: segment.len + bytes.len() as u64,
        chunks,
        changed_chunks,
        rewritten_chunks,
        zero_chunks,
        seconds: t0.elapsed().as_secs_f64(),
        stale_objects,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::{FillSlots, LazyTag, Objects, NODE_FILL_SLOTS};
    use std::collections::HashMap;
    use std::sync::Arc;

    const MIB: usize = SAVE_CHUNK_SIZE as usize;

    /// The session's store prefix, as a map of object name to bytes.
    #[derive(Default)]
    struct Store(Mutex<HashMap<String, Vec<u8>>>);

    impl Objects for Store {
        fn get(&self, object: &str) -> Result<Vec<u8>> {
            self.0
                .lock()
                .unwrap()
                .get(object)
                .cloned()
                .with_context(|| format!("no object {object}"))
        }
        fn get_range(&self, object: &str, offset: u64, len: u32) -> Result<Vec<u8>> {
            Ok(self.get(object)?[offset as usize..][..len as usize].to_vec())
        }
    }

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

    struct Sandbox {
        dir: tempfile::TempDir,
        store: Arc<Store>,
        memory: Vec<u8>,
        rootfs: Vec<u8>,
        saves: usize,
    }

    impl Sandbox {
        fn new() -> Self {
            let mut memory = noise(1, 8 * MIB);
            memory[2 * MIB..4 * MIB].fill(0);
            Self {
                dir: tempfile::tempdir().unwrap(),
                store: Arc::default(),
                memory,
                // A short last chunk.
                rootfs: noise(2, 5 * MIB + 4096),
                saves: 0,
            }
        }

        /// Save the current bytes against `previous` and upload the result.
        fn save(&mut self, previous: Option<&SaveReport>) -> SaveReport {
            self.saves += 1;
            let d = self.dir.path().join(self.saves.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("vmstate"), format!("vmstate {}", self.saves)).unwrap();
            std::fs::write(d.join("memory.bin"), &self.memory).unwrap();
            std::fs::write(d.join("rootfs.ext4"), &self.rootfs).unwrap();
            let r = save(&SaveInput {
                tag: "t",
                vmstate: &d.join("vmstate"),
                memory: &d.join("memory.bin"),
                rootfs: Some(&d.join("rootfs.ext4")),
                previous: previous.map(|p| p.manifest_path.as_path()),
                out: &d.join("out"),
                level: 1,
            })
            .unwrap();
            let segment = std::fs::read(&r.segment_path).unwrap();
            assert_eq!(
                r.segment_object,
                format!("seg/{}", hex(&Sha256::digest(&segment)))
            );
            assert_eq!(r.segment_bytes, segment.len() as u64);
            assert_eq!(r.uploaded_bytes, r.segment_bytes + r.manifest_bytes);
            self.store
                .0
                .lock()
                .unwrap()
                .insert(r.segment_object.clone(), segment);
            r
        }

        /// Restore `r` from the store alone and compare every byte.
        fn assert_restores(&self, r: &SaveReport, memory: &[u8], rootfs: &[u8]) {
            let m = read_manifest(&r.manifest_path).unwrap();
            assert_eq!(
                crate::serve::fetch_vmstate(&m, self.store.as_ref()).unwrap(),
                format!("vmstate {}", m.save.as_ref().unwrap().seq).into_bytes()
            );
            let dir = tempfile::tempdir().unwrap();
            let tag = LazyTag::open(
                "t",
                dir.path(),
                m,
                self.store.clone(),
                FillSlots::new(NODE_FILL_SLOTS),
            )
            .unwrap();
            tag.hydrate_now().unwrap();
            assert!(std::fs::read(dir.path().join("cache/memory.bin")).unwrap() == memory);
            assert!(std::fs::read(dir.path().join("cache/rootfs.ext4")).unwrap() == rootfs);
        }
    }

    #[test]
    fn a_second_save_uploads_only_the_changed_chunks() {
        let mut s = Sandbox::new();
        let first = s.save(None);
        // 8 memory + 6 rootfs chunks, memory 2 and 3 zero.
        assert_eq!(
            (first.chunks, first.zero_chunks, first.changed_chunks),
            (14, 2, 12)
        );
        let (memory1, rootfs1) = (s.memory.clone(), s.rootfs.clone());

        s.memory[5 * MIB + 7] ^= 1; // one byte of memory
        s.memory[2 * MIB] = 9; // a chunk that was zero
        s.rootfs[5 * MIB + 100] ^= 1; // the short last chunk
        let second = s.save(Some(&first));
        assert_eq!((second.changed_chunks, second.rewritten_chunks), (3, 0));
        // Two full chunks of noise (one nearly zero) and 4 KiB, not 12 MiB.
        assert!(
            second.segment_bytes < (MIB + MIB / 2) as u64,
            "{}",
            second.segment_bytes
        );
        assert!(second.stale_objects.is_empty());

        s.assert_restores(&second, &s.memory, &s.rootfs);
        s.assert_restores(&first, &memory1, &rootfs1);

        // Nothing changed: the segment holds the vmstate alone.
        let third = s.save(Some(&second));
        assert_eq!(third.changed_chunks, 0);
        assert!(third.segment_bytes < 1024);
        assert_ne!(third.digest, second.digest);
        s.assert_restores(&third, &s.memory, &s.rootfs);
    }

    #[test]
    fn a_mostly_dead_segment_is_rewritten_and_reported_stale() {
        let mut s = Sandbox::new();
        let first = s.save(None);
        // Change 8 of the 12 chunks the first segment holds.
        s.memory[..2 * MIB].copy_from_slice(&noise(7, 2 * MIB));
        s.memory[4 * MIB..8 * MIB].copy_from_slice(&noise(8, 4 * MIB));
        s.rootfs[..2 * MIB].copy_from_slice(&noise(9, 2 * MIB));
        let second = s.save(Some(&first));
        assert_eq!((second.changed_chunks, second.rewritten_chunks), (8, 4));
        assert_eq!(second.stale_objects, vec![first.segment_object.clone()]);
        // What is stale is not needed to restore the newer save.
        s.store.0.lock().unwrap().remove(&first.segment_object);
        s.assert_restores(&second, &s.memory, &s.rootfs);
    }

    #[test]
    fn a_manifest_reads_a_bounded_number_of_segments() {
        let objects: Vec<SaveObject> = (0..100)
            .map(|i| SaveObject {
                name: i.to_string(),
                bytes: 100,
            })
            .collect();
        let live: Vec<u64> = (0..100).map(|i| 100 - i % 60).collect();
        let keep = retained(&objects, &live);
        assert_eq!(keep.iter().filter(|&&k| k).count(), MAX_OBJECTS - 1);
        // Under half live goes first, whatever the cap.
        assert_eq!(retained(&objects[..2], &[49, 50]), vec![false, true]);
    }

    #[test]
    fn a_corrupted_segment_fails_the_restore() {
        let mut s = Sandbox::new();
        let first = s.save(None);
        let m = read_manifest(&first.manifest_path).unwrap();
        // Swap in another valid zstd frame of the right length: only the
        // chunk's sha256 can tell.
        let c = m.memory.chunks[0].unwrap();
        let forged = compressor(1).unwrap().compress(&noise(99, MIB)).unwrap();
        assert_eq!(forged.len(), c.len as usize);
        s.store
            .0
            .lock()
            .unwrap()
            .get_mut(&first.segment_object)
            .unwrap()[c.offset as usize..][..forged.len()]
            .copy_from_slice(&forged);
        let dir = tempfile::tempdir().unwrap();
        let tag = LazyTag::open(
            "t",
            dir.path(),
            m,
            s.store.clone(),
            FillSlots::new(NODE_FILL_SLOTS),
        )
        .unwrap();
        assert!(tag.read(crate::serve::Kind::Memory, 0, 4096).is_err());
    }

    #[test]
    fn a_save_tag_is_not_a_delta_template() {
        let mut s = Sandbox::new();
        let first = s.save(None);
        let root = s.dir.path().join("snapshots");
        let lazy = crate::delta::lazy_root_of(&root).join("restored");
        std::fs::create_dir_all(&lazy).unwrap();
        std::fs::copy(&first.manifest_path, lazy.join(crate::MANIFEST)).unwrap();
        assert_eq!(crate::delta::base_of_source(&root, "restored"), None);
    }

    #[test]
    fn a_template_manifest_is_refused_as_previous() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("memory.bin"), noise(1, MIB)).unwrap();
        std::fs::write(dir.path().join("vmstate"), "v").unwrap();
        let out = dir.path().join("t");
        crate::pack_snapshot(
            "t",
            &dir.path().join("vmstate"),
            &dir.path().join("memory.bin"),
            None,
            &out,
            SAVE_CHUNK_SIZE,
            1,
        )
        .unwrap();
        let err = save(&SaveInput {
            tag: "t",
            vmstate: &dir.path().join("vmstate"),
            memory: &dir.path().join("memory.bin"),
            rootfs: None,
            previous: Some(&out.join(crate::MANIFEST)),
            out: &dir.path().join("out"),
            level: 1,
        })
        .unwrap_err();
        assert!(err.to_string().contains("not a save manifest"), "{err:#}");
    }
}
