//! Node side of a lazy template: chunks fetched on first touch into a
//! node-local cache, a per-child copy-on-write rootfs, background prefetch
//! and hydration, and the registry the controller drives.
//!
//! Layout under the lazy root (one directory per tag):
//!
//! ```text
//! <lazy_root>/<tag>/manifest.json   the template's index
//! <lazy_root>/<tag>/vmstate         fetched whole at register
//! <lazy_root>/<tag>/cache/          memory.bin + rootfs.ext4, sparse, filled chunk by chunk
//! <lazy_root>/<tag>/clones/         per-child rootfs deltas (sparse)
//! <lazy_root>/<tag>/mnt/            the FUSE view: memory.bin, rootfs.ext4, clones/
//! <lazy_root>/<tag>/complete        written once every chunk is in cache/
//! ```
//!
//! The tag's `snapshot.json` points Firecracker's memory at `mnt/memory.bin`
//! and the rootfs path baked in the vmstate is a symlink to
//! `mnt/rootfs.ext4`. Once the cache holds every chunk, both are switched to
//! the plain files in `cache/`, so later children take the ordinary local
//! path (reflinked rootfs, page-cache-shared memory) with no FUSE in the way.
//! Children started before the switch keep their FUSE-backed files for life.

use crate::{decode_chunk, ChunkRef, LazyFile, LazyManifest, Prefetch, MANIFEST, VMSTATE};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::{Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Copy-on-write granularity of a child's rootfs delta.
pub const CLONE_BLOCK: u64 = 4096;

/// Threads fetching the recorded prefetch list. High: these are the chunks
/// the guest is about to fault on.
const PREFETCH_THREADS: usize = 16;
/// Threads hydrating the rest once prefetch is done. A create waits for the
/// whole template (urun-python gates the seat on `local`), so this is the
/// create's critical path: one store range read runs ~10 MB/s.
const HYDRATE_THREADS: usize = 32;
/// Threads fetching what is left of a template before a pause of one of its
/// children: the pause copies the template's files and waits on this.
const BRANCH_THREADS: usize = 16;
/// Attempts per chunk read before the read fails with EIO.
const FETCH_ATTEMPTS: u32 = 4;
/// Store range reads the background fills of every tag on this node run at
/// once (prefetch, hydrate, pause fill), whatever their thread counts: two
/// templates filling at once must not double the load on the store. Demand
/// reads (a guest fault) take no slot.
pub const NODE_FILL_SLOTS: usize = 48;
/// A store that answers 429 or 503 is asked to slow down, not failing: such
/// a read is retried this many times, apart from [`FETCH_ATTEMPTS`], after
/// [`throttle_backoff`].
const THROTTLE_ATTEMPTS: u32 = 8;
#[cfg(not(test))]
const THROTTLE_BASE: Duration = Duration::from_millis(500);
#[cfg(test)]
const THROTTLE_BASE: Duration = Duration::from_millis(1);
const THROTTLE_MAX: Duration = Duration::from_secs(30);

/// The store answered 429 or 503: slow down (`Retry-After`, when it says).
#[derive(Debug)]
pub struct Throttled {
    pub status: u16,
    pub retry_after: Option<Duration>,
}

impl std::fmt::Display for Throttled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "store throttled the read (HTTP {})", self.status)
    }
}

impl std::error::Error for Throttled {}

/// The wait before the `n`th retry of a throttled read: the store's
/// `Retry-After`, else 2^n x [`THROTTLE_BASE`], at most [`THROTTLE_MAX`],
/// plus up to half again so the fill threads do not retry in step.
fn throttle_backoff(n: u32, retry_after: Option<Duration>) -> Duration {
    let wait = retry_after
        .map(|d| d.max(THROTTLE_BASE))
        .unwrap_or_else(|| THROTTLE_BASE.saturating_mul(1u32.checked_shl(n).unwrap_or(u32::MAX)))
        .min(THROTTLE_MAX);
    let spread = (wait / 2).as_nanos() as u64;
    if spread == 0 {
        return wait;
    }
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;
    wait + Duration::from_nanos(seed % spread)
}

/// The node-wide cap on background fill reads ([`NODE_FILL_SLOTS`]), shared
/// by every tag of one [`LazyRoot`].
pub struct FillSlots {
    max: usize,
    used: Mutex<usize>,
    cv: Condvar,
}

impl FillSlots {
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max: max.max(1),
            used: Mutex::new(0),
            cv: Condvar::new(),
        })
    }

    /// Wait for a free slot; it is given back when the guard drops.
    fn acquire(&self) -> FillSlot<'_> {
        let used = self.used.lock().unwrap();
        let mut used = self.cv.wait_while(used, |n| *n >= self.max).unwrap();
        *used += 1;
        FillSlot(self)
    }
}

struct FillSlot<'a>(&'a FillSlots);

impl Drop for FillSlot<'_> {
    fn drop(&mut self) {
        *self.0.used.lock().unwrap() -= 1;
        self.0.cv.notify_one();
    }
}

/// Where chunk bytes come from: the template's store directory.
pub trait Objects: Send + Sync {
    /// The whole object.
    fn get(&self, object: &str) -> Result<Vec<u8>>;
    /// `len` bytes at `offset` of the object.
    fn get_range(&self, object: &str, offset: u64, len: u32) -> Result<Vec<u8>>;
}

/// Objects behind presigned GET URLs, one per object name. The caller
/// (urun-python, which holds the store credentials) presigns them; forkd
/// never sees a store key. [`HttpObjects::set_urls`] refreshes them.
pub struct HttpObjects {
    urls: RwLock<HashMap<String, String>>,
    agent: ureq::Agent,
}

impl HttpObjects {
    pub fn new(urls: HashMap<String, String>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(30))
            .max_idle_connections_per_host(64)
            .build();
        Self {
            urls: RwLock::new(urls),
            agent,
        }
    }

    pub fn set_urls(&self, urls: HashMap<String, String>) {
        *self.urls.write().unwrap() = urls;
    }

    fn url(&self, object: &str) -> Result<String> {
        self.urls
            .read()
            .unwrap()
            .get(object)
            .cloned()
            .with_context(|| format!("no URL for lazy object {object}"))
    }

    fn read_body(resp: ureq::Response, cap: usize) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(cap);
        std::io::Read::read_to_end(&mut resp.into_reader(), &mut buf)?;
        Ok(buf)
    }
}

impl Objects for HttpObjects {
    fn get(&self, object: &str) -> Result<Vec<u8>> {
        let resp = self
            .agent
            .get(&self.url(object)?)
            .call()
            .with_context(|| format!("GET {object}"))?;
        Self::read_body(resp, 1 << 20)
    }

    fn get_range(&self, object: &str, offset: u64, len: u32) -> Result<Vec<u8>> {
        let range = format!("bytes={}-{}", offset, offset + len as u64 - 1);
        let resp = match self
            .agent
            .get(&self.url(object)?)
            .set("Range", &range)
            .call()
        {
            Ok(resp) => resp,
            Err(ureq::Error::Status(status @ (429 | 503), resp)) => {
                let retry_after = resp
                    .header("Retry-After")
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(Duration::from_secs);
                return Err(anyhow::Error::new(Throttled {
                    status,
                    retry_after,
                })
                .context(format!("GET {object} {range}")));
            }
            Err(e) => return Err(anyhow::Error::new(e).context(format!("GET {object} {range}"))),
        };
        if resp.status() != 206 {
            bail!("GET {object} {range}: status {} (want 206)", resp.status());
        }
        let body = Self::read_body(resp, len as usize)?;
        if body.len() != len as usize {
            bail!("GET {object} {range}: {} bytes (want {len})", body.len());
        }
        Ok(body)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Demand,
    Prefetch,
    Hydrate,
}

const ABSENT: u8 = 0;
/// A fill thread is fetching the chunk.
const FETCHING: u8 = 1;
const PRESENT: u8 = 2;
/// A guest fault is fetching the chunk.
const DEMAND_FETCHING: u8 = 3;

/// The most a guest fault waits on the store, retries and throttling
/// included: past it the read fails with EIO rather than stall the guest
/// (and the FUSE worker serving it) for minutes of fill-paced backoff.
const DEMAND_DEADLINE: Duration = Duration::from_secs(3);

/// The object holding chunk `c`: one of a save's `segments`, else the
/// template file's own object.
fn object_of<'a>(c: &ChunkRef, segments: &'a [String], template: &'a str) -> &'a str {
    c.object.map_or(template, |i| &segments[i as usize])
}

/// [`decode_chunk`], plus the chunk's sha256 where the manifest names it.
fn decode_verified(c: &ChunkRef, frame: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    let data = decode_chunk(frame, raw_len)?;
    if let Some(want) = c.sha256 {
        if Sha256::digest(&data)[..] != want.0 {
            bail!("chunk at {} does not match its sha256", c.offset);
        }
    }
    Ok(data)
}

/// The vmstate behind `manifest`: a template's own object, or its frame in
/// a save's segment.
pub(crate) fn fetch_vmstate(manifest: &LazyManifest, objects: &dyn Objects) -> Result<Vec<u8>> {
    let Some(save) = &manifest.save else {
        return objects.get(VMSTATE);
    };
    let c = save.vmstate;
    let object = &save.objects[c.object.context("vmstate names no object")? as usize].name;
    let frame = objects.get_range(object, c.offset, c.len)?;
    decode_verified(&c, &frame, save.vmstate_size as usize)
}

/// One lazily filled file: a sparse cache file plus per-chunk state.
pub struct Source {
    pub kind: Kind,
    file: LazyFile,
    /// Object names a save's chunks index into; empty for a template.
    segments: Vec<String>,
    chunk_size: u64,
    cache: File,
    cache_path: PathBuf,
    state: Vec<AtomicU8>,
    touched: Vec<AtomicBool>,
    missing: AtomicUsize,
    lock: Mutex<()>,
    cv: Condvar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Memory,
    Rootfs,
}

impl Source {
    fn open(
        kind: Kind,
        file: LazyFile,
        segments: Vec<String>,
        chunk_size: u64,
        cache_path: PathBuf,
    ) -> Result<Self> {
        let cache = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&cache_path)
            .with_context(|| format!("create cache {}", cache_path.display()))?;
        cache.set_len(file.size)?;
        let state: Vec<AtomicU8> = file
            .chunks
            .iter()
            .map(|c| AtomicU8::new(if c.is_some() { ABSENT } else { PRESENT }))
            .collect();
        let missing = file.chunks.iter().filter(|c| c.is_some()).count();
        let touched = (0..file.chunks.len())
            .map(|_| AtomicBool::new(false))
            .collect();
        Ok(Self {
            kind,
            file,
            segments,
            chunk_size,
            cache,
            cache_path,
            state,
            touched,
            missing: AtomicUsize::new(missing),
            lock: Mutex::new(()),
            cv: Condvar::new(),
        })
    }

    pub fn size(&self) -> u64 {
        self.file.size
    }

    pub fn chunks(&self) -> usize {
        self.file.chunks.len()
    }

    fn is_present(&self, idx: usize) -> bool {
        self.state[idx].load(Ordering::Acquire) == PRESENT
    }

    /// Make chunk `idx` present in the cache, fetching it if nobody has.
    /// Concurrent callers for one chunk share one fetch.
    fn ensure(
        &self,
        idx: usize,
        why: Why,
        objects: &dyn Objects,
        stats: &Stats,
    ) -> std::io::Result<()> {
        let demand = matches!(why, Why::Demand);
        let mine = if demand { DEMAND_FETCHING } else { FETCHING };
        loop {
            match self.state[idx].load(Ordering::Acquire) {
                PRESENT => return Ok(()),
                ABSENT => {
                    if self.state[idx]
                        .compare_exchange(ABSENT, mine, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        continue;
                    }
                    let r = self.fetch(idx, why, objects, stats);
                    self.settle(idx, mine, r.is_ok());
                    return self.eio(idx, r);
                }
                // A guest fault never waits behind a fill (which may be
                // backing off a throttled store for minutes): it reads the
                // chunk itself, on its own deadline. Both write the same bytes.
                FETCHING if demand => {
                    let r = self.fetch(idx, why, objects, stats);
                    if r.is_ok() {
                        self.settle(idx, FETCHING, true);
                    }
                    return self.eio(idx, r);
                }
                _ => {
                    // A fill waits out any fetch; a fault only another
                    // fault's, which is bounded by DEMAND_DEADLINE.
                    let g = self.lock.lock().unwrap();
                    let _g = self
                        .cv
                        .wait_while(g, |_| match self.state[idx].load(Ordering::Acquire) {
                            DEMAND_FETCHING => true,
                            FETCHING => !demand,
                            _ => false,
                        })
                        .unwrap();
                }
            }
        }
    }

    fn eio(&self, idx: usize, r: Result<()>) -> std::io::Result<()> {
        r.map_err(|e| {
            tracing::error!(kind = ?self.kind, chunk = idx, error = %format!("{e:#}"), "lazy chunk fetch failed");
            std::io::Error::from_raw_os_error(libc::EIO)
        })
    }

    /// A fetch of chunk `idx` that held it in state `from` ended: present
    /// on success, absent again on failure, unless a guest fault's own read
    /// made it present meanwhile (then it stays present, counted once).
    /// Wakes the waiters.
    fn settle(&self, idx: usize, from: u8, ok: bool) {
        let next = if ok { PRESENT } else { ABSENT };
        if self.state[idx]
            .compare_exchange(from, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && ok
        {
            self.missing.fetch_sub(1, Ordering::AcqRel);
        }
        let _g = self.lock.lock().unwrap();
        self.cv.notify_all();
    }

    fn fetch(&self, idx: usize, why: Why, objects: &dyn Objects, stats: &Stats) -> Result<()> {
        let c = self.file.chunks[idx].expect("only stored chunks are fetched");
        let raw_len = self.file.chunk_len(self.chunk_size, idx) as usize;
        let t0 = Instant::now();
        // A guest fault stops retrying at its deadline; a fill keeps the
        // whole ladder.
        let deadline = matches!(why, Why::Demand).then(|| t0 + DEMAND_DEADLINE);
        let left = || deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let (mut failures, mut throttles) = (0, 0);
        loop {
            let e = match objects
                .get_range(
                    object_of(&c, &self.segments, &self.file.object),
                    c.offset,
                    c.len,
                )
                .and_then(|frame| decode_verified(&c, &frame, raw_len))
            {
                Ok(data) => {
                    self.cache
                        .write_all_at(&data, idx as u64 * self.chunk_size)
                        .with_context(|| format!("write {}", self.cache_path.display()))?;
                    stats.add(why, c.len as u64, t0.elapsed());
                    return Ok(());
                }
                Err(e) => e,
            };
            if left() == Some(Duration::ZERO) {
                return Err(e.context(format!(
                    "{:?} chunk {idx}: guest read past its {DEMAND_DEADLINE:?} deadline after \
                     {failures} failed and {throttles} throttled reads",
                    self.kind
                )));
            }
            let cap = |d: Duration| left().map_or(d, |l| d.min(l));
            // A store asking to slow down is waited out, not spent from the
            // error budget; the fill slot stays held meanwhile.
            if let Some(t) = e.downcast_ref::<Throttled>() {
                if throttles < THROTTLE_ATTEMPTS {
                    std::thread::sleep(cap(throttle_backoff(throttles, t.retry_after)));
                    throttles += 1;
                    continue;
                }
            }
            failures += 1;
            if failures >= FETCH_ATTEMPTS {
                return Err(e.context(format!(
                    "{:?} chunk {idx} after {failures} failed and {throttles} throttled reads",
                    self.kind
                )));
            }
            std::thread::sleep(cap(Duration::from_millis(100 << failures)));
        }
    }

    /// Read `[offset, offset+len)` (clamped to the file), fetching what is
    /// missing. Every chunk read on this path is recorded in the trace.
    fn read(&self, offset: u64, len: u64, tag: &LazyTag) -> std::io::Result<Vec<u8>> {
        let end = (offset + len).min(self.file.size);
        if offset >= end {
            return Ok(Vec::new());
        }
        let first = (offset / self.chunk_size) as usize;
        let last = ((end - 1) / self.chunk_size) as usize;
        for idx in first..=last {
            if !self.touched[idx].swap(true, Ordering::AcqRel) {
                tag.trace.lock().unwrap().push((self.kind, idx as u32));
            }
            self.ensure(idx, Why::Demand, tag.objects.as_ref(), &tag.stats)?;
        }
        let mut buf = vec![0u8; (end - offset) as usize];
        self.cache.read_exact_at(&mut buf, offset)?;
        Ok(buf)
    }
}

/// Upper bounds, in seconds, of the chunk fetch latency histogram.
pub const FETCH_SECONDS_BUCKETS: [f64; 8] = [0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

#[derive(Default)]
pub struct Stats {
    pub demand_bytes: AtomicU64,
    pub prefetch_bytes: AtomicU64,
    pub hydrate_bytes: AtomicU64,
    pub demand_chunks: AtomicU64,
    pub prefetch_chunks: AtomicU64,
    pub hydrate_chunks: AtomicU64,
    /// Fetches per latency bucket, not cumulative; the last slot is `+Inf`.
    fetch_buckets: [AtomicU64; FETCH_SECONDS_BUCKETS.len() + 1],
    fetch_micros: AtomicU64,
}

impl Stats {
    /// One chunk fetched: `n` stored bytes, `took` from the first attempt
    /// to the chunk landing in the cache (retries included).
    fn add(&self, why: Why, n: u64, took: Duration) {
        let (bytes, chunks) = match why {
            Why::Demand => (&self.demand_bytes, &self.demand_chunks),
            Why::Prefetch => (&self.prefetch_bytes, &self.prefetch_chunks),
            Why::Hydrate => (&self.hydrate_bytes, &self.hydrate_chunks),
        };
        bytes.fetch_add(n, Ordering::Relaxed);
        chunks.fetch_add(1, Ordering::Relaxed);
        let secs = took.as_secs_f64();
        let slot = FETCH_SECONDS_BUCKETS
            .iter()
            .position(|&le| secs <= le)
            .unwrap_or(FETCH_SECONDS_BUCKETS.len());
        self.fetch_buckets[slot].fetch_add(1, Ordering::Relaxed);
        self.fetch_micros
            .fetch_add(took.as_micros() as u64, Ordering::Relaxed);
    }

    fn latency(&self) -> FetchLatency {
        let mut seen = 0;
        let buckets = FETCH_SECONDS_BUCKETS
            .iter()
            .zip(&self.fetch_buckets)
            .map(|(&le, n)| {
                seen += n.load(Ordering::Relaxed);
                (le, seen)
            })
            .collect();
        FetchLatency {
            buckets,
            count: seen + self.fetch_buckets[FETCH_SECONDS_BUCKETS.len()].load(Ordering::Relaxed),
            sum_seconds: self.fetch_micros.load(Ordering::Relaxed) as f64 / 1e6,
        }
    }
}

/// Chunk fetch latency as a Prometheus histogram.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FetchLatency {
    /// `(upper bound in seconds, fetches at or under it)`, cumulative.
    pub buckets: Vec<(f64, u64)>,
    pub count: u64,
    pub sum_seconds: f64,
}

/// Prometheus text for the served tags, appended to the daemon's `/metrics`.
/// Labels: `tag`, and `why` (demand: a guest or disk read waited on the
/// chunk; prefetch: the recorded list; hydrate: the background fill).
pub fn prometheus(statuses: &[LazyStatus]) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    if statuses.is_empty() {
        return o;
    }
    let by_why = |s: &LazyStatus| {
        [
            ("demand", s.demand_chunks, s.demand_bytes),
            ("prefetch", s.prefetch_chunks, s.prefetch_bytes),
            ("hydrate", s.hydrate_chunks, s.hydrate_bytes),
        ]
    };
    o.push_str(
        "# HELP forkd_lazy_fetched_chunks_total Chunks a lazy template fetched from the store.\n\
         # TYPE forkd_lazy_fetched_chunks_total counter\n",
    );
    for s in statuses {
        for (why, chunks, _) in by_why(s) {
            let _ = writeln!(
                o,
                "forkd_lazy_fetched_chunks_total{{tag=\"{}\",why=\"{why}\"}} {chunks}",
                s.tag
            );
        }
    }
    o.push_str(
        "# HELP forkd_lazy_fetched_bytes_total Stored (compressed) bytes a lazy template fetched from the store.\n\
         # TYPE forkd_lazy_fetched_bytes_total counter\n",
    );
    for s in statuses {
        for (why, _, bytes) in by_why(s) {
            let _ = writeln!(
                o,
                "forkd_lazy_fetched_bytes_total{{tag=\"{}\",why=\"{why}\"}} {bytes}",
                s.tag
            );
        }
    }
    o.push_str(
        "# HELP forkd_lazy_fetch_seconds Time to fetch one chunk into the node cache, retries included.\n\
         # TYPE forkd_lazy_fetch_seconds histogram\n",
    );
    for s in statuses {
        let h = &s.fetch_seconds;
        for (le, n) in &h.buckets {
            let _ = writeln!(
                o,
                "forkd_lazy_fetch_seconds_bucket{{tag=\"{}\",le=\"{le}\"}} {n}",
                s.tag
            );
        }
        let _ = writeln!(
            o,
            "forkd_lazy_fetch_seconds_bucket{{tag=\"{t}\",le=\"+Inf\"}} {c}\n\
             forkd_lazy_fetch_seconds_sum{{tag=\"{t}\"}} {sum}\n\
             forkd_lazy_fetch_seconds_count{{tag=\"{t}\"}} {c}",
            t = s.tag,
            c = h.count,
            sum = h.sum_seconds,
        );
    }
    o.push_str(
        "# HELP forkd_lazy_hydrated_chunks Stored chunks of a lazy template already on the node.\n\
         # TYPE forkd_lazy_hydrated_chunks gauge\n",
    );
    for s in statuses {
        let _ = writeln!(
            o,
            "forkd_lazy_hydrated_chunks{{tag=\"{}\"}} {}",
            s.tag, s.hydrated_chunks
        );
    }
    o.push_str(
        "# HELP forkd_lazy_stored_chunks Stored chunks of a lazy template.\n\
         # TYPE forkd_lazy_stored_chunks gauge\n",
    );
    for s in statuses {
        let _ = writeln!(
            o,
            "forkd_lazy_stored_chunks{{tag=\"{}\"}} {}",
            s.tag, s.total_chunks
        );
    }
    o.push_str(
        "# HELP forkd_lazy_local 1 once every chunk of a lazy template is on the node.\n\
         # TYPE forkd_lazy_local gauge\n",
    );
    for s in statuses {
        let _ = writeln!(
            o,
            "forkd_lazy_local{{tag=\"{}\"}} {}",
            s.tag,
            u8::from(s.state == "local")
        );
    }
    o.push_str(
        "# HELP forkd_lazy_seconds_to_local Seconds from register until every chunk was on the node.\n\
         # TYPE forkd_lazy_seconds_to_local gauge\n",
    );
    for s in statuses {
        if let Some(ms) = s.local_after_ms {
            let _ = writeln!(
                o,
                "forkd_lazy_seconds_to_local{{tag=\"{}\"}} {}",
                s.tag,
                ms as f64 / 1e3
            );
        }
    }
    o
}

/// A child's writable rootfs: reads fall through to the lazy base for every
/// block the child has not written; writes land in a sparse local delta.
pub struct ChildDisk {
    pub name: String,
    delta: File,
    delta_path: PathBuf,
    size: u64,
    written: Mutex<Vec<u64>>,
}

impl ChildDisk {
    fn is_written(bits: &[u64], block: u64) -> bool {
        bits[(block / 64) as usize] & (1 << (block % 64)) != 0
    }

    fn mark(bits: &mut [u64], block: u64) {
        bits[(block / 64) as usize] |= 1 << (block % 64);
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LazyStatus {
    pub tag: String,
    /// `serving`: chunks still come from the store on demand.
    /// `local`: every chunk is on the node; new children use plain files.
    pub state: &'static str,
    pub fetched_bytes: u64,
    pub demand_bytes: u64,
    pub prefetch_bytes: u64,
    pub hydrate_bytes: u64,
    pub hydrated_chunks: u64,
    pub total_chunks: u64,
    pub stored_bytes: u64,
    pub registered_ms_ago: u64,
    /// Chunks fetched per reason (the `*_bytes` fields count their bytes).
    pub demand_chunks: u64,
    pub prefetch_chunks: u64,
    pub hydrate_chunks: u64,
    pub fetch_seconds: FetchLatency,
    /// Milliseconds from register to every chunk on the node.
    pub local_after_ms: Option<u64>,
}

/// One served template.
pub struct LazyTag {
    pub name: String,
    pub dir: PathBuf,
    pub manifest: LazyManifest,
    pub memory: Source,
    pub rootfs: Option<Source>,
    objects: Arc<dyn Objects>,
    /// The node's cap on background fill reads, shared with every tag.
    fills: Arc<FillSlots>,
    pub stats: Stats,
    trace: Mutex<Vec<(Kind, u32)>>,
    clones: Mutex<HashMap<String, Arc<ChildDisk>>>,
    complete: AtomicBool,
    /// Set once the registry dropped this tag: stop fetching, never switch.
    retired: AtomicBool,
    /// Held while switching to plain files, and by [`LazyTag::retire`].
    switch: Mutex<()>,
    registered: Instant,
    /// Milliseconds from register to complete; 0 until then.
    local_ms: AtomicU64,
    /// Run once every chunk is cached (switch the tag to plain files).
    on_complete: Mutex<Option<CompletionHook>>,
}

type CompletionHook = Box<dyn FnOnce(&LazyTag) + Send>;

impl LazyTag {
    /// Open the cache for `manifest` under `dir` (created fresh).
    pub fn open(
        name: &str,
        dir: &Path,
        manifest: LazyManifest,
        objects: Arc<dyn Objects>,
        fills: Arc<FillSlots>,
    ) -> Result<Arc<Self>> {
        let cache = dir.join("cache");
        let clones = dir.join("clones");
        std::fs::create_dir_all(&cache)?;
        std::fs::create_dir_all(&clones)?;
        let segments: Vec<String> = manifest
            .save
            .iter()
            .flat_map(|s| &s.objects)
            .map(|o| o.name.clone())
            .collect();
        let memory = Source::open(
            Kind::Memory,
            manifest.memory.clone(),
            segments.clone(),
            manifest.chunk_size,
            cache.join("memory.bin"),
        )?;
        let rootfs = manifest
            .rootfs
            .clone()
            .map(|f| {
                Source::open(
                    Kind::Rootfs,
                    f,
                    segments,
                    manifest.chunk_size,
                    cache.join("rootfs.ext4"),
                )
            })
            .transpose()?;
        Ok(Arc::new(Self {
            name: name.to_string(),
            dir: dir.to_path_buf(),
            manifest,
            memory,
            rootfs,
            objects,
            fills,
            stats: Stats::default(),
            trace: Mutex::new(Vec::new()),
            clones: Mutex::new(HashMap::new()),
            complete: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            switch: Mutex::new(()),
            registered: Instant::now(),
            local_ms: AtomicU64::new(0),
            on_complete: Mutex::new(None),
        }))
    }

    pub fn source(&self, kind: Kind) -> Option<&Source> {
        match kind {
            Kind::Memory => Some(&self.memory),
            Kind::Rootfs => self.rootfs.as_ref(),
        }
    }

    fn sources(&self) -> impl Iterator<Item = &Source> {
        std::iter::once(&self.memory).chain(self.rootfs.as_ref())
    }

    pub fn read(&self, kind: Kind, offset: u64, len: u64) -> std::io::Result<Vec<u8>> {
        let src = self
            .source(kind)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
        src.read(offset, len, self)
    }

    /// The chunks read on the demand path, in first-touch order: what a
    /// publish records as the template's prefetch list.
    pub fn trace(&self) -> Prefetch {
        let mut p = Prefetch::default();
        for &(kind, idx) in self.trace.lock().unwrap().iter() {
            match kind {
                Kind::Memory => p.memory.push(idx),
                Kind::Rootfs => p.rootfs.push(idx),
            }
        }
        p
    }

    pub fn status(&self) -> LazyStatus {
        let total: usize = self
            .sources()
            .map(|s| s.file.chunks.iter().filter(|c| c.is_some()).count())
            .sum();
        let missing: usize = self
            .sources()
            .map(|s| s.missing.load(Ordering::Acquire))
            .sum();
        let d = self.stats.demand_bytes.load(Ordering::Relaxed);
        let p = self.stats.prefetch_bytes.load(Ordering::Relaxed);
        let h = self.stats.hydrate_bytes.load(Ordering::Relaxed);
        LazyStatus {
            tag: self.name.clone(),
            state: if self.local_ms.load(Ordering::Acquire) != 0 {
                "local"
            } else {
                "serving"
            },
            fetched_bytes: d + p + h,
            demand_bytes: d,
            prefetch_bytes: p,
            hydrate_bytes: h,
            hydrated_chunks: (total - missing) as u64,
            total_chunks: total as u64,
            stored_bytes: self.sources().map(|s| s.file.stored_bytes()).sum(),
            registered_ms_ago: self.registered.elapsed().as_millis() as u64,
            demand_chunks: self.stats.demand_chunks.load(Ordering::Relaxed),
            prefetch_chunks: self.stats.prefetch_chunks.load(Ordering::Relaxed),
            hydrate_chunks: self.stats.hydrate_chunks.load(Ordering::Relaxed),
            fetch_seconds: self.stats.latency(),
            local_after_ms: match self.local_ms.load(Ordering::Acquire) {
                0 => None,
                ms => Some(ms),
            },
        }
    }

    pub fn is_complete(&self) -> bool {
        self.complete.load(Ordering::Acquire)
    }

    // ---- per-child copy-on-write rootfs ----

    pub fn clone_create(&self, name: &str) -> std::io::Result<Arc<ChildDisk>> {
        let base = self
            .rootfs
            .as_ref()
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
        let mut clones = self.clones.lock().unwrap();
        if clones.contains_key(name) {
            return Err(std::io::Error::from_raw_os_error(libc::EEXIST));
        }
        let delta_path = self.dir.join("clones").join(name);
        let delta = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&delta_path)?;
        delta.set_len(base.size())?;
        let blocks = base.size().div_ceil(CLONE_BLOCK);
        let c = Arc::new(ChildDisk {
            name: name.to_string(),
            delta,
            delta_path,
            size: base.size(),
            written: Mutex::new(vec![0u64; blocks.div_ceil(64) as usize]),
        });
        clones.insert(name.to_string(), c.clone());
        Ok(c)
    }

    pub fn clone_get(&self, name: &str) -> Option<Arc<ChildDisk>> {
        self.clones.lock().unwrap().get(name).cloned()
    }

    pub fn clone_names(&self) -> Vec<String> {
        let mut v: Vec<_> = self.clones.lock().unwrap().keys().cloned().collect();
        v.sort();
        v
    }

    pub fn clone_remove(&self, name: &str) -> std::io::Result<()> {
        let c = self
            .clones
            .lock()
            .unwrap()
            .remove(name)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
        let _ = std::fs::remove_file(&c.delta_path);
        Ok(())
    }

    pub fn clone_read(&self, c: &ChildDisk, offset: u64, len: u64) -> std::io::Result<Vec<u8>> {
        let end = (offset + len).min(c.size);
        if offset >= end {
            return Ok(Vec::new());
        }
        let bits = c.written.lock().unwrap().clone();
        let mut out = Vec::with_capacity((end - offset) as usize);
        let mut pos = offset;
        while pos < end {
            let written = ChildDisk::is_written(&bits, pos / CLONE_BLOCK);
            // Extend the run while blocks keep the same written-ness.
            let mut run_end = ((pos / CLONE_BLOCK) + 1) * CLONE_BLOCK;
            while run_end < end && ChildDisk::is_written(&bits, run_end / CLONE_BLOCK) == written {
                run_end += CLONE_BLOCK;
            }
            let run_end = run_end.min(end);
            if written {
                let mut buf = vec![0u8; (run_end - pos) as usize];
                c.delta.read_exact_at(&mut buf, pos)?;
                out.extend_from_slice(&buf);
            } else {
                out.extend(self.read(Kind::Rootfs, pos, run_end - pos)?);
            }
            pos = run_end;
        }
        Ok(out)
    }

    pub fn clone_write(&self, c: &ChildDisk, offset: u64, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset + data.len() as u64;
        if end > c.size {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        let mut bits = c.written.lock().unwrap();
        let first = offset / CLONE_BLOCK;
        let last = (end - 1) / CLONE_BLOCK;
        // A block the write covers only in part keeps the base's bytes in
        // the rest of it: copy the base block into the delta first.
        for block in [first, last] {
            let start = block * CLONE_BLOCK;
            let stop = (start + CLONE_BLOCK).min(c.size);
            let partial = offset > start || end < stop;
            if partial && !ChildDisk::is_written(&bits, block) {
                let base = self.read(Kind::Rootfs, start, stop - start)?;
                c.delta.write_all_at(&base, start)?;
                ChildDisk::mark(&mut bits, block);
            }
        }
        c.delta.write_all_at(data, offset)?;
        for block in first..=last {
            ChildDisk::mark(&mut bits, block);
        }
        Ok(data.len())
    }

    pub fn clone_sync(&self, c: &ChildDisk) -> std::io::Result<()> {
        c.delta.sync_data()
    }

    /// Copy a child's disk to a new file `dst` for a pause: the cached
    /// base, cloned, with the child's written blocks laid over it. Reads
    /// only local files, so it refuses while any base chunk is still in the
    /// store (run [`LazyTag::hydrate_now`] first, before the pause).
    pub fn copy_clone_to(&self, c: &ChildDisk, dst: &Path) -> Result<()> {
        let base = self.rootfs.as_ref().context("lazy tag has no rootfs")?;
        let missing = base.missing.load(Ordering::Acquire);
        if missing > 0 {
            bail!(
                "lazy tag {}: {missing} rootfs chunks are not on the node yet",
                self.name
            );
        }
        let out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
            .with_context(|| format!("create {}", dst.display()))?;
        clone_file(&base.cache, &out).with_context(|| {
            format!("clone {} into {}", base.cache_path.display(), dst.display())
        })?;
        out.set_len(c.size)?;
        let bits = c.written.lock().unwrap().clone();
        let blocks = c.size.div_ceil(CLONE_BLOCK);
        let mut buf = Vec::new();
        let mut b = 0;
        while b < blocks {
            if bits[(b / 64) as usize] == 0 {
                b = (b / 64 + 1) * 64;
                continue;
            }
            if !ChildDisk::is_written(&bits, b) {
                b += 1;
                continue;
            }
            // One run of written blocks, at most 1 MiB per write.
            let mut e = b + 1;
            while e < blocks && e - b < 256 && ChildDisk::is_written(&bits, e) {
                e += 1;
            }
            let (start, end) = (b * CLONE_BLOCK, (e * CLONE_BLOCK).min(c.size));
            buf.resize((end - start) as usize, 0);
            c.delta.read_exact_at(&mut buf, start)?;
            out.write_all_at(&buf, start)?;
            b = e;
        }
        out.sync_all()?;
        Ok(())
    }

    /// `SEEK_DATA` / `SEEK_HOLE` at chunk granularity: a chunk is data when
    /// the template stores it or (for a child's disk) the child wrote into
    /// it. Lets a sparse-aware copy of a child's disk (a pause) skip the
    /// zero chunks instead of reading 40 GiB through the view.
    pub fn seek(
        &self,
        kind: Kind,
        child: Option<&ChildDisk>,
        offset: u64,
        whence: i32,
    ) -> std::io::Result<u64> {
        let src = self
            .source(kind)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
        let size = src.size();
        if offset >= size {
            return Err(std::io::Error::from_raw_os_error(libc::ENXIO));
        }
        let cs = self.manifest.chunk_size;
        let bits = child.map(|c| c.written.lock().unwrap().clone());
        let has_data = |idx: usize| {
            if src.file.chunks[idx].is_some() {
                return true;
            }
            let Some(bits) = &bits else { return false };
            let first = idx as u64 * cs / CLONE_BLOCK;
            let last = ((idx as u64 + 1) * cs).min(size).div_ceil(CLONE_BLOCK);
            (first..last).any(|b| ChildDisk::is_written(bits, b))
        };
        let start = (offset / cs) as usize;
        let want_data = match whence {
            libc::SEEK_DATA => true,
            libc::SEEK_HOLE => false,
            _ => return Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
        };
        match (start..src.chunks()).find(|&i| has_data(i) == want_data) {
            Some(i) => Ok(offset.max(i as u64 * cs)),
            None if want_data => Err(std::io::Error::from_raw_os_error(libc::ENXIO)),
            None => Ok(size),
        }
    }

    // ---- background fill ----

    /// Fetch the prefetch list, then every other stored chunk, then mark
    /// the tag complete and run the completion hook.
    pub fn start_background(self: &Arc<Self>, on_complete: CompletionHook) {
        *self.on_complete.lock().unwrap() = Some(on_complete);
        let tag = self.clone();
        std::thread::Builder::new()
            .name(format!("lazy-fill-{}", self.name))
            .spawn(move || tag.fill())
            .expect("spawn lazy fill thread");
    }

    fn fill(self: Arc<Self>) {
        let t0 = Instant::now();
        let mut list: Vec<(Kind, usize)> = Vec::new();
        list.extend(
            self.manifest
                .prefetch
                .memory
                .iter()
                .map(|&i| (Kind::Memory, i as usize)),
        );
        list.extend(
            self.manifest
                .prefetch
                .rootfs
                .iter()
                .map(|&i| (Kind::Rootfs, i as usize)),
        );
        self.run_pool(&list, Why::Prefetch, PREFETCH_THREADS);
        tracing::info!(
            tag = %self.name,
            chunks = list.len(),
            bytes = self.stats.prefetch_bytes.load(Ordering::Relaxed),
            ms = t0.elapsed().as_millis() as u64,
            "lazy prefetch done"
        );
        let missing = self.hydrate(HYDRATE_THREADS);
        if self.is_retired() {
            tracing::info!(tag = %self.name, "lazy tag dropped by the registry; stopped filling");
            return;
        }
        if missing > 0 {
            tracing::error!(tag = %self.name, missing, "lazy hydration gave up; the tag keeps serving on demand");
            return;
        }
        for s in self.sources() {
            if let Err(e) = s.cache.sync_all() {
                tracing::error!(tag = %self.name, error = %e, "fsync lazy cache; not switching to local");
                return;
            }
        }
        // Under the switch lock, so a retire either waits for this switch
        // to finish or stops it from starting.
        let _switch = self.switch.lock().unwrap();
        if self.is_retired() {
            tracing::info!(tag = %self.name, "lazy tag dropped by the registry; not switching");
            return;
        }
        self.complete.store(true, Ordering::Release);
        tracing::info!(
            tag = %self.name,
            fetched = self.status().fetched_bytes,
            ms = t0.elapsed().as_millis() as u64,
            "lazy template fully on the node"
        );
        if let Some(hook) = self.on_complete.lock().unwrap().take() {
            hook(&self);
        }
        // Only now do new children get the plain files: `local` in the
        // status means a spawn from here on never touches the store.
        self.local_ms.store(
            (self.registered.elapsed().as_millis() as u64).max(1),
            Ordering::Release,
        );
    }

    /// Fetch every chunk not on the node yet, in up to three rounds (a
    /// failed fetch puts its chunk back to absent). Returns how many are
    /// still missing.
    fn hydrate(&self, threads: usize) -> usize {
        let mut all = Vec::new();
        for s in self.sources() {
            all.extend(
                (0..s.chunks())
                    .filter(|&i| !s.is_present(i))
                    .map(|i| (s.kind, i)),
            );
        }
        for round in 0..3 {
            self.run_pool(&all, Why::Hydrate, threads);
            all.retain(|&(k, i)| !self.source(k).unwrap().is_present(i));
            if all.is_empty() || self.is_retired() {
                break;
            }
            tracing::warn!(tag = %self.name, round, missing = all.len(), "lazy hydration left chunks missing; retrying");
            std::thread::sleep(Duration::from_secs(5));
        }
        all.len()
    }

    /// Fetch every chunk still in the store now, with more threads than
    /// the background fill, and wait for them. A pause of a child copies
    /// the template's files; this runs first, while the guest still runs,
    /// so the copy never waits on the store with the guest paused.
    pub fn hydrate_now(&self) -> Result<()> {
        let t0 = Instant::now();
        let missing = self.hydrate(BRANCH_THREADS);
        if self.is_retired() {
            bail!("lazy tag {} was dropped while fetching", self.name);
        }
        if missing > 0 {
            bail!(
                "lazy tag {}: {missing} chunks still not on the node after retries",
                self.name
            );
        }
        tracing::info!(
            tag = %self.name,
            ms = t0.elapsed().as_millis() as u64,
            "lazy template on the node for a pause"
        );
        Ok(())
    }

    /// The registry dropped this tag (a DELETE, or a new registration of
    /// the same name). Stops fetching and the switch to plain files; waits
    /// for a switch already running, so once this returns the tag touches
    /// no file a later registration of the same name owns.
    pub fn retire(&self) {
        let _switch = self.switch.lock().unwrap();
        self.retired.store(true, Ordering::Release);
    }

    fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    fn run_pool(&self, list: &[(Kind, usize)], why: Why, threads: usize) {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| loop {
                    if self.is_retired() {
                        return;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(kind, idx)) = list.get(i) else {
                        return;
                    };
                    let src = self.source(kind).unwrap();
                    if src.is_present(idx) {
                        continue;
                    }
                    let _slot = self.fills.acquire();
                    let _ = src.ensure(idx, why, self.objects.as_ref(), &self.stats);
                });
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Registry: what the controller drives.
// ---------------------------------------------------------------------------

/// All lazily served tags of one daemon.
pub struct LazyRoot {
    snapshot_root: PathBuf,
    lazy_root: PathBuf,
    tags: Mutex<HashMap<String, Served>>,
    /// Serializes registrations (each one is a few small fetches).
    register_lock: Mutex<()>,
    /// Background fill reads of every tag, at most [`NODE_FILL_SLOTS`].
    fills: Arc<FillSlots>,
    /// Let other uids open the FUSE views (jailed VMs).
    allow_other: bool,
}

struct Served {
    tag: Arc<LazyTag>,
    objects: Arc<HttpObjects>,
    _mount: fuser::BackgroundSession,
}

impl Drop for Served {
    /// Dropped from the registry: its fill must not finish into the files
    /// of a later registration of the same tag.
    fn drop(&mut self) {
        self.tag.retire();
    }
}

impl LazyRoot {
    /// `lazy_root` must be on the same filesystem as the daemon's temp dir
    /// so a hydrated rootfs reflinks into child backings.
    pub fn new(snapshot_root: PathBuf, lazy_root: PathBuf) -> Self {
        Self {
            snapshot_root,
            lazy_root,
            tags: Mutex::new(HashMap::new()),
            register_lock: Mutex::new(()),
            fills: FillSlots::new(NODE_FILL_SLOTS),
            allow_other: false,
        }
    }

    /// Make each FUSE view readable by other uids. The lazy root is then
    /// closed to them, so they reach only what is mounted elsewhere for them.
    pub fn allow_other(mut self, yes: bool) -> Self {
        self.allow_other = yes;
        self
    }

    pub fn lazy_root(&self) -> &Path {
        &self.lazy_root
    }

    /// Daemon start: a lazy tag whose cache was not complete cannot be
    /// served by this process (its FUSE view died with the last one), so
    /// remove it; the next create re-registers it. Complete tags already
    /// point at plain files and stay.
    pub fn sweep(&self) {
        let Ok(rd) = std::fs::read_dir(&self.lazy_root) else {
            return;
        };
        for entry in rd.flatten() {
            let dir = entry.path();
            let Some(tag) = dir.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                continue;
            };
            detach(&dir.join("mnt"));
            if dir.join("complete").exists() {
                continue;
            }
            tracing::warn!(tag = %tag, "removing incomplete lazy tag left by a previous daemon");
            self.remove_tag_files(&tag, &dir);
        }
    }

    fn remove_tag_files(&self, tag: &str, dir: &Path) {
        let snap_dir = self.snapshot_root.join(tag);
        if snapshot_points_into(&snap_dir, dir) {
            let _ = std::fs::remove_dir_all(&snap_dir);
        }
        if let Ok(m) = crate::read_manifest(&dir.join(MANIFEST)) {
            if let Some(target) = m.rootfs_target {
                if std::fs::read_link(&target)
                    .map(|t| t.starts_with(dir))
                    .unwrap_or(false)
                {
                    let _ = std::fs::remove_file(&target);
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    pub fn status(&self, tag: &str) -> Option<LazyStatus> {
        self.tags.lock().unwrap().get(tag).map(|s| s.tag.status())
    }

    /// Every served tag's status, by tag name.
    pub fn statuses(&self) -> Vec<LazyStatus> {
        let mut v: Vec<_> = self
            .tags
            .lock()
            .unwrap()
            .values()
            .map(|s| s.tag.status())
            .collect();
        v.sort_by(|a, b| a.tag.cmp(&b.tag));
        v
    }

    pub fn trace(&self, tag: &str) -> Option<Prefetch> {
        self.tags.lock().unwrap().get(tag).map(|s| s.tag.trace())
    }

    /// The child disks still open on `tag`'s served view: a child runs on
    /// each, and dies with the view.
    pub fn child_disks(&self, tag: &str) -> Vec<String> {
        self.served(tag)
            .map(|t| t.clone_names())
            .unwrap_or_default()
    }

    /// `tag` was deleted: unmount its view and remove its files, cache
    /// included. `false` when it has none.
    pub fn remove(&self, tag: &str) -> bool {
        let _g = self.register_lock.lock().unwrap();
        let old = self.tags.lock().unwrap().remove(tag);
        drop(old);
        let dir = self.lazy_root.join(tag);
        if !dir.is_dir() {
            return false;
        }
        detach(&dir.join("mnt"));
        self.remove_tag_files(tag, &dir);
        true
    }

    fn served(&self, tag: &str) -> Option<Arc<LazyTag>> {
        self.tags.lock().unwrap().get(tag).map(|s| s.tag.clone())
    }

    /// Before a pause of a child of `tag`, while the child still runs:
    /// fetch every chunk of the template still in the store, and return the
    /// local file holding its base memory. `None` when `tag` is not served
    /// lazily by this daemon.
    pub fn prepare_branch(&self, tag: &str) -> Option<Result<PathBuf>> {
        let t = self.served(tag)?;
        Some(t.hydrate_now().map(|()| t.memory.cache_path.clone()))
    }

    /// The pause copy of a child's disk whose `backing` links into a lazy
    /// view's `clones/`: see [`LazyTag::copy_clone_to`]. `None` when the
    /// backing is not a lazy child disk, so the caller copies it as usual.
    pub fn copy_child_disk(&self, backing: &Path, dst: &Path) -> Option<Result<()>> {
        let target = std::fs::read_link(backing).ok()?;
        let root =
            std::fs::canonicalize(&self.lazy_root).unwrap_or_else(|_| self.lazy_root.clone());
        let rel = target
            .strip_prefix(&root)
            .or_else(|_| target.strip_prefix(&self.lazy_root))
            .ok()?;
        let parts: Vec<&str> = rel
            .components()
            .map(|c| c.as_os_str().to_str())
            .collect::<Option<_>>()?;
        let [tag, "mnt", "clones", name] = parts.as_slice() else {
            return None;
        };
        let Some(t) = self.served(tag) else {
            return Some(Err(anyhow::anyhow!(
                "child disk {} belongs to lazy tag {tag}, which is no longer served",
                target.display()
            )));
        };
        let Some(c) = t.clone_get(name) else {
            return Some(Err(anyhow::anyhow!(
                "lazy tag {tag} has no child disk {name}"
            )));
        };
        Some(t.copy_clone_to(&c, dst))
    }

    /// Serve `tag` from the store objects behind `urls` (object name →
    /// presigned GET URL). Fetches the manifest and vmstate only, mounts
    /// the FUSE view, writes the tag's `snapshot.json`, points the vmstate's
    /// rootfs path at the view, and starts prefetch + hydration. Returns as
    /// soon as the tag is spawnable. Re-registering a served tag refreshes
    /// its URLs.
    pub fn register(&self, tag: &str, urls: HashMap<String, String>) -> Result<LazyStatus> {
        let _g = self.register_lock.lock().unwrap();
        let snap_dir = self.snapshot_root.join(tag);
        let dir = self.lazy_root.join(tag);
        if let Some(s) = self.tags.lock().unwrap().get(tag) {
            if snap_dir.exists() {
                s.objects.set_urls(urls);
                return Ok(s.tag.status());
            }
        }
        // A tag deleted since it was served: drop the old view first.
        if let Some(old) = self.tags.lock().unwrap().remove(tag) {
            drop(old);
            self.remove_tag_files(tag, &dir);
        }
        if snap_dir.exists()
            && (dir.join("complete").exists() || !snapshot_points_into(&snap_dir, &dir))
        {
            // Already on the node as plain files.
            return Ok(LazyStatus {
                tag: tag.to_string(),
                state: "local",
                fetched_bytes: 0,
                demand_bytes: 0,
                prefetch_bytes: 0,
                hydrate_bytes: 0,
                hydrated_chunks: 0,
                total_chunks: 0,
                stored_bytes: 0,
                demand_chunks: 0,
                prefetch_chunks: 0,
                hydrate_chunks: 0,
                fetch_seconds: FetchLatency::default(),
                local_after_ms: None,
                registered_ms_ago: 0,
            });
        }
        if dir.exists() {
            detach(&dir.join("mnt"));
            self.remove_tag_files(tag, &dir);
        }
        let t0 = Instant::now();
        let objects = Arc::new(HttpObjects::new(urls));
        let raw = objects.get(MANIFEST).context("fetch lazy manifest")?;
        let manifest: crate::LazyManifest =
            serde_json::from_slice(&raw).context("parse lazy manifest")?;
        manifest.validate()?;
        let target = manifest
            .rootfs_target
            .clone()
            .map(|t| self.check_rootfs_target(&t))
            .transpose()?;
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        std::fs::write(dir.join(MANIFEST), &raw)?;
        let vmstate = fetch_vmstate(&manifest, objects.as_ref()).context("fetch vmstate")?;
        std::fs::write(dir.join(VMSTATE), &vmstate)?;
        let meta_bytes = (raw.len() + vmstate.len()) as u64;

        let lazy = LazyTag::open(tag, &dir, manifest, objects.clone(), self.fills.clone())?;
        let mnt = dir.join("mnt");
        std::fs::create_dir_all(&mnt)?;
        if self.allow_other {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.lazy_root, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("close {}", self.lazy_root.display()))?;
        }
        let mount = crate::fuse::mount(lazy.clone(), &mnt, self.allow_other)
            .context("mount lazy FUSE view")?;

        if let Some(target) = &target {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            replace_symlink(&mnt.join("rootfs.ext4"), target)?;
        }
        write_snapshot_json(
            &snap_dir,
            &dir.join(VMSTATE),
            &mnt.join("memory.bin"),
            target.as_deref(),
        )?;

        let snapshot_root = self.snapshot_root.clone();
        let done_tag = tag.to_string();
        let done_dir = dir.clone();
        let done_target = target.clone();
        lazy.start_background(Box::new(move |t: &LazyTag| {
            let r = (|| -> Result<()> {
                let cache = done_dir.join("cache");
                if let Some(target) = &done_target {
                    replace_symlink(&cache.join("rootfs.ext4"), target)?;
                }
                write_snapshot_json(
                    &snapshot_root.join(&done_tag),
                    &done_dir.join(VMSTATE),
                    &cache.join("memory.bin"),
                    done_target.as_deref(),
                )?;
                std::fs::write(done_dir.join("complete"), b"")?;
                Ok(())
            })();
            match r {
                Ok(()) => tracing::info!(tag = %t.name, "lazy tag switched to its local files"),
                Err(e) => tracing::error!(tag = %t.name, error = %format!("{e:#}"), "switch lazy tag to local files"),
            }
        }));
        let mut status = lazy.status();
        status.fetched_bytes += meta_bytes;
        tracing::info!(
            tag = %tag,
            ms = t0.elapsed().as_millis() as u64,
            meta_bytes,
            stored_bytes = status.stored_bytes,
            prefetch_chunks = lazy.manifest.prefetch.memory.len() + lazy.manifest.prefetch.rootfs.len(),
            "lazy template registered"
        );
        self.tags.lock().unwrap().insert(
            tag.to_string(),
            Served {
                tag: lazy,
                objects,
                _mount: mount,
            },
        );
        Ok(status)
    }

    /// The rootfs path baked into the vmstate must stay inside forkd's own
    /// trees, and must not clobber a real file someone else placed there.
    fn check_rootfs_target(&self, target: &Path) -> Result<PathBuf> {
        if !target.is_absolute()
            || target
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            bail!(
                "lazy manifest rootfs_target {} must be absolute with no `..`",
                target.display()
            );
        }
        let data_dir = self
            .snapshot_root
            .parent()
            .unwrap_or(&self.snapshot_root)
            .to_path_buf();
        let roots = [
            data_dir,
            PathBuf::from("/var/lib/forkd"),
            PathBuf::from("/var/cache/forkd"),
        ];
        if !roots.iter().any(|r| target.starts_with(r)) {
            bail!(
                "lazy manifest rootfs_target {} is outside forkd's data dirs",
                target.display()
            );
        }
        match std::fs::symlink_metadata(target) {
            // A dangling link (a swept lazy tag) is ours to replace; a live
            // one belongs to another tag baked with the same path.
            Ok(m) if m.file_type().is_symlink() && !target.exists() => {}
            Ok(_) => return Err(TargetOccupied(target.to_path_buf()).into()),
            Err(_) => {}
        }
        Ok(target.to_path_buf())
    }
}

/// The rootfs path baked in the template's vmstate already holds another
/// file (a whole-pack unpack, or another tag baked with the same path).
/// The lazy view never replaces it; the caller pulls the whole pack instead.
#[derive(Debug)]
pub struct TargetOccupied(pub PathBuf);

impl std::fmt::Display for TargetOccupied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "rootfs path {} baked in this template's vmstate is already in use; \
             not replacing it with a lazy view",
            self.0.display()
        )
    }
}

impl std::error::Error for TargetOccupied {}

/// True when `snap_dir/snapshot.json` names a memory file under `lazy_dir`.
fn snapshot_points_into(snap_dir: &Path, lazy_dir: &Path) -> bool {
    std::fs::read(snap_dir.join("snapshot.json"))
        .ok()
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .and_then(|v| {
            v["memory"]
                .as_str()
                .map(|m| Path::new(m).starts_with(lazy_dir))
        })
        .unwrap_or(false)
}

/// Atomically point `link` at `target`.
fn replace_symlink(target: &Path, link: &Path) -> Result<()> {
    let tmp = link.with_extension("forkd-lazy-tmp");
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp)
        .with_context(|| format!("symlink {}", tmp.display()))?;
    std::fs::rename(&tmp, link).with_context(|| format!("rename {}", link.display()))?;
    Ok(())
}

/// Write the tag's `snapshot.json` (same fields as `forkd_vmm::Snapshot`).
fn write_snapshot_json(
    snap_dir: &Path,
    vmstate: &Path,
    memory: &Path,
    rootfs: Option<&Path>,
) -> Result<()> {
    std::fs::create_dir_all(snap_dir)?;
    let mut v = serde_json::json!({ "vmstate": vmstate, "memory": memory, "volumes": [] });
    if let Some(r) = rootfs {
        v["rootfs"] = serde_json::json!(r);
    }
    let path = snap_dir.join("snapshot.json");
    let tmp = snap_dir.join("snapshot.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&v)?)?;
    std::fs::rename(&tmp, &path).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Lazily unmount a FUSE view left behind by a dead process.
fn detach(mnt: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(mnt.as_os_str().as_bytes()) else {
        return;
    };
    // SAFETY: umount2 on a NUL-terminated path; failure (not mounted) is fine.
    unsafe {
        libc::umount2(c.as_ptr(), libc::MNT_DETACH);
    }
}

/// Make `dst` a copy of `src`: FICLONE where the filesystem shares extents
/// (XFS, the node's scratch), else a byte copy.
fn clone_file(src: &File, dst: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    const FICLONE: u64 = 0x4004_9409;
    // SAFETY: ioctl(2) on two open fds; FICLONE takes the source fd.
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
    if rc == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    if !matches!(
        e.raw_os_error(),
        Some(libc::EINVAL | libc::EXDEV | libc::EOPNOTSUPP | libc::ENOTTY)
    ) {
        return Err(e);
    }
    let len = src.metadata()?.len();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0;
    while off < len {
        let n = buf.len().min((len - off) as usize);
        src.read_exact_at(&mut buf[..n], off)?;
        dst.write_all_at(&buf[..n], off)?;
        off += n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{pack_file, LazyManifest, SCHEMA};

    /// Store reads in flight across every [`DirObjects`] sharing it, and the
    /// most at once; each read takes `delay`.
    #[derive(Default)]
    struct Flight {
        now: AtomicUsize,
        peak: AtomicUsize,
        delay: Duration,
    }

    /// Objects read from a local directory, counting bytes; the first
    /// `throttles` range reads answer 503, with `retry_after`.
    struct DirObjects {
        dir: PathBuf,
        bytes: AtomicU64,
        throttles: Mutex<u32>,
        retry_after: Mutex<Option<Duration>>,
        flight: Arc<Flight>,
    }

    impl Objects for DirObjects {
        fn get(&self, object: &str) -> Result<Vec<u8>> {
            let v = std::fs::read(self.dir.join(object))?;
            self.bytes.fetch_add(v.len() as u64, Ordering::Relaxed);
            Ok(v)
        }
        fn get_range(&self, object: &str, offset: u64, len: u32) -> Result<Vec<u8>> {
            let throttled = {
                let mut left = self.throttles.lock().unwrap();
                let hit = *left > 0;
                *left = left.saturating_sub(1);
                hit
            };
            if throttled {
                return Err(anyhow::Error::new(Throttled {
                    status: 503,
                    retry_after: *self.retry_after.lock().unwrap(),
                })
                .context(format!("GET {object}")));
            }
            let now = self.flight.now.fetch_add(1, Ordering::AcqRel) + 1;
            self.flight.peak.fetch_max(now, Ordering::AcqRel);
            std::thread::sleep(self.flight.delay);
            let f = File::open(self.dir.join(object))?;
            let mut v = vec![0u8; len as usize];
            f.read_exact_at(&mut v, offset)?;
            self.bytes.fetch_add(len as u64, Ordering::Relaxed);
            self.flight.now.fetch_sub(1, Ordering::AcqRel);
            Ok(v)
        }
    }

    fn data(len: usize, seed: u64) -> Vec<u8> {
        // xorshift: incompressible-ish, so stored bytes ~ raw bytes.
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    const CS: u64 = 64 * 1024;

    fn fixture(dir: &Path) -> (Arc<LazyTag>, Arc<DirObjects>, Vec<u8>, Vec<u8>) {
        fixture_in(
            dir,
            FillSlots::new(NODE_FILL_SLOTS),
            Arc::new(Flight::default()),
        )
    }

    fn fixture_in(
        dir: &Path,
        fills: Arc<FillSlots>,
        flight: Arc<Flight>,
    ) -> (Arc<LazyTag>, Arc<DirObjects>, Vec<u8>, Vec<u8>) {
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let mem = data(32 * CS as usize, 1);
        let mut root = data(48 * CS as usize + 512, 2);
        root[5 * CS as usize..9 * CS as usize].fill(0);
        std::fs::write(dir.join("memory.bin"), &mem).unwrap();
        std::fs::write(dir.join("rootfs.ext4"), &root).unwrap();
        let m = pack_file(
            &dir.join("memory.bin"),
            &store.join("memory.chunks"),
            "memory.chunks",
            CS,
            1,
        )
        .unwrap();
        let r = pack_file(
            &dir.join("rootfs.ext4"),
            &store.join("rootfs.chunks"),
            "rootfs.chunks",
            CS,
            1,
        )
        .unwrap();
        let manifest = LazyManifest {
            schema: SCHEMA,
            tag: "t".into(),
            chunk_size: CS,
            rootfs_target: Some("/var/lib/forkd/t/rootfs.ext4".into()),
            memory: m,
            rootfs: Some(r),
            prefetch: Prefetch::default(),
            save: None,
        };
        manifest.validate().unwrap();
        let objects = Arc::new(DirObjects {
            dir: store,
            bytes: AtomicU64::new(0),
            throttles: Mutex::new(0),
            retry_after: Mutex::new(None),
            flight,
        });
        let tag = LazyTag::open("t", &dir.join("lazy"), manifest, objects.clone(), fills).unwrap();
        (tag, objects, mem, root)
    }

    #[test]
    fn the_fills_of_every_tag_on_the_node_share_one_cap() {
        let fills = FillSlots::new(3);
        let flight = Arc::new(Flight {
            delay: Duration::from_millis(2),
            ..Flight::default()
        });
        let (a_dir, b_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, ..) = fixture_in(a_dir.path(), fills.clone(), flight.clone());
        let (b, ..) = fixture_in(b_dir.path(), fills, flight.clone());
        // Two templates filling at once, BRANCH_THREADS each.
        std::thread::scope(|s| {
            s.spawn(|| a.hydrate_now().unwrap());
            s.spawn(|| b.hydrate_now().unwrap());
        });
        let peak = flight.peak.load(Ordering::Acquire);
        assert!((1..=3).contains(&peak), "{peak} store reads at once");
        assert_eq!(a.status().hydrated_chunks, a.status().total_chunks);
        assert_eq!(b.status().hydrated_chunks, b.status().total_chunks);
    }

    #[test]
    fn a_throttled_store_is_waited_out_not_spent_as_failures() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, objects, mem, _) = fixture(dir.path());
        // More 503s in a row than FETCH_ATTEMPTS: an error budget would
        // fail the guest's read with EIO.
        *objects.throttles.lock().unwrap() = FETCH_ATTEMPTS + 2;
        let got = tag.read(Kind::Memory, 0, 4096).unwrap();
        assert_eq!(got, mem[..4096]);
        assert_eq!(*objects.throttles.lock().unwrap(), 0);
    }

    #[test]
    fn a_guest_fault_on_a_throttling_store_fails_within_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, objects, ..) = fixture(dir.path());
        // Every read is throttled with Retry-After 10 s: the fill ladder
        // would hold the guest (and its FUSE worker) for minutes.
        *objects.throttles.lock().unwrap() = u32::MAX;
        *objects.retry_after.lock().unwrap() = Some(Duration::from_secs(10));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = tag.read(Kind::Memory, 0, 4096);
            let _ = tx.send(r.map(|_| ()).map_err(|e| e.raw_os_error()));
        });
        let got = rx
            .recv_timeout(DEMAND_DEADLINE + Duration::from_secs(2))
            .expect("the guest's read stalls past its deadline");
        assert_eq!(got, Err(Some(libc::EIO)));
    }

    #[test]
    fn a_guest_fault_does_not_wait_behind_a_fill_fetching_its_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, _, mem, _) = fixture(dir.path());
        // A fill thread holds chunk 3, backing off a throttled store, say.
        tag.memory.state[3].store(FETCHING, Ordering::Release);
        let before = tag.status().hydrated_chunks;
        let off = 3 * CS;
        let (tx, rx) = std::sync::mpsc::channel();
        let t = tag.clone();
        std::thread::spawn(move || {
            let _ = tx.send(
                t.read(Kind::Memory, off, 4096)
                    .map_err(|e| e.raw_os_error()),
            );
        });
        let got = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the guest's read waits behind the fill");
        assert_eq!(got.unwrap(), mem[off as usize..off as usize + 4096]);
        assert_eq!(tag.status().hydrated_chunks, before + 1);
        // The fill then fails: the chunk stays present and counted once.
        tag.memory.settle(3, FETCHING, false);
        assert_eq!(tag.memory.state[3].load(Ordering::Acquire), PRESENT);
        assert_eq!(tag.status().hydrated_chunks, before + 1);
    }

    #[test]
    fn throttle_backoff_doubles_takes_retry_after_and_is_capped() {
        let near = |d: Duration, want: Duration| d >= want && d <= want + want / 2;
        assert!(near(throttle_backoff(0, None), THROTTLE_BASE));
        assert!(near(throttle_backoff(3, None), THROTTLE_BASE * 8));
        let seven = Duration::from_secs(7);
        assert!(near(throttle_backoff(5, Some(seven)), seven));
        assert!(near(throttle_backoff(40, None), THROTTLE_MAX));
        assert!(near(
            throttle_backoff(0, Some(Duration::from_secs(3600))),
            THROTTLE_MAX
        ));
    }

    #[test]
    fn http_429_and_503_are_throttles_with_their_retry_after() {
        for (status, header, want) in [
            (429u16, "Retry-After: 2\r\n", Some(Duration::from_secs(2))),
            (503, "", None),
        ] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut req = [0u8; 2048];
                let _ = std::io::Read::read(&mut s, &mut req);
                let resp = format!(
                    "HTTP/1.1 {status} Slow Down\r\n{header}Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                std::io::Write::write_all(&mut s, resp.as_bytes()).unwrap();
            });
            let objects = HttpObjects::new(HashMap::from([(
                "memory.chunks".to_string(),
                format!("http://{addr}/memory.chunks"),
            )]));
            let err = objects.get_range("memory.chunks", 0, 16).unwrap_err();
            let t = err.downcast_ref::<Throttled>().expect("a throttle");
            assert_eq!((t.status, t.retry_after), (status, want));
            server.join().unwrap();
        }
    }

    #[test]
    fn a_read_fetches_only_the_chunks_it_touches() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, objects, mem, root) = fixture(dir.path());
        let stored = tag.status().stored_bytes;
        // One page of memory and one block of rootfs: what a restore touches
        // first. The rest of the template stays in the store.
        let got = tag.read(Kind::Memory, 3 * CS + 100, 4096).unwrap();
        assert_eq!(got, mem[(3 * CS + 100) as usize..][..4096]);
        let got = tag.read(Kind::Rootfs, 10 * CS, 512).unwrap();
        assert_eq!(got, root[(10 * CS) as usize..][..512]);
        let fetched = objects.bytes.load(Ordering::Relaxed);
        assert!(fetched > 0 && fetched <= 2 * CS + 1024, "fetched {fetched}");
        assert!(
            fetched * 20 < stored,
            "fetched {fetched} of {stored} stored"
        );
        // A second read of the same chunk is served from the node cache.
        tag.read(Kind::Memory, 3 * CS, CS).unwrap();
        assert_eq!(objects.bytes.load(Ordering::Relaxed), fetched);
        // Zero chunks are never fetched.
        assert_eq!(
            tag.read(Kind::Rootfs, 6 * CS, CS).unwrap(),
            vec![0u8; CS as usize]
        );
        assert_eq!(objects.bytes.load(Ordering::Relaxed), fetched);
        assert_eq!(
            tag.trace(),
            Prefetch {
                memory: vec![3],
                rootfs: vec![10, 6]
            }
        );
    }

    #[test]
    fn a_read_across_chunks_and_past_the_end_matches_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, _o, _mem, root) = fixture(dir.path());
        let off = 47 * CS + 7;
        let got = tag.read(Kind::Rootfs, off, 3 * CS).unwrap();
        assert_eq!(got, root[off as usize..]);
        let got = tag.read(Kind::Rootfs, 4 * CS - 9, 2 * CS).unwrap();
        assert_eq!(got, root[(4 * CS - 9) as usize..][..(2 * CS) as usize]);
    }

    // Item 7005: DELETE of a lazy tag takes its view and cache with it, and
    // waits while a child still runs on a disk of the view.
    #[test]
    fn a_removed_tag_is_unmounted_once_no_child_runs_on_it() {
        // A real mount: not every test host has FUSE (CI's runners do).
        if !Path::new("/dev/fuse").exists() {
            eprintln!("skipped: no /dev/fuse");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (tag, _o, _mem, _root) = fixture(dir.path());
        let view = dir.path().join("lazy");
        let mnt = view.join("mnt");
        std::fs::create_dir_all(&mnt).unwrap();
        let mount = crate::fuse::mount(tag.clone(), &mnt, false).unwrap();
        let root = LazyRoot::new(dir.path().join("snapshots"), dir.path().to_path_buf());
        root.tags.lock().unwrap().insert(
            "lazy".into(),
            Served {
                tag: tag.clone(),
                objects: Arc::new(HttpObjects::new(HashMap::new())),
                _mount: mount,
            },
        );
        tag.clone_create("child").unwrap();
        assert_eq!(root.child_disks("lazy"), ["child"]);
        tag.clone_remove("child").unwrap();
        assert!(root.child_disks("lazy").is_empty());

        assert!(root.remove("lazy"));
        assert!(root.status("lazy").is_none());
        assert!(!view.exists(), "the view and its cache are gone");
        assert!(!root.remove("lazy"), "nothing left to remove");
    }

    #[test]
    fn a_clone_keeps_its_writes_and_never_touches_the_base() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, _o, _mem, root) = fixture(dir.path());
        let a = tag.clone_create("a").unwrap();
        let b = tag.clone_create("b").unwrap();
        // Unaligned write straddling two blocks.
        let w = vec![0xabu8; 6000];
        tag.clone_write(&a, 2 * CS + 1000, &w).unwrap();
        let mut want = root.clone();
        want[(2 * CS + 1000) as usize..][..6000].copy_from_slice(&w);
        let got = tag.clone_read(&a, 2 * CS - 4096, 3 * 4096 + 8192).unwrap();
        assert_eq!(got, want[(2 * CS - 4096) as usize..][..3 * 4096 + 8192]);
        // The other clone and the base still read the original bytes.
        assert_eq!(
            tag.clone_read(&b, 2 * CS, CS).unwrap(),
            root[(2 * CS) as usize..][..CS as usize]
        );
        assert_eq!(
            tag.read(Kind::Rootfs, 2 * CS, CS).unwrap(),
            root[(2 * CS) as usize..][..CS as usize]
        );
        // Whole file through the clone equals base + the write.
        assert_eq!(tag.clone_read(&a, 0, root.len() as u64 + 10).unwrap(), want);
        assert!(tag
            .clone_write(&a, root.len() as u64 - 2, &[1, 2, 3])
            .is_err());
        tag.clone_remove("a").unwrap();
        assert!(tag.clone_get("a").is_none());
        assert!(tag.clone_create("b").is_err());
    }

    #[test]
    fn seek_reports_stored_and_written_chunks_as_data() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, _o, _mem, _root) = fixture(dir.path());
        // Rootfs chunks 5..9 are zero, so not stored.
        assert_eq!(
            tag.seek(Kind::Rootfs, None, 0, libc::SEEK_HOLE).unwrap(),
            5 * CS
        );
        assert_eq!(
            tag.seek(Kind::Rootfs, None, 5 * CS + 3, libc::SEEK_DATA)
                .unwrap(),
            9 * CS
        );
        assert_eq!(
            tag.seek(Kind::Rootfs, None, 9 * CS + 3, libc::SEEK_DATA)
                .unwrap(),
            9 * CS + 3
        );
        let c = tag.clone_create("c").unwrap();
        tag.clone_write(&c, 6 * CS + 10, &[7; 10]).unwrap();
        assert_eq!(
            tag.seek(Kind::Rootfs, Some(&c), 5 * CS, libc::SEEK_DATA)
                .unwrap(),
            6 * CS
        );
        assert_eq!(
            tag.seek(Kind::Rootfs, Some(&c), 6 * CS, libc::SEEK_HOLE)
                .unwrap(),
            7 * CS
        );
        let size = tag.rootfs.as_ref().unwrap().size();
        assert_eq!(
            tag.seek(Kind::Rootfs, None, 10 * CS, libc::SEEK_HOLE)
                .unwrap(),
            size
        );
        assert!(tag.seek(Kind::Rootfs, None, size, libc::SEEK_DATA).is_err());
    }

    #[test]
    fn hydration_fills_every_chunk_then_runs_the_hook() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, objects, mem, root) = fixture(dir.path());
        let (tx, rx) = std::sync::mpsc::channel();
        tag.start_background(Box::new(move |t: &LazyTag| {
            tx.send(t.status().hydrated_chunks).unwrap()
        }));
        let hydrated = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(hydrated, tag.status().total_chunks);
        assert!(tag.is_complete());
        assert_eq!(
            objects.bytes.load(Ordering::Relaxed),
            tag.status().stored_bytes
        );
        assert_eq!(
            std::fs::read(dir.path().join("lazy/cache/memory.bin")).unwrap(),
            mem
        );
        assert_eq!(
            std::fs::read(dir.path().join("lazy/cache/rootfs.ext4")).unwrap(),
            root
        );
    }

    #[test]
    fn a_retired_tag_stops_filling_and_never_switches() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, objects, _mem, _root) = fixture(dir.path());
        let (tx, rx) = std::sync::mpsc::channel();
        // A tag dropped from the registry (DELETE, then a new registration
        // of the same name) must not finish into the new one's files.
        tag.retire();
        tag.start_background(Box::new(move |_t: &LazyTag| tx.send(()).unwrap()));
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_err());
        assert!(!tag.is_complete());
        assert_eq!(objects.bytes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_pause_copy_of_a_child_disk_reads_only_local_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, objects, _mem, root) = fixture(dir.path());
        let c = tag.clone_create("c").unwrap();
        tag.clone_write(&c, 6 * CS + 10, &[7; 5000]).unwrap();
        tag.clone_write(&c, 20 * CS, &[9; 4096]).unwrap();

        // Until every chunk is on the node, the copy refuses rather than
        // pulling the template from the store while the guest is paused.
        let dst = dir.path().join("snap-rootfs.ext4");
        let before = objects.bytes.load(Ordering::Relaxed);
        assert!(tag.copy_clone_to(&c, &dst).is_err());
        assert_eq!(objects.bytes.load(Ordering::Relaxed), before);

        tag.hydrate_now().unwrap();
        let want = tag.clone_read(&c, 0, root.len() as u64).unwrap();
        let before = objects.bytes.load(Ordering::Relaxed);
        let _ = std::fs::remove_file(&dst);
        tag.copy_clone_to(&c, &dst).unwrap();
        assert_eq!(objects.bytes.load(Ordering::Relaxed), before);
        assert_eq!(std::fs::read(&dst).unwrap(), want);
    }

    #[test]
    fn status_and_metrics_count_chunk_fetches_latency_and_time_to_local() {
        let dir = tempfile::tempdir().unwrap();
        let (tag, _o, _mem, _root) = fixture(dir.path());
        // One guest fault on a cold chunk: one demand fetch, timed.
        tag.read(Kind::Memory, 3 * CS, 4096).unwrap();
        let s = tag.status();
        assert_eq!(
            (s.demand_chunks, s.prefetch_chunks, s.hydrate_chunks),
            (1, 0, 0)
        );
        assert_eq!(s.fetch_seconds.count, 1);
        assert_eq!(s.local_after_ms, None);
        let text = prometheus(&[s]);
        for line in [
            "forkd_lazy_fetched_chunks_total{tag=\"t\",why=\"demand\"} 1\n",
            "forkd_lazy_fetch_seconds_count{tag=\"t\"} 1\n",
            "forkd_lazy_fetch_seconds_bucket{tag=\"t\",le=\"+Inf\"} 1\n",
            "forkd_lazy_local{tag=\"t\"} 0\n",
        ] {
            assert!(text.contains(line), "missing {line:?} in\n{text}");
        }
        assert!(!text.contains("forkd_lazy_seconds_to_local{"));

        let (tx, rx) = std::sync::mpsc::channel();
        tag.start_background(Box::new(move |_t: &LazyTag| tx.send(()).unwrap()));
        rx.recv_timeout(Duration::from_secs(30)).unwrap();
        // `local` follows the switch hook.
        let t0 = Instant::now();
        while tag.status().state != "local" && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let s = tag.status();
        assert_eq!(
            s.demand_chunks + s.prefetch_chunks + s.hydrate_chunks,
            s.total_chunks
        );
        assert_eq!(s.hydrate_chunks, s.total_chunks - 1);
        assert_eq!(s.fetch_seconds.count, s.total_chunks);
        assert!(s.local_after_ms.is_some());
        let text = prometheus(&[s]);
        assert!(text.contains("forkd_lazy_local{tag=\"t\"} 1\n"), "{text}");
        assert!(
            text.contains("forkd_lazy_seconds_to_local{tag=\"t\"} "),
            "{text}"
        );
    }
}
