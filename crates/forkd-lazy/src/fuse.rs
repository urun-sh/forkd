//! The FUSE view of one lazy tag:
//!
//! ```text
//! memory.bin    read-only; Firecracker mmaps it MAP_PRIVATE as guest RAM
//! rootfs.ext4   read-only base disk
//! clones/<n>    one writable copy-on-write disk per child (create, unlink)
//! .forkd-lazy   marker forkd-vmm checks before making a child's disk here
//! ```
//!
//! fuser runs one request loop; anything that may wait on the network runs
//! on a worker pool and replies from there, so one cold chunk never stalls
//! other faults.

use crate::serve::{ChildDisk, Kind, LazyTag};
use fuser::{
    consts::FOPEN_KEEP_CACHE, FileAttr, FileType, Filesystem, KernelConfig, MountOption, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyLseek, ReplyOpen,
    ReplyWrite, Request, TimeOrNow,
};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Name of the marker file at the root of every lazy view.
pub const MARKER: &str = ".forkd-lazy";

const ROOT: u64 = 1;
const MEMORY: u64 = 2;
const ROOTFS: u64 = 3;
const CLONES: u64 = 4;
const MARK: u64 = 5;
const FIRST_CLONE: u64 = 1000;

/// Sizes never change, so the kernel may cache attributes for long.
const TTL: Duration = Duration::from_secs(3600);
const WORKERS: usize = 64;

type Job = Box<dyn FnOnce() + Send>;

struct Fs {
    tag: Arc<LazyTag>,
    clone_ino: HashMap<String, u64>,
    ino_clone: HashMap<u64, Arc<ChildDisk>>,
    next_ino: u64,
    jobs: mpsc::Sender<Job>,
}

pub fn mount(
    tag: Arc<LazyTag>,
    mnt: &Path,
    allow_other: bool,
) -> std::io::Result<fuser::BackgroundSession> {
    let (tx, rx) = mpsc::channel::<Job>();
    let rx = Arc::new(Mutex::new(rx));
    for i in 0..WORKERS {
        let rx = rx.clone();
        std::thread::Builder::new()
            .name(format!("lazy-io-{i}"))
            .spawn(move || loop {
                let job = match rx.lock().unwrap().recv() {
                    Ok(j) => j,
                    Err(_) => return,
                };
                job();
            })?;
    }
    let fs = Fs {
        tag,
        clone_ino: HashMap::new(),
        ino_clone: HashMap::new(),
        next_ino: FIRST_CLONE,
        jobs: tx,
    };
    let mut options = vec![
        MountOption::FSName("forkd-lazy".into()),
        MountOption::RW,
        MountOption::NoAtime,
    ];
    if allow_other {
        options.push(MountOption::AllowOther);
    }
    fuser::spawn_mount2(fs, mnt, &options)
}

fn attr(ino: u64, kind: FileType, size: u64, perm: u16) -> FileAttr {
    let t = SystemTime::UNIX_EPOCH;
    FileAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
        atime: t,
        mtime: t,
        ctime: t,
        crtime: t,
        kind,
        perm,
        nlink: if kind == FileType::Directory { 2 } else { 1 },
        uid: 0,
        gid: 0,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

impl Fs {
    fn attr_of(&self, ino: u64) -> Option<FileAttr> {
        match ino {
            ROOT => Some(attr(ROOT, FileType::Directory, 0, 0o755)),
            CLONES if self.tag.rootfs.is_some() => {
                Some(attr(CLONES, FileType::Directory, 0, 0o755))
            }
            MEMORY => Some(attr(
                MEMORY,
                FileType::RegularFile,
                self.tag.memory.size(),
                0o444,
            )),
            ROOTFS => self
                .tag
                .rootfs
                .as_ref()
                .map(|r| attr(ROOTFS, FileType::RegularFile, r.size(), 0o444)),
            MARK => Some(attr(MARK, FileType::RegularFile, 0, 0o444)),
            _ => self
                .ino_clone
                .get(&ino)
                .map(|c| attr(ino, FileType::RegularFile, c.size(), 0o644)),
        }
    }

    fn spawn(&self, job: impl FnOnce() + Send + 'static) {
        // The pool lives as long as the session; a send can only fail after
        // every worker exited, which nothing does.
        let _ = self.jobs.send(Box::new(job));
    }
}

fn errno(e: std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

impl Filesystem for Fs {
    fn init(&mut self, _req: &Request<'_>, config: &mut KernelConfig) -> Result<(), libc::c_int> {
        // Large reads and writes: a fault-around or a virtio-blk request
        // becomes one FUSE request instead of 32.
        let _ = config.set_max_readahead(1 << 20);
        let _ = config.set_max_write(1 << 20);
        let _ = config.set_max_background(64);
        Ok(())
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let ino = match (parent, name.to_str()) {
            (ROOT, Some("memory.bin")) => Some(MEMORY),
            (ROOT, Some("rootfs.ext4")) => Some(ROOTFS),
            (ROOT, Some("clones")) => Some(CLONES),
            (ROOT, Some(MARKER)) => Some(MARK),
            (CLONES, Some(n)) => self.clone_ino.get(n).copied(),
            _ => None,
        };
        match ino.and_then(|i| self.attr_of(i)) {
            Some(a) => reply.entry(&TTL, &a, 0),
            None => reply.error(libc::ENOENT),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        match self.attr_of(ino) {
            Some(a) => reply.attr(&TTL, &a),
            None => reply.error(libc::ENOENT),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        match self.attr_of(ino) {
            // Sizes are fixed: every disk is exactly the base's size.
            Some(a) if size.is_none() || size == Some(a.size) => reply.attr(&TTL, &a),
            Some(_) => reply.error(libc::EPERM),
            None => reply.error(libc::ENOENT),
        }
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        match ino {
            // Keep the page cache across opens: every child of the tag maps
            // the same memory.bin, and its pages stay shared and warm.
            MEMORY | ROOTFS | MARK => reply.opened(0, FOPEN_KEEP_CACHE),
            _ if self.ino_clone.contains_key(&ino) => reply.opened(0, 0),
            _ => reply.error(libc::ENOENT),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let tag = self.tag.clone();
        let (off, len) = (offset as u64, size as u64);
        match ino {
            MEMORY | ROOTFS => {
                let kind = if ino == MEMORY {
                    Kind::Memory
                } else {
                    Kind::Rootfs
                };
                self.spawn(move || match tag.read(kind, off, len) {
                    Ok(d) => reply.data(&d),
                    Err(e) => reply.error(errno(e)),
                })
            }
            MARK => reply.data(&[]),
            _ => match self.ino_clone.get(&ino).cloned() {
                Some(c) => self.spawn(move || match tag.clone_read(&c, off, len) {
                    Ok(d) => reply.data(&d),
                    Err(e) => reply.error(errno(e)),
                }),
                None => reply.error(libc::ENOENT),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let Some(c) = self.ino_clone.get(&ino).cloned() else {
            // The base files are shared by every child: never writable.
            reply.error(libc::EROFS);
            return;
        };
        let tag = self.tag.clone();
        let data = data.to_vec();
        self.spawn(move || match tag.clone_write(&c, offset as u64, &data) {
            Ok(n) => reply.written(n as u32),
            Err(e) => reply.error(errno(e)),
        });
    }

    fn flush(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _fh: u64,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn fsync(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        match self.ino_clone.get(&ino).cloned() {
            Some(c) => {
                let tag = self.tag.clone();
                self.spawn(move || match tag.clone_sync(&c) {
                    Ok(()) => reply.ok(),
                    Err(e) => reply.error(errno(e)),
                })
            }
            None => reply.ok(),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let mut entries: Vec<(u64, FileType, String)> = vec![
            (ino, FileType::Directory, ".".into()),
            (ROOT, FileType::Directory, "..".into()),
        ];
        match ino {
            ROOT => {
                entries.push((MEMORY, FileType::RegularFile, "memory.bin".into()));
                if self.tag.rootfs.is_some() {
                    entries.push((ROOTFS, FileType::RegularFile, "rootfs.ext4".into()));
                    entries.push((CLONES, FileType::Directory, "clones".into()));
                }
                entries.push((MARK, FileType::RegularFile, MARKER.into()));
            }
            CLONES => {
                let mut names: Vec<_> = self.clone_ino.iter().collect();
                names.sort();
                entries.extend(
                    names
                        .into_iter()
                        .map(|(n, &i)| (i, FileType::RegularFile, n.clone())),
                );
            }
            _ => {
                reply.error(libc::ENOTDIR);
                return;
            }
        }
        for (i, (ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(ino, (i + 1) as i64, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        if parent != CLONES || self.tag.rootfs.is_none() {
            reply.error(libc::EACCES);
            return;
        }
        let Some(name) = name
            .to_str()
            .filter(|n| !n.is_empty() && !n.starts_with('.'))
        else {
            reply.error(libc::EINVAL);
            return;
        };
        match self.tag.clone_create(name) {
            Ok(c) => {
                let ino = self.next_ino;
                self.next_ino += 1;
                let a = attr(ino, FileType::RegularFile, c.size(), 0o644);
                self.clone_ino.insert(name.to_string(), ino);
                self.ino_clone.insert(ino, c);
                reply.created(&TTL, &a, 0, 0, 0);
            }
            Err(e) => reply.error(errno(e)),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let ino = name.to_str().and_then(|n| self.clone_ino.get(n).copied());
        match (parent, ino) {
            (CLONES, Some(ino)) => {
                let name = name.to_str().unwrap();
                self.clone_ino.remove(name);
                self.ino_clone.remove(&ino);
                match self.tag.clone_remove(name) {
                    Ok(()) => reply.ok(),
                    Err(e) => reply.error(errno(e)),
                }
            }
            (ROOT, _) => reply.error(libc::EACCES),
            _ => reply.error(libc::ENOENT),
        }
    }

    fn lseek(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        whence: i32,
        reply: ReplyLseek,
    ) {
        let clone = self.ino_clone.get(&ino).cloned();
        let kind = match ino {
            MEMORY => Kind::Memory,
            ROOTFS => Kind::Rootfs,
            _ if clone.is_some() => Kind::Rootfs,
            _ => {
                reply.error(libc::EINVAL);
                return;
            }
        };
        match self.tag.seek(kind, clone.as_deref(), offset as u64, whence) {
            Ok(o) => reply.offset(o as i64),
            Err(e) => reply.error(errno(e)),
        }
    }
}
