//! Run each Firecracker under its jailer: a chroot of its own, a uid of its
//! own, and a cgroup.
//!
//! Off unless `FORKD_JAIL_UID_BASE` is set; once it is, a VM that cannot be
//! jailed does not start.
//!
//! The jail must not change any path forkd or Firecracker uses, because
//! vmstates record host paths and a restarted daemon reads the `--api-sock`
//! path back from `/proc/<pid>/cmdline`. So every file a VM needs is
//! bind-mounted at its own host path inside the chroot, and the host's socket
//! path is a symlink into the jail. The mounts are made in a private mount
//! namespace and vanish with the process.
//!
//! What runs in the jail is not trusted: after a VM has started, host-side
//! work inside its chroot never follows a symlink.

use anyhow::{bail, Context, Result};
use std::ffi::{CString, OsStr};
use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// First uid handed to a jail; also the gid every jail runs as, so a tap
/// device or a writable volume can be granted to all of them.
pub const ENV_UID_BASE: &str = "FORKD_JAIL_UID_BASE";
const ENV_UID_COUNT: &str = "FORKD_JAIL_UID_COUNT";
const ENV_DIR: &str = "FORKD_JAIL_DIR";
const ENV_JAILER: &str = "FORKD_JAILER";

const DEFAULT_UID_COUNT: u32 = 4096;
/// `pids.max` of a jail's cgroup unless the caller asks for another.
pub const JAIL_PIDS_MAX: u64 = 512;
/// The jailer names the chroot's parent after the binary's file name, and
/// forkd finds its own VMs by that name in `/proc`.
const EXEC_NAME: &str = "firecracker";

/// Where jails go and who they run as, from the environment.
#[derive(Debug, Clone)]
pub struct JailConfig {
    pub jailer: PathBuf,
    pub firecracker: PathBuf,
    /// Chroot base. Snapshot outputs are renamed out of it, so it must be on
    /// the same filesystem as the snapshots.
    pub dir: PathBuf,
    pub uid_base: u32,
    pub uid_count: u32,
}

/// A file a jailed VM sees: `source` bind-mounted at `at`.
#[derive(Debug, Clone)]
pub struct Mount {
    pub source: PathBuf,
    pub at: PathBuf,
}

impl Mount {
    /// `path`, visible at `path`.
    pub fn same(path: impl Into<PathBuf>) -> Self {
        let at = path.into();
        Self {
            source: at.clone(),
            at,
        }
    }
}

/// One VM's chroot and uid. The directory is the claim on the uid.
#[derive(Debug, Clone)]
pub struct Jail {
    /// `<base>/firecracker/u<uid>`.
    dir: PathBuf,
    uid: u32,
    gid: u32,
    /// Host files whose ownership was given to the jail.
    lent: Vec<PathBuf>,
}

impl JailConfig {
    /// `None` when no jail is asked for. A half-configured jail is an error.
    pub fn from_env() -> Result<Option<Self>> {
        let Some(base) = std::env::var_os(ENV_UID_BASE) else {
            return Ok(None);
        };
        let uid_base = parse_id(ENV_UID_BASE, &base)?;
        let uid_count = match std::env::var_os(ENV_UID_COUNT) {
            Some(v) => parse_id(ENV_UID_COUNT, &v)?,
            None => DEFAULT_UID_COUNT,
        };
        if uid_base.checked_add(uid_count).is_none() {
            bail!("{ENV_UID_BASE} + {ENV_UID_COUNT} overflows a uid");
        }
        let dir = std::env::var_os(ENV_DIR)
            .map(PathBuf::from)
            .unwrap_or_else(|| crate::paths::data_dir().join("jail"));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .with_context(|| format!("create jail dir {}", dir.display()))?;
        let dir = dir.canonicalize().context("canonicalize jail dir")?;
        let jailer = std::env::var_os(ENV_JAILER).unwrap_or_else(|| "jailer".into());
        let firecracker = on_path(OsStr::new(EXEC_NAME))?;
        if firecracker.file_name() != Some(OsStr::new(EXEC_NAME)) {
            bail!(
                "the jail needs a binary named `{EXEC_NAME}`, but it resolves to {}",
                firecracker.display()
            );
        }
        Ok(Some(Self {
            jailer: jailer.into(),
            firecracker,
            dir,
            uid_base,
            uid_count,
        }))
    }
}

fn parse_id(name: &str, value: &OsStr) -> Result<u32> {
    match value.to_str().and_then(|s| s.parse::<u32>().ok()) {
        Some(n) if n > 0 => Ok(n),
        _ => bail!("{name} must be a positive integer, got {value:?}"),
    }
}

fn on_path(name: &OsStr) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .with_context(|| format!("{} is not on PATH", name.to_string_lossy()))?
        .canonicalize()
        .context("canonicalize the firecracker binary")
}

fn cstr(path: &OsStr) -> Result<CString> {
    CString::new(path.as_bytes()).context("path holds a NUL byte")
}

/// `rc` of a libc call that returns -1 on failure.
fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// The components of an absolute path with no `..` in it.
fn components(path: &Path) -> Result<Vec<&OsStr>> {
    if !path.is_absolute() {
        bail!("a jailed VM needs absolute paths, got {}", path.display());
    }
    path.components()
        .filter(|c| !matches!(c, Component::RootDir | Component::CurDir))
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => bail!("`..` in a jailed path: {}", path.display()),
        })
        .collect()
}

/// The host's own uid and gid, which files come back to.
fn own_ids() -> (u32, u32) {
    // SAFETY: neither call can fail or touch memory.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

fn chown(path: &Path, uid: u32, gid: u32) -> Result<()> {
    std::os::unix::fs::lchown(path, Some(uid), Some(gid))
        .with_context(|| format!("chown {} to {uid}:{gid}", path.display()))
}

impl Jail {
    /// Take the first free uid of the range.
    pub fn claim(cfg: &JailConfig) -> Result<Self> {
        let parent = cfg.dir.join(EXEC_NAME);
        std::fs::create_dir_all(&parent).with_context(|| format!("mkdir {}", parent.display()))?;
        for uid in cfg.uid_base..cfg.uid_base + cfg.uid_count {
            let dir = parent.join(format!("u{uid}"));
            match std::fs::create_dir(&dir) {
                Ok(()) => {
                    let jail = Self {
                        dir,
                        uid,
                        gid: cfg.uid_base,
                        lent: Vec::new(),
                    };
                    std::fs::create_dir(jail.root()).context("mkdir jail root")?;
                    return Ok(jail);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).with_context(|| format!("mkdir {}", dir.display())),
            }
        }
        bail!(
            "all {} jail uids are taken under {}",
            cfg.uid_count,
            parent.display()
        )
    }

    /// The jailer's `--id`, and the name of the VM's cgroup.
    pub fn id(&self) -> String {
        format!("u{}", self.uid)
    }

    pub fn root(&self) -> PathBuf {
        self.dir.join("root")
    }

    /// Where the host sees the jail's `path`.
    fn inside(&self, path: &Path) -> Result<PathBuf> {
        let mut p = self.root();
        p.extend(components(path)?);
        Ok(p)
    }

    /// Open the jail's directory `path`, creating what is missing, without
    /// following a symlink.
    fn open_dir(&self, path: &Path) -> Result<OwnedFd> {
        let mut dir: OwnedFd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(self.root())
            .context("open jail root")?
            .into();
        for name in components(path)? {
            let name = cstr(name)?;
            // SAFETY: `dir` is an open directory and `name` a C string.
            let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o755) };
            if let Err(e) = check(rc) {
                if e.kind() != io::ErrorKind::AlreadyExists {
                    return Err(e).with_context(|| format!("mkdir {} in the jail", path.display()));
                }
            }
            // SAFETY: as above; the new fd is owned by the `OwnedFd`.
            dir = unsafe {
                let fd = check(libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                ))
                .with_context(|| format!("open {} in the jail", path.display()))?;
                OwnedFd::from_raw_fd(fd)
            };
        }
        Ok(dir)
    }

    /// The jail's directory holding `path` (opened as [`Self::open_dir`]
    /// does) and the file name in it.
    fn open_parent(&self, path: &Path) -> Result<(OwnedFd, CString)> {
        let parent = path.parent().context("jailed path has no parent")?;
        let name = path.file_name().context("jailed path has no file name")?;
        Ok((self.open_dir(parent)?, cstr(name)?))
    }

    fn remove_entry(dir: &OwnedFd, name: &CString) -> Result<()> {
        // SAFETY: `dir` is an open directory and `name` a C string.
        match check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) }) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).context("unlink in the jail"),
        }
    }

    /// Delete the file the VM created at `path` in its jail.
    pub fn discard(&self, path: &Path) -> Result<()> {
        let (dir, name) = self.open_parent(path)?;
        Self::remove_entry(&dir, &name)
    }

    /// Let the VM write `file`, a host file it sees through a mount.
    pub fn lend(&mut self, file: &Path) -> Result<()> {
        let file = file
            .canonicalize()
            .with_context(|| format!("canonicalize {}", file.display()))?;
        chown(&file, self.uid, self.gid)?;
        self.lent.push(file);
        Ok(())
    }

    /// Put the host file `file` into a running jail at its own path, writable.
    /// A hard link: the VM's mounts were fixed when it started.
    pub fn expose(&self, file: &Path) -> Result<()> {
        let (dir, name) = self.open_parent(file)?;
        Self::remove_entry(&dir, &name)?;
        let source = cstr(file.as_os_str())?;
        // SAFETY: both names are C strings and `dir` is an open directory.
        check(unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                source.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
                0,
            )
        })
        .with_context(|| {
            format!(
                "link {} into the jail (the jail dir must share its filesystem)",
                file.display()
            )
        })?;
        chown(file, self.uid, self.gid)
    }

    /// Undo [`Self::expose`] once the VM has closed `file`.
    pub fn retract(&self, file: &Path) -> Result<()> {
        let (dir, name) = self.open_parent(file)?;
        Self::remove_entry(&dir, &name)?;
        let (uid, gid) = own_ids();
        chown(file, uid, gid)
    }

    /// Make room for the VM to create the file `path`.
    pub fn prepare_output(&self, path: &Path) -> Result<()> {
        let (dir, name) = self.open_parent(path)?;
        Self::remove_entry(&dir, &name)?;
        // SAFETY: `dir` is an open directory.
        check(unsafe { libc::fchown(dir.as_raw_fd(), self.uid, self.gid) })
            .context("give the jail its output directory")?;
        Ok(())
    }

    /// Move the file the VM created at `path` in its jail to `path` on the
    /// host, owned by the host again.
    pub fn publish(&self, path: &Path) -> Result<()> {
        let (dir, name) = self.open_parent(path)?;
        let to = cstr(path.as_os_str())?;
        // SAFETY: both names are C strings and `dir` is an open directory.
        check(unsafe {
            libc::renameat(dir.as_raw_fd(), name.as_ptr(), libc::AT_FDCWD, to.as_ptr())
        })
        .with_context(|| {
            format!(
                "move {} out of the jail (the jail dir must share its filesystem)",
                path.display()
            )
        })?;
        // Out of the VM's reach now; refuse anything but the plain file
        // Firecracker writes.
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.nlink() != 1 {
            let _ = std::fs::remove_file(path);
            bail!("the jail left something other than a new file at {path:?}");
        }
        let file: File = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open {}", path.display()))?;
        let (uid, gid) = own_ids();
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
        file.set_permissions(Permissions::from_mode(0o644))?;
        Ok(())
    }

    /// The jailer invocation that starts Firecracker on `sock`, seeing
    /// `mounts`. `sock` keeps naming the API socket on the host.
    pub fn command(
        &self,
        cfg: &JailConfig,
        netns: Option<&str>,
        sock: &Path,
        mounts: &[Mount],
    ) -> Result<Command> {
        let mut binds = Vec::with_capacity(mounts.len());
        for m in mounts {
            let (dir, name) = self.open_parent(&m.at)?;
            // SAFETY: `dir` is an open directory and `name` a C string; the
            // fd only creates the mount point and is closed at once.
            unsafe {
                let fd = check(libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                ))
                .with_context(|| format!("create mount point {}", m.at.display()))?;
                drop(OwnedFd::from_raw_fd(fd));
            }
            let source = m
                .source
                .canonicalize()
                .with_context(|| format!("canonicalize {}", m.source.display()))?;
            binds.push((
                cstr(source.as_os_str())?,
                cstr(self.inside(&m.at)?.as_os_str())?,
            ));
        }

        self.prepare_output(sock)?;
        let _ = std::fs::remove_file(sock);
        std::os::unix::fs::symlink(self.inside(sock)?, sock)
            .with_context(|| format!("link {} into the jail", sock.display()))?;

        let mut cmd = Command::new(&cfg.jailer);
        cmd.arg("--id")
            .arg(self.id())
            .arg("--exec-file")
            .arg(&cfg.firecracker)
            .arg("--uid")
            .arg(self.uid.to_string())
            .arg("--gid")
            .arg(self.gid.to_string())
            .arg("--chroot-base-dir")
            .arg(&cfg.dir);
        if let Some(ns) = netns {
            cmd.arg("--netns").arg(format!("/var/run/netns/{ns}"));
        }
        cmd.arg("--").arg("--api-sock").arg(sock);
        mount_before_exec(&mut cmd, binds);
        Ok(cmd)
    }

    /// The jail of an already running VM, found through its socket link.
    pub fn from_socket(sock: &Path) -> Option<Self> {
        let link = std::fs::read_link(sock).ok()?;
        let root = link
            .as_os_str()
            .as_bytes()
            .strip_suffix(sock.as_os_str().as_bytes())
            .map(|b| PathBuf::from(OsStr::from_bytes(b)))?;
        let dir = root.parent()?;
        if root.file_name()? != "root" || dir.parent()?.file_name()? != EXEC_NAME {
            return None;
        }
        let uid = dir.file_name()?.to_str()?.strip_prefix('u')?.parse().ok()?;
        let gid = std::fs::symlink_metadata(&root).ok()?.gid();
        Some(Self {
            dir: dir.to_path_buf(),
            uid,
            gid,
            lent: Vec::new(),
        })
    }

    /// Take back what was lent and delete the chroot. Only once the VM is
    /// dead: its mounts are in its own namespace, so nothing under the
    /// chroot reaches the sources by now.
    pub fn remove(&self) {
        let (uid, gid) = own_ids();
        for file in &self.lent {
            if let Err(e) = chown(file, uid, gid) {
                tracing::debug!(error = %e, "jail: lent file is gone");
            }
        }
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            tracing::warn!(path = %self.dir.display(), error = %e, "jail: cleanup failed");
        }
    }
}

/// Make `binds` in a mount namespace of the child's own.
fn mount_before_exec(cmd: &mut Command, binds: Vec<(CString, CString)>) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure runs between fork and exec; it makes only direct
    // syscalls on strings allocated beforehand.
    unsafe {
        cmd.pre_exec(move || {
            check(libc::unshare(libc::CLONE_NEWNS))?;
            // Without this the binds would propagate to the host, and
            // removing the chroot would delete their sources.
            check(libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ))?;
            for (source, target) in &binds {
                check(libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                ))?;
            }
            Ok(())
        });
    }
}

/// Connect to a Firecracker API socket. A jailed VM's `sock` is a link to a
/// name the VM controls, so that name is opened without following it: a VM
/// cannot point its host at another socket.
pub fn connect(sock: &Path) -> io::Result<UnixStream> {
    let Ok(target) = std::fs::read_link(sock) else {
        return UnixStream::connect(sock);
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(target)?;
    if !file.metadata()?.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the jail's API socket is not a socket",
        ));
    }
    UnixStream::connect(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Delete the chroots of VMs that died without a cleanup (a killed daemon).
/// A young one may belong to a VM still starting.
pub fn sweep_stale(cfg: &JailConfig) {
    let Ok(jails) = std::fs::read_dir(cfg.dir.join(EXEC_NAME)) else {
        return;
    };
    let live = live_uids();
    for entry in jails.flatten() {
        let name = entry.file_name();
        let Some(uid) = name
            .to_str()
            .and_then(|n| n.strip_prefix('u'))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(60));
        if old && !live.contains(&uid) {
            if let Err(e) = std::fs::remove_dir_all(entry.path()) {
                tracing::warn!(path = %entry.path().display(), error = %e, "jail: sweep failed");
            }
            let _ = std::fs::remove_dir(crate::cgroup::child_path(&format!("u{uid}")));
        }
    }
}

/// The real uid of every running process.
fn live_uids() -> std::collections::HashSet<u32> {
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return Default::default();
    };
    procs
        .flatten()
        .filter_map(|p| std::fs::read_to_string(p.path().join("status")).ok())
        .filter_map(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:"))?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// A jail owned by the test's own ids, so nothing needs privileges.
    fn jail(name: &str) -> (PathBuf, Jail) {
        let dir = std::env::temp_dir().join(format!("forkd-jail-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let (uid, gid) = own_ids();
        let jail = Jail {
            dir: dir.join("jail").join(EXEC_NAME).join(format!("u{uid}")),
            uid,
            gid,
            lent: Vec::new(),
        };
        std::fs::create_dir_all(jail.root()).unwrap();
        (dir, jail)
    }

    #[test]
    fn two_claims_get_two_uids() {
        let (dir, _) = jail("claim");
        let cfg = JailConfig {
            jailer: "jailer".into(),
            firecracker: "firecracker".into(),
            dir: dir.clone(),
            uid_base: 70_000,
            uid_count: 2,
        };
        let a = Jail::claim(&cfg).unwrap();
        let b = Jail::claim(&cfg).unwrap();
        assert_eq!(
            (a.id(), b.id()),
            ("u70000".to_string(), "u70001".to_string())
        );
        assert!(Jail::claim(&cfg).is_err(), "the range is used up");
        a.remove();
        assert_eq!(Jail::claim(&cfg).unwrap().id(), "u70000");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_link_the_jail_planted_is_never_followed() {
        let (dir, jail) = jail("symlink");
        let host = dir.join("host");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(host.join("secret"), b"keep").unwrap();

        // A planted directory: nothing may be created through it.
        std::os::unix::fs::symlink(&host, jail.root().join("snap")).unwrap();
        assert!(jail.prepare_output(Path::new("/snap/secret")).is_err());
        assert_eq!(std::fs::read(host.join("secret")).unwrap(), b"keep");

        // A planted output: not published.
        let out = dir.join("out/vmstate");
        std::fs::create_dir_all(out.parent().unwrap()).unwrap();
        jail.prepare_output(&out).unwrap();
        std::os::unix::fs::symlink(host.join("secret"), jail.inside(&out).unwrap()).unwrap();
        assert!(jail.publish(&out).is_err());
        assert!(std::fs::symlink_metadata(&out).is_err());

        // A planted socket: not connected to.
        let theirs = host.join("other.sock");
        let _listener = UnixListener::bind(&theirs).unwrap();
        let mine = dir.join("fc.sock");
        std::os::unix::fs::symlink(&theirs, jail.root().join("fc.sock")).unwrap();
        std::os::unix::fs::symlink(jail.root().join("fc.sock"), &mine).unwrap();
        assert!(connect(&mine).is_err());

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn publishing_moves_the_vms_file_to_the_host_path() {
        let (dir, jail) = jail("publish");
        let out = dir.join("tag/memory.bin");
        std::fs::create_dir_all(out.parent().unwrap()).unwrap();
        jail.prepare_output(&out).unwrap();
        std::fs::write(jail.inside(&out).unwrap(), b"guest ram").unwrap();
        jail.publish(&out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"guest ram");
        assert_eq!(std::fs::metadata(&out).unwrap().mode() & 0o777, 0o644);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The jailer line, and a restarted daemon finding the same jail from
    /// the socket alone.
    #[test]
    fn the_socket_path_stays_and_leads_back_to_the_jail() {
        let (dir, jail) = jail("command");
        let cfg = JailConfig {
            jailer: "/opt/jailer".into(),
            firecracker: "/opt/firecracker".into(),
            dir: dir.join("jail"),
            uid_base: jail.gid,
            uid_count: 1,
        };
        let work = dir.join("work");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(dir.join("vmstate"), b"state").unwrap();
        let sock = work.join("child-1.sock");

        let cmd = jail
            .command(
                &cfg,
                Some("forkd-child-1"),
                &sock,
                &[Mount::same(dir.join("vmstate"))],
            )
            .unwrap();

        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let base = dir.join("jail");
        let want = [
            "--id",
            &jail.id(),
            "--exec-file",
            "/opt/firecracker",
            "--uid",
            &jail.uid.to_string(),
            "--gid",
            &jail.gid.to_string(),
            "--chroot-base-dir",
            base.to_str().unwrap(),
            "--netns",
            "/var/run/netns/forkd-child-1",
            "--",
            "--api-sock",
            sock.to_str().unwrap(),
        ];
        assert_eq!(cmd.get_program(), "/opt/jailer");
        assert_eq!(args, want);

        // What Firecracker would bind, reached through the host's path.
        let _listener = UnixListener::bind(jail.inside(&sock).unwrap()).unwrap();
        connect(&sock).unwrap();
        let found = Jail::from_socket(&sock).unwrap();
        assert_eq!((found.dir, found.uid), (jail.dir.clone(), jail.uid));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The mounts themselves. Needs `CAP_SYS_ADMIN`; unprivileged hosts can
    /// run it with `unshare -Urm cargo test -p forkd-vmm -- --ignored`.
    #[test]
    #[ignore = "needs CAP_SYS_ADMIN"]
    fn the_vm_sees_each_file_at_its_host_path_and_only_in_its_namespace() {
        let (dir, jail) = jail("mounts");
        let data = dir.join("snap");
        let work = dir.join("work");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(data.join("vmstate"), b"state").unwrap();
        std::fs::write(work.join("clone"), b"my disk").unwrap();
        let disk = data.join("rootfs.ext4");
        std::fs::write(&disk, b"tag disk").unwrap();
        // A jailer that reports what the chroot holds, then exits.
        let jailer = dir.join("jailer");
        let seen = dir.join("seen");
        std::fs::write(
            &jailer,
            format!(
                "#!/bin/sh\ncat {root}{vmstate} {root}{disk} > {seen}\n",
                root = jail.root().display(),
                vmstate = data.join("vmstate").display(),
                disk = disk.display(),
                seen = seen.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&jailer, Permissions::from_mode(0o755)).unwrap();
        let cfg = JailConfig {
            jailer,
            firecracker: "/opt/firecracker".into(),
            dir: dir.join("jail"),
            uid_base: jail.gid,
            uid_count: 1,
        };

        let status = jail
            .command(
                &cfg,
                None,
                &work.join("child-1.sock"),
                &[
                    Mount::same(data.join("vmstate")),
                    Mount {
                        source: work.join("clone"),
                        at: disk.clone(),
                    },
                ],
            )
            .unwrap()
            .status()
            .unwrap();

        assert!(status.success());
        assert_eq!(std::fs::read(&seen).unwrap(), b"statemy disk");
        // Nothing reached the host, so deleting the chroot spares the sources.
        assert_eq!(std::fs::read(jail.inside(&disk).unwrap()).unwrap(), b"");
        jail.remove();
        assert_eq!(std::fs::read(&disk).unwrap(), b"tag disk");
        assert_eq!(std::fs::read(work.join("clone")).unwrap(), b"my disk");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
