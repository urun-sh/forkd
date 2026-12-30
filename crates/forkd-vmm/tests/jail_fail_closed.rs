//! With the jail configured, forkd must never start Firecracker outside it.
//!
//! One test per file: it edits `PATH` and the `FORKD_JAIL_*` environment,
//! which is process-wide.

#![cfg(target_os = "linux")]

use forkd_vmm::{BootConfig, Vm};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn script(path: &Path, body: &str) {
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_configured_jail_never_runs_firecracker_directly() {
    let dir = std::env::temp_dir().join(format!("forkd-jail-closed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Records that it ran, and as what: a direct spawn has no jailer before it.
    let ran = dir.join("ran-directly");
    script(
        &dir.join("firecracker"),
        &format!("echo \"$@\" > {}", ran.display()),
    );
    // A jailer that fails, so nothing legitimate can start either.
    script(&dir.join("jailer"), "exit 1");
    std::fs::write(dir.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(dir.join("rootfs.ext4"), b"rootfs").unwrap();

    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{}:{path}", dir.display()));
    std::env::set_var("FORKD_JAIL_UID_BASE", "100000");
    std::env::set_var("FORKD_JAIL_DIR", dir.join("jail"));

    let cfg = BootConfig::quickstart(dir.join("vmlinux"), dir.join("rootfs.ext4"), dir.join("w"));
    let result = Vm::boot(&cfg);

    assert!(
        result.is_err(),
        "no jail could start, so the boot must fail"
    );
    assert!(
        !ran.exists(),
        "firecracker ran outside the jail with: {}",
        std::fs::read_to_string(&ran).unwrap_or_default()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
