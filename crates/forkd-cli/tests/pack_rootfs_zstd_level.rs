//! `forkd pack --rootfs-zstd-level` (env `FORKD_PACK_ROOTFS_ZSTD_LEVEL`) sets
//! the zstd level of the rootfs sidecar; without it `forkd pack` (the pause /
//! snapshot path) uses 3. A template pack asks for 19 explicitly.
//! Runs the real binary against a minimal local snapshot and compares the
//! sidecar to the same bytes zstd-compressed at the expected level.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A local snapshot `t` (vmstate + memory.bin + snapshot.json naming a
/// rootfs) under `data/forkd/snapshots/t`, and the rootfs bytes.
fn snapshot(root: &Path) -> Vec<u8> {
    let snap = root.join("data/forkd/snapshots/t");
    std::fs::create_dir_all(&snap).unwrap();
    std::fs::write(snap.join("vmstate"), b"vmstate").unwrap();
    std::fs::write(snap.join("memory.bin"), b"memory").unwrap();
    // Compressible but not trivial, so levels 3 and 19 produce different bytes.
    let rootfs: Vec<u8> = (0..400_000u32)
        .flat_map(|i| format!("line {} {}\n", i % 977, i % 13).into_bytes())
        .collect();
    let rootfs_path = root.join("rootfs.ext4");
    std::fs::write(&rootfs_path, &rootfs).unwrap();
    let meta = serde_json::json!({
        "vmstate": snap.join("vmstate"),
        "memory": snap.join("memory.bin"),
        "rootfs": rootfs_path,
    });
    std::fs::write(snap.join("snapshot.json"), meta.to_string()).unwrap();
    rootfs
}

/// Runs `forkd pack --tag t` into its own out dir; returns the sidecar bytes.
fn pack(root: &Path, name: &str, args: &[&str], env: &[(&str, &str)]) -> Vec<u8> {
    let out_dir: PathBuf = root.join(name);
    std::fs::create_dir_all(&out_dir).unwrap();
    let out = out_dir.join("p.forkd-snapshot.tar.zst");
    let status = Command::new(env!("CARGO_BIN_EXE_forkd"))
        .args(["pack", "--tag", "t", "--out"])
        .arg(&out)
        .args(args)
        .env("XDG_DATA_HOME", root.join("data"))
        .env_remove("FORKD_PACK_ROOTFS_ZSTD_LEVEL")
        .envs(env.iter().copied())
        .status()
        .unwrap();
    assert!(
        status.success(),
        "forkd pack {args:?} {env:?} failed: {status}"
    );
    let sidecar = std::fs::read_dir(&out_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(".rootfs.zst"))
        .expect("a rootfs sidecar beside the pack");
    std::fs::read(sidecar).unwrap()
}

#[test]
fn rootfs_zstd_level_sets_the_sidecar_level() {
    let dir = tempfile::tempdir().unwrap();
    let rootfs = snapshot(dir.path());
    let at = |level| zstd::encode_all(rootfs.as_slice(), level).unwrap();
    assert_ne!(at(3), at(19), "the fixture must tell the levels apart");

    assert_eq!(pack(dir.path(), "default", &[], &[]), at(3));
    assert_eq!(
        pack(dir.path(), "flag", &["--rootfs-zstd-level", "19"], &[]),
        at(19)
    );
    assert_eq!(
        pack(
            dir.path(),
            "env",
            &[],
            &[("FORKD_PACK_ROOTFS_ZSTD_LEVEL", "19")]
        ),
        at(19)
    );
}
