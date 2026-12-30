//! The jailer is Linux-only: elsewhere asking for it is an error.

use anyhow::{bail, Result};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ENV_UID_BASE: &str = "FORKD_JAIL_UID_BASE";
pub const JAIL_PIDS_MAX: u64 = 512;

#[derive(Debug, Clone)]
pub struct JailConfig {}

#[derive(Debug, Clone)]
pub struct Mount {
    pub source: PathBuf,
    pub at: PathBuf,
}

impl Mount {
    pub fn same(path: impl Into<PathBuf>) -> Self {
        let at = path.into();
        Self {
            source: at.clone(),
            at,
        }
    }
}

/// Never constructed here: [`JailConfig::from_env`] yields no configuration.
#[derive(Debug, Clone)]
pub enum Jail {}

impl JailConfig {
    pub fn from_env() -> Result<Option<Self>> {
        if std::env::var_os(ENV_UID_BASE).is_some() {
            bail!("{ENV_UID_BASE} is set, but the jailer needs Linux");
        }
        Ok(None)
    }
}

impl Jail {
    pub fn claim(_: &JailConfig) -> Result<Self> {
        bail!("the jailer needs Linux")
    }
    pub fn id(&self) -> String {
        match *self {}
    }
    pub fn lend(&mut self, _: &Path) -> Result<()> {
        match *self {}
    }
    pub fn expose(&self, _: &Path) -> Result<()> {
        match *self {}
    }
    pub fn retract(&self, _: &Path) -> Result<()> {
        match *self {}
    }
    pub fn prepare_output(&self, _: &Path) -> Result<()> {
        match *self {}
    }
    pub fn publish(&self, _: &Path) -> Result<()> {
        match *self {}
    }
    pub fn discard(&self, _: &Path) -> Result<()> {
        match *self {}
    }
    pub fn command(
        &self,
        _: &JailConfig,
        _: Option<&str>,
        _: &Path,
        _: &[Mount],
    ) -> Result<Command> {
        match *self {}
    }
    pub fn from_socket(_: &Path) -> Option<Self> {
        None
    }
    pub fn remove(&self) {
        match *self {}
    }
}

pub fn connect(sock: &Path) -> std::io::Result<UnixStream> {
    UnixStream::connect(sock)
}

pub fn sweep_stale(_: &JailConfig) {}
