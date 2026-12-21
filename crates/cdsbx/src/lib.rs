//! Native microVM control. UI consumers can depend on this library with default-features = false.
mod machine;
pub mod policy;
mod ports;
mod profiles;
mod services;
mod store;
mod supervisor;
mod workspace;

use anyhow::{ensure, Context, Result};
use nvx::host::vm;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub use policy::Policy;
pub use ports::PublishedPort;
pub use profiles::{
    parse_size, plan_id, profile_example, read_policy, BuildPlan, ProjectPlan, Resources,
};
pub use services::{Service, Services};
pub use store::{Guard, Info, State};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum Profile {
    #[default]
    Base,
    Dev,
    Docker,
}

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Dev => "dev",
            Self::Docker => "docker",
        }
    }
    pub fn memory_mib(self) -> u64 {
        match self {
            Self::Base => 512,
            Self::Dev => 2048,
            Self::Docker => 8192,
        }
    }
    fn cpus(self) -> u32 {
        match self {
            Self::Base => 1,
            Self::Dev => 2,
            Self::Docker => 4,
        }
    }
    fn disk_bytes(self) -> u64 {
        let gib: u64 = match self {
            Self::Base => 2,
            Self::Dev => 8,
            Self::Docker => 32,
        };
        gib << 30
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum Launch {
    #[default]
    Auto,
    Cold,
    Restore,
    Pool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Mount {
    pub host: PathBuf,
    pub guest: String,
    pub writable: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub profile: Profile,
    pub mounts: Vec<Mount>,
    pub network: Policy,
    #[serde(default)]
    pub workspace: Option<PathBuf>,
    pub resources: Resources,
    pub profile_name: Option<String>,
    pub command: Vec<String>,
    pub required_https: Vec<String>,
    pub lockdown: bool,
    pub project: Option<PathBuf>,
    pub git_clone: bool,
    pub publish: Vec<PublishedPort>,
    pub idle_pause_secs: Option<u64>,
    pub idle_stop_secs: Option<u64>,
}

pub enum Input {
    Keys(Vec<u8>),
    Resize(u16, u16),
    Cancel,
}

/// The embedding application owns terminal mode, event polling, and output sinks.
pub trait Streams {
    fn terminal(&self) -> Option<(u16, u16)> {
        None
    }
    fn poll(&mut self) -> Result<Option<Input>> {
        Ok(None)
    }
    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()>;
}

#[derive(Clone)]
pub struct Host {
    root: PathBuf,
    pack: PathBuf,
}

impl Host {
    pub fn open(root: &Path, pack: &Path) -> Result<Self> {
        let root = std::path::absolute(root)?;
        vm::create_private_dir(&root)?;
        for name in [
            "sessions",
            "templates",
            "runs",
            "locks",
            "profiles",
            "approvals",
        ] {
            vm::create_private_dir(&root.join(name))?;
        }
        Ok(Self {
            root,
            pack: std::path::absolute(pack)?,
        })
    }

    pub fn local() -> Result<Self> {
        let root = match std::env::var_os("CDSBX_HOME") {
            Some(path) => PathBuf::from(path),
            None => PathBuf::from(std::env::var_os("LOCALAPPDATA").context("set CDSBX_HOME")?)
                .join("cdsbx"),
        };
        let pack = match std::env::var_os("CDSBX_RUNTIME") {
            Some(path) => PathBuf::from(path),
            None => std::env::current_exe()?.with_file_name("cdsbx-runtime"),
        };
        Self::open(&root, &pack)
    }

    pub fn doctor(&self, profile: Profile) -> Result<()> {
        machine::probe()?;
        self.runtime(profile, true)?;
        ensure!(self.image(profile).is_file(), "missing root image");
        Ok(())
    }
}
