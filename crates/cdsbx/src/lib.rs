//! Native microVM control. UI consumers can depend on this library with default-features = false.
mod builder;
pub mod credentials;
mod machine;
pub mod policy;
mod ports;
mod profiles;
mod services;
mod store;
mod supervisor;
mod transfer;
pub mod validate;
mod workspace;

use anyhow::{ensure, Context, Result};
use nvx::host::vm;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

pub use policy::Policy;
pub use ports::PublishedPort;
pub use profiles::{
    parse_size, plan_id, profile_example, read_policy, seconds, BuildPlan, ProjectPlan, Resources,
};
pub use profiles::{
    explain::{Explained, Origin, Setting},
    schema::json_schema,
    writable,
};
pub use services::{Service, Services};
pub use store::{Guard, Info, State};

fn hash(mut input: impl io::Read) -> Result<String> {
    let mut digest = Sha256::new();
    io::copy(&mut input, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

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
    /// A hybrid parent was explicitly narrowed to no network. Not the implicit offline default.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub network_sealed: bool,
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
    /// Published host port to Windows Credential Manager alias, never a token.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "ports::auth_map"
    )]
    pub publish_auth: BTreeMap<u16, String>,
    pub idle_pause_secs: Option<u64>,
    pub idle_stop_secs: Option<u64>,
    /// A managed image ID, never a host path. None selects the bundled profile.
    pub image: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    /// Display name of the interactive agent that `command` launches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Whether agents may use a sandbox from this profile that has live host mounts.
    #[serde(default, skip_serializing_if = "LiveMounts::is_deny")]
    pub live_mounts: LiveMounts,
    /// The folders that live host mounts, read-only and read-write alike, must be or be inside
    /// (`runtime.liveMountPaths`). Empty allows any folder.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mount_paths: Vec<String>,
    /// The profile turned off disposable jobs for agents (`runtime.disposableJobs: false`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disposable_jobs_off: bool,
    /// The profile turned off handing its sandboxes to outside agents (`runtime.toolsInside: false`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tools_inside_off: bool,
    /// Stdio MCP servers installed in the image, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_servers: BTreeMap<String, McpServer>,
}

/// Profile opt-in for agent access (desktop agent launch and MCP handover) to live host mounts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LiveMounts {
    #[default]
    Deny,
    ReadOnly,
    ReadWrite,
}

impl LiveMounts {
    fn is_deny(&self) -> bool {
        *self == Self::Deny
    }
}

impl Config {
    /// Agents can read and change live host folders, so each sandbox's profile must opt in.
    pub fn check_agent_mounts(&self) -> Result<()> {
        if self.mounts.is_empty() {
            return Ok(());
        }
        match self.live_mounts {
            LiveMounts::Deny => anyhow::bail!(
                "agent access to a sandbox with live host mounts requires runtime.liveMounts in its profile"
            ),
            LiveMounts::ReadOnly => ensure!(
                self.mounts.iter().all(|m| !m.writable),
                "writable host mounts require runtime.liveMounts: read-write"
            ),
            LiveMounts::ReadWrite => {}
        }
        Ok(())
    }
}

/// One stdio MCP server inside the guest. Started on demand by an embedding application.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpServer {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub command: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

pub const MAX_MCP_SERVERS: usize = 16;

/// 1–24 lowercase letters, digits or `-`, so forwarded names stay unambiguous.
pub fn valid_mcp_name(name: &str) -> bool {
    (1..=24).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl McpServer {
    pub fn validate(&self, name: &str) -> Result<()> {
        ensure!(
            valid_mcp_name(name),
            "MCP server {name:?}: use 1-24 lowercase letters, digits or -"
        );
        ensure!(
            !self.command.trim().is_empty() && !self.command.contains('\0'),
            "MCP server {name}: missing command"
        );
        ensure!(
            self.args.len() <= 64 && self.args.iter().all(|a| !a.contains('\0')),
            "MCP server {name}: at most 64 arguments without NUL"
        );
        ensure!(
            self.description.len() <= 512,
            "MCP server {name}: description exceeds 512 bytes"
        );
        ensure!(
            self.cwd
                .as_ref()
                .is_none_or(|d| d.starts_with('/') && !d.contains('\0')),
            "MCP server {name}: cwd must be an absolute guest path"
        );
        ensure!(
            self.env.len() <= 64
                && self.env.iter().all(|(key, value)| !key.is_empty()
                    && !key.as_bytes()[0].is_ascii_digit()
                    && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    && !value.contains('\0')),
            "MCP server {name}: invalid environment variable"
        );
        Ok(())
    }
}

impl Config {
    fn validate_command(&self) -> Result<()> {
        ensure!(
            matches!(self.user.as_deref(), None | Some("user" | "root")),
            "guest user must be user or root"
        );
        if let Some(path) = &self.workdir {
            ensure!(
                path.starts_with('/')
                    && !path.contains(['\\', '\0'])
                    && !path.split('/').any(|part| matches!(part, ".." | ".")),
                "workdir must be an absolute guest path without . or .. components"
            );
        }
        for (key, value) in &self.env {
            ensure!(
                !key.is_empty()
                    && !key.as_bytes()[0].is_ascii_digit()
                    && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    && !value.contains('\0'),
                "invalid guest environment variable {key:?}"
            );
        }
        Ok(())
    }

    fn default_command(&self) -> bool {
        self.env.is_empty() && self.user.is_none() && self.workdir.is_none()
    }
}

pub enum Input {
    Keys(Vec<u8>),
    Resize(u16, u16),
    Cancel,
    /// Close the guest's stdin (end of file). Only meaningful with `Streams::stdin`.
    Close,
}

/// The embedding application owns terminal mode, event polling, and output sinks.
pub trait Streams {
    fn terminal(&self) -> Option<(u16, u16)> {
        None
    }
    /// Pipe `Input::Keys` to the guest's stdin without a terminal. Stdout and stderr stay separate.
    fn stdin(&self) -> bool {
        false
    }
    /// A long-lived helper, such as an MCP server, that must not keep an idle sandbox awake.
    fn background(&self) -> bool {
        false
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
            "images",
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

    /// The credentials this host offers: the built-in ones, and what `credentials.yaml` and the providers beside it
    /// define.
    pub fn credentials(&self) -> credentials::Book {
        credentials::Book::new(Some(&self.root))
    }
}
