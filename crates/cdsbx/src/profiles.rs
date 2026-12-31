use crate::{store, Config, Host, Mount, Policy, Profile, PublishedPort};
use anyhow::{bail, ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub mod explain;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub cpus: Option<u32>,
    #[serde(rename = "memory", default, deserialize_with = "size")]
    pub memory_mib: Option<u64>,
    #[serde(rename = "disk", default, deserialize_with = "size")]
    pub disk_mib: Option<u64>,
}

pub fn parse_size(value: &str) -> Result<u64> {
    let (digits, scale) = if let Some(num) = value.strip_suffix("GiB") {
        (num, 1024)
    } else {
        (
            value
                .strip_suffix("MiB")
                .context("use MiB or GiB, e.g. 512MiB or 4GiB")?,
            1,
        )
    };
    digits
        .parse::<u64>()?
        .checked_mul(scale)
        .context("size overflow")
}

fn size<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Size {
        Mib(u64),
        Text(String),
    }
    Option::<Size>::deserialize(deserializer)?
        .map(|s| match s {
            Size::Mib(n) => Ok(n),
            Size::Text(text) => parse_size(&text).map_err(serde::de::Error::custom),
        })
        .transpose()
}

impl Resources {
    pub fn overlay(&mut self, other: Resources) {
        self.cpus = other.cpus.or(self.cpus);
        self.memory_mib = other.memory_mib.or(self.memory_mib);
        self.disk_mib = other.disk_mib.or(self.disk_mib);
    }
}

impl Config {
    pub fn name(&self) -> &str {
        self.profile_name
            .as_deref()
            .unwrap_or_else(|| self.profile.name())
    }
    pub fn cpus(&self) -> u32 {
        self.resources.cpus.unwrap_or_else(|| self.profile.cpus())
    }
    pub fn memory_mib(&self) -> u64 {
        self.resources
            .memory_mib
            .unwrap_or_else(|| self.profile.memory_mib())
    }
    pub fn disk_bytes(&self) -> u64 {
        self.resources
            .disk_mib
            .map_or_else(|| self.profile.disk_bytes(), |m| m << 20)
    }
    pub(crate) fn template_key(&self) -> String {
        let mut key = self.profile.name().to_string();
        if self.resources != Resources::default() || self.image.is_some() {
            key.push_str(&format!(
                "-{}-{}-{}",
                self.cpus(),
                self.memory_mib(),
                self.disk_bytes()
            ));
            if let Some(id) = &self.image {
                key.push_str(&format!("-{:x}", Sha256::digest(id.as_bytes())));
            }
        }
        key
    }
    pub(crate) fn is_plain_base(&self) -> bool {
        self.resources == Resources::default()
            && self.image.is_none()
            && self.env.is_empty()
            && self.user.is_none()
            && self.workdir.is_none()
            && self.publish.is_empty()
            && !self.git_clone
    }
    pub fn restrict_network(&mut self, policy: Policy) -> Result<()> {
        ensure!(
            !self.network_sealed || !policy.online(),
            "inherited network policy requires mode: none"
        );
        let next = self.network.restrict(policy)?;
        self.network_sealed |= matches!(self.network, Policy::Hybrid(_)) && !next.online();
        self.network = next;
        Ok(())
    }

    pub fn check_grants(&self) -> Result<()> {
        ensure!(
            !self.network_sealed || !self.network.online(),
            "inherited network policy requires mode: none"
        );
        self.validate_ports()?;
        ensure!((1..=64).contains(&self.cpus()), "cpus must be 1..64");
        ensure!(
            (512..=262144).contains(&self.memory_mib()),
            "memory must be 512MiB..256GiB"
        );
        if let Some(disk) = self.resources.disk_mib {
            ensure!(
                (512..=1048576).contains(&disk),
                "disk must be 512MiB..1024GiB"
            );
        }
        ensure!(
            !self.git_clone || (self.workspace.is_some() && self.profile != Profile::Base),
            "clone requires a workspace and a Git-capable dev or docker base"
        );
        ensure!(
            !self.lockdown
                || (matches!(self.network, Policy::None)
                    && self.mounts.is_empty()
                    && self.publish.is_empty()),
            "lockdown forbids networking, published ports and live mounts; use a private copy"
        );
        self.network.validate_effective()?;
        if !self.required_https.is_empty() {
            Policy::Allowlist(self.required_https.clone()).validate()?;
            for domain in &self.required_https {
                ensure!(
                    !domain.contains('*') && self.network.allows_https(domain),
                    "profile requires HTTPS to {domain}:443; refusing incompatible policy"
                );
            }
        }
        Ok(())
    }
    pub fn workspace_mode(&mut self, path: PathBuf, mode: &str) -> Result<()> {
        match mode {
            "copy" | "clone" => {
                self.workspace = Some(path);
                self.git_clone = mode == "clone";
            }
            _ => self.mounts.push(Mount {
                host: path,
                guest: "/workspace".into(),
                writable: writable(mode)
                    .context("workspace mode must be copy, clone, read-only or read-write")?,
            }),
        }
        Ok(())
    }
}

/// Whether a live folder is shared `read-write`, from `read-only` or `read-write` (formerly `ro` and `rw`).
pub fn writable(access: &str) -> Option<bool> {
    match access {
        "read-only" | "ro" => Some(false),
        "read-write" | "rw" => Some(true),
        _ => None,
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default, rename_all = "camelCase")]
struct Runtime {
    command: Option<Vec<String>>,
    user: Option<String>,
    workdir: Option<String>,
    /// Display name of the interactive agent that `command` launches.
    agent: Option<String>,
    /// Profiles only: whether agents may use sandboxes with live host mounts.
    live_mounts: Option<crate::LiveMounts>,
    /// Profiles only: whether a paired agent may start disposable jobs from this profile.
    disposable_jobs: Option<bool>,
    /// Profiles only: whether this profile's sandboxes may be handed to an outside agent.
    tools_inside: Option<bool>,
}

impl Runtime {
    fn apply(self, config: &mut Config) -> Result<()> {
        if let Some(command) = self.command {
            validate_command(&command)?;
            config.command = command;
        }
        if let Some(user) = self.user {
            ensure!(
                matches!(user.as_str(), "user" | "root"),
                "runtime.user must be user or root"
            );
            config.user = Some(user);
        }
        if let Some(dir) = self.workdir {
            ensure!(
                dir.starts_with('/') && !dir.contains('\0'),
                "use an absolute Linux workdir"
            );
            config.workdir = Some(dir);
        }
        if let Some(agent) = self.agent {
            let agent = agent.trim();
            ensure!(
                !agent.is_empty()
                    && agent.chars().count() <= 64
                    && !agent.contains(char::is_control),
                "runtime.agent must be a name of 1-64 printable characters"
            );
            config.agent = Some(agent.into());
        }
        if let Some(level) = self.live_mounts {
            config.live_mounts = level;
        }
        if let Some(on) = self.disposable_jobs {
            config.disposable_jobs_off = !on;
        }
        if let Some(on) = self.tools_inside {
            config.tools_inside_off = !on;
        }
        ensure!(
            config.agent.is_none() || !config.command.is_empty(),
            "runtime.agent needs runtime.command to launch the agent"
        );
        Ok(())
    }
}

fn validate_command(command: &[String]) -> Result<()> {
    ensure!(
        command.first().is_some_and(|c| !c.is_empty()) && command.iter().all(|s| !s.contains('\0')),
        "expected a non-empty command argument list"
    );
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Build {
    packages: Vec<String>,
    npm: Vec<String>,
    commands: Vec<Vec<String>>,
    #[serde(deserialize_with = "network")]
    network: Option<serde_yaml::Value>,
    environment: BTreeMap<String, String>,
}

impl Build {
    fn commands(self) -> Result<Vec<Vec<String>>> {
        let mut result = Vec::new();
        for (prefix, packages) in [
            (&["/sbin/apk", "add", "--no-cache"][..], self.packages),
            (
                &["npm", "install", "--global", "--no-audit", "--no-fund"][..],
                self.npm,
            ),
        ] {
            if !packages.is_empty() {
                ensure!(
                    packages.iter().all(|s| !s.is_empty()
                        && !s.starts_with('-')
                        && !s.contains(char::is_whitespace)),
                    "invalid package name; use commands for advanced installs"
                );
                let mut args = prefix.iter().map(|s| s.to_string()).collect::<Vec<_>>();
                args.extend(packages);
                result.push(args);
            }
        }
        result.extend(self.commands);
        for command in &result {
            validate_command(command)?;
        }
        Ok(result)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Recipe {
    version: u32,
    kind: String,
    name: String,
    extends: Option<String>,
    description: Option<String>,
    #[serde(default)]
    resources: Resources,
    #[serde(default)]
    build: Build,
    #[serde(default)]
    runtime: Runtime,
    #[serde(default)]
    mcp_servers: BTreeMap<String, crate::McpServer>,
    #[serde(default)]
    environment: BTreeMap<String, String>,
    #[serde(default)]
    required_https: Vec<String>,
    #[serde(default, deserialize_with = "network")]
    network: Option<serde_yaml::Value>,
    #[serde(default)]
    lockdown: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workspace {
    source: PathBuf,
    mode: String,
    target: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Port {
    host: u16,
    guest: u16,
    protocol: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Lifecycle {
    idle: Option<Idle>,
    stop_after: Option<String>,
}

/// `idle: {pause: 30m, stop: 2h}`, or the older `idle: {after: 30m, action: pause}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Idle {
    pause: Option<String>,
    stop: Option<String>,
    after: Option<String>,
    action: Option<String>,
}

impl Lifecycle {
    /// The pause and stop timers in seconds.
    fn timers(&self) -> Result<(Option<u64>, Option<u64>)> {
        let (mut pause, mut stop) = (None, None);
        if let Some(idle) = &self.idle {
            ensure!(
                idle.after.is_some() == idle.action.is_some(),
                "idle.after and idle.action go together; or write idle.pause and idle.stop"
            );
            if let (Some(after), Some(action)) = (&idle.after, &idle.action) {
                ensure!(
                    idle.pause.is_none() && idle.stop.is_none(),
                    "write idle.pause and idle.stop, or idle.after and idle.action, not both"
                );
                let duration = seconds(after)?;
                match action.as_str() {
                    "pause" => pause = Some(duration),
                    "stop" if self.stop_after.is_none() => stop = Some(duration),
                    _ => bail!("use idle.action: pause or stop (only one stop timer)"),
                }
            }
            if let Some(text) = &idle.pause {
                pause = Some(seconds(text)?);
            }
            if let Some(text) = &idle.stop {
                ensure!(self.stop_after.is_none(), "only one stop timer");
                stop = Some(seconds(text)?);
            }
        }
        if let Some(duration) = &self.stop_after {
            stop = Some(seconds(duration)?);
        }
        Ok((pause, stop))
    }
}

pub fn seconds(text: &str) -> Result<u64> {
    let scale = match text.as_bytes().last() {
        Some(b's') => 1,
        Some(b'm') => 60,
        Some(b'h') => 3600,
        Some(b'd') => 86400,
        _ => bail!("use a duration like 30s, 15m or 2h"),
    };
    text[..text.len() - 1]
        .parse::<u64>()?
        .checked_mul(scale)
        .filter(|n| *n > 0)
        .context("invalid duration")
}

/// `idle: {pause: 15m, stop: 2h}`: how long the sandbox may go unused before it is paused or stopped.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct IdleTimers {
    pause: Option<String>,
    stop: Option<String>,
}

fn duration(text: &Option<String>, at: &str) -> Result<Option<u64>> {
    text.as_deref()
        .map(|t| seconds(t).with_context(|| format!("{at}: {t:?}")))
        .transpose()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Project {
    version: u32,
    kind: String,
    name: String,
    profile: String,
    #[serde(default)]
    resources: Resources,
    #[serde(default)]
    runtime: Runtime,
    #[serde(default)]
    environment: BTreeMap<String, String>,
    workspace: Option<Workspace>,
    #[serde(default)]
    mounts: Vec<Workspace>,
    #[serde(default, deserialize_with = "network")]
    network: Option<serde_yaml::Value>,
    #[serde(default)]
    lockdown: bool,
    #[serde(default)]
    publish: Vec<Port>,
    #[serde(
        default,
        rename = "publishAuth",
        deserialize_with = "crate::ports::auth_map"
    )]
    publish_auth: BTreeMap<u16, String>,
    idle: Option<IdleTimers>,
    /// The older spelling of `idle`.
    lifecycle: Option<Lifecycle>,
}

impl Project {
    /// The pause and stop timers in seconds, from `idle:` or the older `lifecycle:`.
    fn timers(&self) -> Result<(Option<u64>, Option<u64>)> {
        match (&self.idle, &self.lifecycle) {
            (Some(_), Some(_)) => {
                bail!("write idle: {{pause, stop}} alone; lifecycle: is its older spelling")
            }
            (Some(idle), None) => Ok((
                duration(&idle.pause, "idle.pause")?,
                duration(&idle.stop, "idle.stop")?,
            )),
            (None, Some(lifecycle)) => lifecycle.timers(),
            (None, None) => Ok((None, None)),
        }
    }
    fn workspace(&self) -> Result<()> {
        if let Some(workspace) = &self.workspace {
            ensure!(
                workspace.target.as_deref().is_none_or(|t| t == "/workspace"),
                "workspace target must be /workspace"
            );
            ensure!(
                matches!(workspace.mode.as_str(), "copy" | "clone")
                    || writable(&workspace.mode).is_some(),
                "workspace mode must be copy, clone, read-only or read-write"
            );
        }
        for mount in &self.mounts {
            ensure!(
                writable(&mount.mode).is_some(),
                "mount mode must be read-only or read-write"
            );
        }
        Ok(())
    }
}

fn network<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<serde_yaml::Value>, D::Error> {
    // Explicit null must not accidentally inherit a more permissive parent.
    let mapping = serde_yaml::Mapping::deserialize(input)?;
    Ok(Some(serde_yaml::Value::Mapping(mapping)))
}

#[derive(Debug, Serialize)]
pub struct ProjectPlan {
    pub name: String,
    pub config: Config,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BuildPlan {
    pub name: String,
    pub parent: String,
    pub description: Option<String>,
    pub source: PathBuf,
    pub config: Config,
    pub builder: Config,
    pub commands: Vec<Vec<String>>,
    pub runtime_sha256: String,
}

#[derive(Serialize, Deserialize)]
struct Registered {
    plan: BuildPlan,
    image: Option<String>,
}

fn builtin(name: &str) -> Option<Profile> {
    [Profile::Base, Profile::Dev, Profile::Docker]
        .into_iter()
        .find(|p| p.name() == name)
}

/// A profile to edit: the usual options are there as comments, and the file validates with or without them.
pub fn profile_example(name: &str, parent: &str) -> Result<String> {
    store::valid(name)?;
    store::valid(parent)?;
    ensure!(
        builtin(name).is_none() && name != parent,
        "choose a new profile name"
    );
    let schema = cdsbx_spec::schema::schema_url("profile");
    Ok(format!(
        "# yaml-language-server: $schema={schema}\n\
# A cdsbx profile: an image to build once and start sandboxes from. Remove the `# ` before an option to use it.\n\
# Check it with `cdsbx validate FILE`, review it with `cdsbx profile plan FILE`, build it with `cdsbx profile build FILE`.\n\
version: 1\n\
kind: Profile\n\
name: {name}\n\
extends: {parent}\n\
# description: What this profile is for\n\
# resources: {{cpus: 2, memory: 4GiB, disk: 16GiB}}\n\
# build:\n\
#   packages: [git, curl]\n\
#   npm: ['@scope/tool']\n\
#   commands: [[/bin/sh, -ec, 'echo built > /etc/motd']]\n\
#   network:\n\
#     mode: allowlist\n\
#     domains: [dl-cdn.alpinelinux.org, registry.npmjs.org]\n\
runtime:\n\
\x20 command: [/bin/sh, -i]\n\
\x20 # agent: My agent\n\
\x20 # user: user\n\
\x20 # workdir: /workspace\n\
\x20 # liveMounts: read-only\n\
# environment: {{EXAMPLE: value}}\n\
# requiredHttps: [api.example.org]\n\
# network:\n\
#   mode: rules\n\
#   rules:\n\
#     - allow: https://api.example.org\n\
# mcpServers:\n\
#   files: {{command: mcp-server-filesystem, args: [/workspace]}}\n\
# lockdown: true\n"
    ))
}

fn read_yaml<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "YAML exceeds 1 MiB");
    serde_yaml::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
}

pub(crate) fn network_block(mut value: serde_yaml::Value) -> Result<serde_yaml::Value> {
    if value.get("network").is_some() {
        ensure!(
            value.as_mapping().is_some_and(|m| m.len() == 1
                || (m.len() == 2 && value.get("version").and_then(|v| v.as_u64()) == Some(1))),
            "expected `network:` alone, or with version: 1"
        );
        return Ok(std::mem::take(&mut value["network"]));
    }
    Ok(value)
}

pub fn read_policy(path: &Path) -> Result<Policy> {
    Policy::from_yaml(network_block(read_yaml(path)?)?)
}

/// What a `kind: Sandbox` or `kind: Profile` file says, as far as it can be checked without a runtime pack.
pub(crate) fn check_offline(kind: &str, value: serde_yaml::Value) -> Result<()> {
    let mut config = Config::default();
    match kind {
        "Sandbox" => {
            let project: Project = serde_yaml::from_value(value)?;
            ensure!(project.version == 1, "expected version: 1");
            store::valid(&project.name)?;
            store::valid(&project.profile)?;
            ensure!(
                project.runtime.live_mounts.is_none(),
                "runtime.liveMounts can only be set in a profile"
            );
            ensure!(
                project.runtime.disposable_jobs.is_none() && project.runtime.tools_inside.is_none(),
                "runtime.disposableJobs and runtime.toolsInside can only be set in a profile"
            );
            (config.idle_pause_secs, config.idle_stop_secs) = project.timers()?;
            project.workspace()?;
            config.resources.overlay(project.resources);
            project.runtime.apply(&mut config)?;
            for mount in &project.mounts {
                ensure!(mount.target.is_some(), "missing mount target");
            }
            for port in &project.publish {
                ensure!(
                    port.protocol.as_deref().is_none_or(|p| p == "tcp"),
                    "only TCP can be published"
                );
                config.publish.push(PublishedPort {
                    host: port.host,
                    guest: port.guest,
                });
            }
            for (host, alias) in project.publish_auth {
                config.add_publish_auth(host, alias)?;
            }
            config.check_grants()
        }
        "Profile" => {
            let recipe: Recipe = serde_yaml::from_value(value)?;
            ensure!(recipe.version == 1, "expected version: 1");
            store::valid(&recipe.name)?;
            if let Some(parent) = &recipe.extends {
                store::valid(parent)?;
                ensure!(*parent != recipe.name, "a profile cannot extend itself");
            }
            config.resources.overlay(recipe.resources);
            recipe.runtime.apply(&mut config)?;
            for (name, server) in recipe.mcp_servers {
                server.validate(&name)?;
            }
            recipe.build.commands()?;
            config.check_grants()
        }
        other => bail!("kind must be Sandbox or Profile, not {other}"),
    }
}

fn persist(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("invalid output path")?)?;
    file.write_all(&serde_json::to_vec_pretty(value)?)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

pub fn plan_id(plan: &impl Serialize) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(plan)?)))
}

impl Host {
    pub fn ssh_config(&self, name: &str, guest_port: u16, user: &str) -> Result<String> {
        store::valid(name)?;
        ensure!(
            !user.is_empty()
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
            "invalid SSH username"
        );
        let binding = self
            .ports(name)?
            .into_iter()
            .find(|p| p.guest == guest_port)
            .context("publish the guest SSH port explicitly before requesting SSH configuration")?;
        Ok(format!("Host {name}.cdsbx\n    HostName 127.0.0.1\n    HostKeyAlias {name}.cdsbx\n    Port {}\n    User {user}\n    ForwardAgent no\n    ForwardX11 no\n",binding.host))
    }
    pub fn storage_usage(&self) -> Result<BTreeMap<String, u64>> {
        fn bytes(path: &Path) -> Result<u64> {
            let meta = path.symlink_metadata()?;
            if meta.file_type().is_symlink() {
                return Ok(0);
            }
            if !meta.is_dir() {
                return Ok(meta.len());
            }
            let mut total = 0;
            for entry in fs::read_dir(path)? {
                total += bytes(&entry?.path())?;
            }
            Ok(total)
        }
        let mut usage = BTreeMap::new();
        for entry in fs::read_dir(&self.root)? {
            let item = entry?;
            if item.file_type()?.is_dir() {
                usage.insert(
                    item.file_name().to_string_lossy().into_owned(),
                    bytes(&item.path())?,
                );
            }
        }
        Ok(usage)
    }
    pub fn prune_images(
        &self,
        older_than: Option<&str>,
        dry_run: bool,
        only: Option<&str>,
    ) -> Result<Vec<String>> {
        let _lock = self.lock("profiles")?;
        let age = older_than.map(seconds).transpose()?.unwrap_or(0);
        let mut used = BTreeSet::new();
        for name in self.profile_names()? {
            used.extend(self.profile(&name)?.image);
        }
        for info in self.list()? {
            used.extend(info.config.image);
        }
        let mut unused = Vec::new();
        for id in self.list_images()? {
            if only.is_some_and(|target| target != id) || used.contains(&id) {
                continue;
            }
            if age != 0 && self.image_modified(&id)?.elapsed()?.as_secs() < age {
                continue;
            }
            if !dry_run {
                self.remove_image(&id)?;
            }
            unused.push(id);
        }
        ensure!(
            only.is_none() || !unused.is_empty(),
            "image not found or still referenced"
        );
        Ok(unused)
    }
    pub fn project_name(&self, path: &Path) -> Result<String> {
        let path = path.canonicalize()?;
        let project: Project = read_yaml(&path)?;
        ensure!(
            project.kind == "Sandbox"
                && project.version == 1
                && self.inspect(&project.name)?.config.project.as_ref() == Some(&path),
            "not the owner of this sandbox"
        );
        Ok(project.name)
    }
    fn profile_file(&self, name: &str) -> Result<PathBuf> {
        store::valid(name)?;
        ensure!(
            builtin(name).is_none(),
            "built-in profiles cannot be replaced or removed"
        );
        Ok(self
            .root
            .join("profiles")
            .join(format!("profile-{name}.json")))
    }
    fn registered(&self, name: &str) -> Result<Registered> {
        let bytes = fs::read(self.profile_file(name)?)
            .with_context(|| format!("reading local profile {name}; build it first"))?;
        Ok(serde_json::from_slice(&bytes)?)
    }
    pub fn registered_plan(&self, name: &str) -> Result<BuildPlan> {
        Ok(self.registered(name)?.plan)
    }
    pub fn profile_lock(&self, name: &str) -> Result<String> {
        let record = self.registered(name)?;
        let lock = serde_json::json!({
            "version": 1, "kind": "ProfileLock", "name": record.plan.name,
            "parent": record.plan.parent, "base": record.plan.config.profile,
            "runtimeSha256": record.plan.runtime_sha256, "parentImage": record.plan.builder.image,
            "image": record.image, "planSha256": plan_id(&record.plan)?,
            "commands": record.plan.commands,
        });
        Ok(serde_yaml::to_string(&lock)?)
    }
    pub fn profile(&self, name: &str) -> Result<Config> {
        if let Some(profile) = builtin(name) {
            return Ok(Config {
                profile,
                ..Config::default()
            });
        }
        if !self.profile_file(name)?.try_exists()? {
            let names = self.profile_names()?;
            let mut message = format!("profile `{name}` is not installed; available: {}", names.join(", "));
            if let Some(near) = cdsbx_spec::closest(name, names.iter().map(String::as_str)) {
                message.push_str(&format!(". Did you mean `{near}`?"));
            }
            bail!("{message}. Build a profile with `cdsbx profile build FILE`");
        }
        let record = self.registered(name)?;
        let mut config = record.plan.config;
        config.image = record.image;
        config.check_grants()?;
        Ok(config)
    }
    pub fn profile_names(&self) -> Result<Vec<String>> {
        let mut names = vec!["base".into(), "dev".into(), "docker".into()];
        for entry in fs::read_dir(self.root.join("profiles"))? {
            let file = entry?.file_name();
            if let Some(name) = file
                .to_str()
                .and_then(|s| s.strip_prefix("profile-"))
                .and_then(|s| s.strip_suffix(".json"))
            {
                store::valid(name)?;
                names.push(name.to_owned());
            }
        }
        names[3..].sort();
        Ok(names)
    }
    pub fn remove_profile(&self, name: &str) -> Result<()> {
        let _lock = self.lock("profiles")?;
        fs::remove_file(self.profile_file(name)?)?;
        Ok(())
    }
    pub fn plan_profile(
        &self,
        path: &Path,
        parent: Option<String>,
        name: Option<String>,
    ) -> Result<BuildPlan> {
        let source = path.canonicalize()?;
        let mut recipe: Recipe = read_yaml(&source)?;
        ensure!(
            recipe.version == 1 && recipe.kind == "Profile",
            "expected version: 1 and kind: Profile"
        );
        let name = name.unwrap_or(recipe.name);
        self.profile_file(&name)?;
        let parent = parent
            .or(recipe.extends)
            .context("choose a parent with extends or --extends")?;
        ensure!(parent != name, "a profile cannot extend itself");
        let mut config = self.profile(&parent)?;
        config.profile_name = Some(name.clone());
        config.resources.overlay(recipe.resources);
        config.env.extend(recipe.environment);
        recipe.runtime.apply(&mut config)?;
        ensure!(
            recipe.mcp_servers.is_empty() || !config.tools_inside_off,
            "mcpServers need Tools inside; remove them or runtime.toolsInside: false"
        );
        for (name, server) in recipe.mcp_servers {
            server.validate(&name)?;
            config.mcp_servers.insert(name, server);
        }
        ensure!(
            config.mcp_servers.len() <= crate::MAX_MCP_SERVERS,
            "at most {} MCP servers",
            crate::MAX_MCP_SERVERS
        );
        config.lockdown |= recipe.lockdown;
        ensure!(
            !config.lockdown || config.live_mounts == crate::LiveMounts::Deny,
            "lockdown forbids live mounts; set runtime.liveMounts: deny"
        );
        config.required_https.extend(recipe.required_https);
        for host in &mut config.required_https {
            host.make_ascii_lowercase();
        }
        config.required_https.sort();
        config.required_https.dedup();
        if let Some(network) = recipe.network {
            config.restrict_network(Policy::from_yaml(network)?)?;
        } else if !config.required_https.is_empty() && !config.lockdown {
            match &mut config.network {
                Policy::None => config.network = Policy::Allowlist(config.required_https.clone()),
                Policy::Allowlist(domains) => {
                    domains.extend(config.required_https.clone());
                    domains.sort();
                    domains.dedup();
                }
                _ => {}
            }
        }
        self.validate(&mut config)?;
        let mut builder = Config {
            profile: config.profile,
            lockdown: config.lockdown,
            resources: config.resources.clone(),
            image: config.image.clone(),
            network: recipe
                .build
                .network
                .take()
                .map(Policy::from_yaml)
                .transpose()?
                .unwrap_or_default(),
            env: std::mem::take(&mut recipe.build.environment),
            ..Config::default()
        };
        builder.network.check_build()?;
        self.validate(&mut builder)?;
        let runtime_sha256 = format!(
            "{:x}",
            Sha256::digest(fs::read(self.pack.join("runtime.json")).with_context(|| self.missing_pack())?)
        );
        Ok(BuildPlan {
            source,
            name,
            parent,
            config,
            builder,
            runtime_sha256,
            commands: recipe.build.commands()?,
            description: recipe.description,
        })
    }
    pub fn plan_update(&self, name: &str) -> Result<BuildPlan> {
        let old = self.registered(name)?.plan;
        self.plan_profile(&old.source, Some(old.parent), Some(name.into()))
    }
    pub fn build_profile(&self, plan: BuildPlan, refresh: bool) -> Result<Config> {
        self.install_profile(plan, refresh, None)
    }
    pub fn install_profile(
        &self,
        plan: BuildPlan,
        refresh: bool,
        expected: Option<Option<&str>>,
    ) -> Result<Config> {
        let _lock = self.lock("profiles")?;
        let path = self.profile_file(&plan.name)?;
        if let Some(expected) = expected {
            let current = if path.try_exists()? {
                Some(plan_id(&self.registered(&plan.name)?.plan)?)
            } else {
                None
            };
            ensure!(
                current.as_deref() == expected,
                "profile changed; refresh and review again"
            );
        }
        if !refresh && path.try_exists()? {
            let previous = self.registered(&plan.name)?;
            if plan_id(&previous.plan)? == plan_id(&plan)? {
                return self.profile(&plan.name);
            }
        }
        plan.config.check_grants()?;
        let image = if plan.commands.is_empty() {
            plan.config.image.clone()
        } else {
            Some(self.build_image(&plan.builder, &plan.commands)?)
        };
        let mut result = plan.config.clone();
        result.image = image.clone();
        persist(&path, &Registered { plan, image })?;
        Ok(result)
    }
    pub fn plan(&self, path: &Path) -> Result<ProjectPlan> {
        let path = path.canonicalize()?;
        let base = store::local_dir(path.parent().context("invalid project file")?)?;
        let project: Project = read_yaml(&path)?;
        ensure!(
            project.version == 1 && project.kind == "Sandbox",
            "expected version: 1 and kind: Sandbox"
        );
        store::valid(&project.name)?;
        ensure!(
            project.runtime.live_mounts.is_none(),
            "runtime.liveMounts can only be set in a profile"
        );
        ensure!(
            project.runtime.disposable_jobs.is_none() && project.runtime.tools_inside.is_none(),
            "runtime.disposableJobs and runtime.toolsInside can only be set in a profile"
        );
        let (pause, stop) = project.timers()?;
        project.workspace()?;
        let mut config = self.profile(&project.profile)?;
        config.project = Some(path);
        config.resources.overlay(project.resources);
        config.env.extend(project.environment);
        project.runtime.apply(&mut config)?;
        config.lockdown |= project.lockdown;
        if let Some(network) = project.network {
            config.restrict_network(Policy::from_yaml(network)?)?;
        }
        if let Some(workspace) = project.workspace {
            config.workspace_mode(base.join(workspace.source), &workspace.mode)?;
        }
        for mount in project.mounts {
            config.mounts.push(Mount {
                host: base.join(mount.source),
                guest: mount.target.context("missing mount target")?,
                writable: writable(&mount.mode) == Some(true),
            });
        }
        for port in project.publish {
            ensure!(
                port.protocol.as_deref().is_none_or(|p| p == "tcp"),
                "only TCP can be published"
            );
            config.publish.push(PublishedPort {
                host: port.host,
                guest: port.guest,
            });
        }
        for (host, alias) in project.publish_auth {
            config.add_publish_auth(host, alias)?;
        }
        config.idle_pause_secs = pause.or(config.idle_pause_secs);
        config.idle_stop_secs = stop.or(config.idle_stop_secs);
        self.validate(&mut config)?;
        Ok(ProjectPlan {
            name: project.name,
            config,
        })
    }
    pub fn approved(&self, plan: &ProjectPlan) -> Result<bool> {
        Ok(self
            .root
            .join("approvals")
            .join(plan_id(plan)?)
            .try_exists()?)
    }
    pub fn approve(&self, plan: &ProjectPlan) -> Result<()> {
        let _lock = self.lock("approvals")?;
        persist(
            &self.root.join("approvals").join(plan_id(plan)?),
            &plan.config.project,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cdsbx_spec::schema::{Field, Node, PROFILE, SANDBOX};
    use serde::de::{self, Visitor};
    use std::fmt;

    /// The serde field names of the first struct a type asks for, carried out as the error.
    #[derive(Debug)]
    struct Names(&'static [&'static str]);
    impl fmt::Display for Names {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{:?}", self.0)
        }
    }
    impl std::error::Error for Names {}
    impl de::Error for Names {
        fn custom<T: fmt::Display>(_: T) -> Self {
            Names(&[])
        }
    }

    struct Probe;
    impl<'de> de::Deserializer<'de> for Probe {
        type Error = Names;
        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Names> {
            Err(Names(&[]))
        }
        fn deserialize_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Names> {
            Err(Names(fields))
        }
        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
            unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
        }
    }

    fn serde_keys<T: DeserializeOwned>() -> BTreeSet<&'static str> {
        match T::deserialize(Probe) {
            Err(Names(fields)) => fields.iter().copied().collect(),
            Ok(_) => unreachable!("the probe has no data"),
        }
    }

    /// The keys the schema lists at `path`, such as `["lifecycle", "idle"]`.
    fn schema_keys(mut fields: &'static [Field], path: &[&str]) -> BTreeSet<&'static str> {
        for key in path {
            let field = fields.iter().find(|f| f.name == *key).unwrap_or_else(|| panic!("no {key}"));
            fields = match field.node {
                Node::Map(inner) | Node::List(&Node::Map(inner)) | Node::Dict(&Node::Map(inner)) => inner,
                _ => panic!("{key} is not a mapping"),
            };
        }
        fields.iter().map(|f| f.name).collect()
    }

    /// The schema that `cdsbx validate` and `cdsbx schema` use is written as tables; every table lists exactly the
    /// keys the Rust type behind it reads, so the two cannot drift apart.
    #[test]
    fn the_schema_lists_exactly_the_keys_the_rust_types_read() {
        let cases = [
            (schema_keys(SANDBOX, &[]), serde_keys::<Project>(), "Sandbox"),
            (schema_keys(PROFILE, &[]), serde_keys::<Recipe>(), "Profile"),
            (schema_keys(SANDBOX, &["resources"]), serde_keys::<Resources>(), "resources"),
            (schema_keys(SANDBOX, &["runtime"]), serde_keys::<Runtime>(), "runtime"),
            (schema_keys(SANDBOX, &["workspace"]), serde_keys::<Workspace>(), "workspace"),
            (schema_keys(SANDBOX, &["mounts"]), serde_keys::<Workspace>(), "mounts"),
            (schema_keys(SANDBOX, &["publish"]), serde_keys::<Port>(), "publish"),
            (schema_keys(SANDBOX, &["idle"]), serde_keys::<IdleTimers>(), "idle"),
            (schema_keys(SANDBOX, &["lifecycle"]), serde_keys::<Lifecycle>(), "lifecycle"),
            (schema_keys(SANDBOX, &["lifecycle", "idle"]), serde_keys::<Idle>(), "lifecycle.idle"),
            (schema_keys(PROFILE, &["build"]), serde_keys::<Build>(), "build"),
            (schema_keys(PROFILE, &["mcpServers"]), serde_keys::<crate::McpServer>(), "mcpServers"),
        ];
        for (schema, rust, at) in cases {
            assert_eq!(schema, rust, "{at}");
        }
    }
}
