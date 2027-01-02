//! Profile options as the visual editor sees them. The YAML text stays the source of truth:
//! parsing keeps the whole mapping, and writing only replaces the keys this model manages.

use cd_models::sandbox::{valid_server_name, LiveMounts, McpServerSpec};
use cdsbx_spec::paths::{self, MAX_PATHS};
use policy::{Hint, Policy, Rule};
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;

pub mod options;
pub mod policy;

/// Keys that the profile form sets; the backend rejects them in the options.
pub const FORM_KEYS: [&str; 5] = ["version", "kind", "name", "extends", "resources"];
const KEYS: [&str; 8] =
    ["description", "runtime", "network", "requiredHttps", "lockdown", "build", "environment", "mcpServers"];
const RUNTIME_KEYS: [&str; 8] = ["command", "agent", "user", "workdir", "liveMounts", "liveMountPaths", "disposableJobs", "toolsInside"];
const BUILD_KEYS: [&str; 6] = ["packages", "npm", "pypi", "commands", "network", "environment"];
const SERVER_KEYS: [&str; 5] = ["description", "command", "args", "env", "cwd"];
pub const MAX_SERVERS: usize = 16;
/// The backend's error for MCP servers in a profile with ③ Tools inside turned off.
pub const TOOLS_OFF_SERVERS: &str = "mcpServers need Tools inside; remove them or runtime.toolsInside: false";

/// A network block that the visual editor can show; anything else stays as written.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Net {
    /// The key is omitted.
    #[default]
    Inherit,
    Offline,
    Allowlist,
    Denylist,
    /// Every public destination: a firewall that allows by default, with DNS. Only for the build
    /// network; private networks stay blocked.
    Open,
    /// A policy with rules, kept in [`Recipe::policy`]; only for the runtime network.
    Policy(policy::Mode),
    /// Another mode, or a policy the editor cannot keep losslessly. The text is the mode.
    Advanced(String),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Server {
    pub name: String,
    pub description: String,
    pub command: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: String,
    /// The name in the parsed YAML, to keep keys that this model does not manage.
    pub original: Option<String>,
}

impl Server {
    pub fn spec(&self) -> McpServerSpec {
        McpServerSpec {
            name: self.name.trim().into(),
            description: self.description.trim().into(),
            command: self.command.trim().into(),
            args: self.args.clone(),
            env: self.env.iter().filter(|(k, _)| !k.trim().is_empty()).map(|(k, v)| (k.trim().into(), v.clone())).collect(),
            cwd: Some(self.cwd.trim()).filter(|c| !c.is_empty()).map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Recipe {
    pub description: String,
    pub command: Vec<String>,
    /// Whether `runtime.agent` is set; the name may still be empty while typing.
    pub interactive: bool,
    pub agent: String,
    /// Empty, `user` or `root`.
    pub user: String,
    pub workdir: String,
    /// `None` keeps the parent's level.
    pub live_mounts: Option<LiveMounts>,
    /// `runtime.liveMountPaths`: the folders that live mounts must be inside; empty allows any folder, or the parent's.
    pub live_mount_paths: Vec<String>,
    /// `runtime.disposableJobs` for ② Disposable jobs; `None` keeps the parent's setting.
    pub disposable_jobs: Option<bool>,
    /// `runtime.toolsInside` for ③ Tools inside; `None` keeps the parent's setting.
    pub tools_inside: Option<bool>,
    pub network: Net,
    /// The listed names, or for hybrid and brokered the `domains` HTTPS shorthand.
    pub domains: Vec<String>,
    pub policy: Policy,
    pub required_https: Vec<String>,
    pub lockdown: bool,
    pub packages: Vec<String>,
    pub npm: Vec<String>,
    pub pypi: Vec<String>,
    pub build_commands: Vec<Vec<String>>,
    /// `Inherit` is the builder's default: offline.
    pub build_network: Net,
    pub build_domains: Vec<String>,
    pub build_env: Vec<(String, String)>,
    pub environment: Vec<(String, String)>,
    pub servers: Vec<Server>,
    raw: Mapping,
}

fn text(value: Option<&Value>, path: &str) -> Result<String, String> {
    match value {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Number(n)) => Ok(n.to_string()),
        Some(Value::Bool(b)) => Ok(b.to_string()),
        Some(_) => Err(format!("{path} must be text")),
    }
}

fn list(value: Option<&Value>, path: &str) -> Result<Vec<String>, String> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Sequence(items)) => items.iter().map(|item| text(Some(item), path)).collect(),
        Some(_) => Err(format!("{path} must be a list")),
    }
}

fn pairs(value: Option<&Value>, path: &str) -> Result<Vec<(String, String)>, String> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Mapping(map)) => map
            .iter()
            .map(|(k, v)| Ok((text(Some(k), path)?, text(Some(v), &format!("{path}.{}", k.as_str().unwrap_or("?")))?)))
            .collect(),
        Some(_) => Err(format!("{path} must map names to values")),
    }
}

fn mapping<'a>(value: Option<&'a Value>, path: &str) -> Result<Option<&'a Mapping>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Mapping(map)) => Ok(Some(map)),
        Some(_) => Err(format!("{path} must be a mapping")),
    }
}

fn flag(value: Option<&Value>, path: &str) -> Result<Option<bool>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(on)) => Ok(Some(*on)),
        Some(_) => Err(format!("{path} must be true or false")),
    }
}

fn net(value: Option<&Value>) -> (Net, Vec<String>) {
    let Some(value) = value else { return (Net::Inherit, Vec::new()) };
    let Value::Mapping(map) = value else { return (Net::Advanced("custom".into()), Vec::new()) };
    let advanced = || (Net::Advanced(map.get("mode").and_then(Value::as_str).unwrap_or("custom").into()), Vec::new());
    if map.keys().any(|k| !matches!(k.as_str(), Some("mode" | "domains"))) {
        return advanced();
    }
    let domains = match map.get("domains") {
        None => Some(Vec::new()),
        // A single name may be written without the list.
        Some(Value::String(d)) => Some(vec![d.clone()]),
        Some(Value::Sequence(items)) => items.iter().map(|d| d.as_str().map(String::from)).collect(),
        Some(_) => None,
    };
    match (map.get("mode").and_then(Value::as_str), domains) {
        (Some("none"), Some(d)) if d.is_empty() => (Net::Offline, d),
        (Some("allowlist"), Some(d)) => (Net::Allowlist, d),
        (Some("denylist"), Some(d)) => (Net::Denylist, d),
        _ => advanced(),
    }
}

/// The build network, which may also allow every public destination.
fn build_net(value: Option<&Value>) -> (Net, Vec<String>) {
    match value.and_then(Value::as_mapping) {
        Some(map) if *map == open_policy() || *map == retired_open_policy() => (Net::Open, Vec::new()),
        Some(map) if map.get("mode").and_then(Value::as_str) == Some("denylist") => (Net::Advanced("denylist".into()), Vec::new()),
        _ => net(value),
    }
}

/// Every address and protocol, with the gateway resolving names. Private and reserved networks stay blocked.
fn open_policy() -> Mapping {
    let mut rule = Mapping::new();
    rule.insert("allow".into(), "any".into());
    let mut map = Mapping::new();
    map.insert("mode".into(), "rules".into());
    map.insert("dns".into(), "open".into());
    map.insert("rules".into(), Value::Sequence(vec![Value::Mapping(rule)]));
    map
}

/// The same network as older profiles wrote it. It is read as open, and written the current way.
fn retired_open_policy() -> Mapping {
    let mut map = Mapping::new();
    map.insert("mode".into(), "firewall".into());
    map.insert("default".into(), "allow".into());
    map.insert("dns".into(), true.into());
    map
}

/// The runtime network, which may also be a policy with rules.
fn runtime_net(value: Option<&Value>) -> (Net, Vec<String>, Policy) {
    let rules = value.and_then(Value::as_mapping).and_then(|map| {
        let mode = policy::Mode::parse(map.get("mode")?.as_str()?)?;
        let (policy, domains) = Policy::parse(mode, map).ok()?;
        Some((Net::Policy(mode), domains, policy))
    });
    rules.unwrap_or_else(|| {
        let (net, domains) = net(value);
        (net, domains, Policy::default())
    })
}

fn net_value(net: &Net, domains: &[String], rules: &Policy) -> Option<Value> {
    let mode = match net {
        Net::Offline => "none",
        Net::Allowlist => "allowlist",
        Net::Denylist => "denylist",
        Net::Open => return Some(Value::Mapping(open_policy())),
        Net::Policy(mode) => return Some(rules.to_value(*mode, domains)),
        Net::Inherit | Net::Advanced(_) => return None,
    };
    let mut map = Mapping::new();
    map.insert("mode".into(), mode.into());
    if mode != "none" {
        map.insert("domains".into(), seq(domains)?);
    }
    Some(Value::Mapping(map))
}

fn some_text(text: &str) -> Option<Value> {
    Some(text.trim()).filter(|t| !t.is_empty()).map(Into::into)
}

fn seq(items: &[String]) -> Option<Value> {
    let items: Vec<Value> = items.iter().filter_map(|i| some_text(i)).collect();
    (!items.is_empty()).then_some(Value::Sequence(items))
}

fn env_value(rows: &[(String, String)]) -> Option<Value> {
    let mut map = Mapping::new();
    for (key, value) in rows {
        if let Some(key) = some_text(key) {
            map.insert(key, value.clone().into());
        }
    }
    (!map.is_empty()).then_some(Value::Mapping(map))
}

fn put(map: &mut Mapping, key: &str, value: Option<Value>) {
    match value {
        Some(value) => {
            map.insert(key.into(), value);
        }
        None => {
            map.shift_remove(key);
        }
    }
}

fn child(map: &Mapping, key: &str) -> Mapping {
    map.get(key).and_then(Value::as_mapping).cloned().unwrap_or_default()
}

fn filled(map: Mapping) -> Option<Value> {
    (!map.is_empty()).then_some(Value::Mapping(map))
}

fn extra_keys(found: &mut Vec<String>, path: &str, value: &Value, known: &[&str]) {
    for key in value.as_mapping().into_iter().flat_map(Mapping::keys) {
        let key = key.as_str().map_or_else(|| format!("{key:?}"), String::from);
        if !known.contains(&key.as_str()) {
            found.push(format!("{path}.{key}"));
        }
    }
}

impl Recipe {
    /// Reads profile options. Fails on invalid YAML or a managed key with the wrong type.
    pub fn parse(source: &str) -> Result<Self, String> {
        let raw = match serde_yaml::from_str::<Value>(source).map_err(|e| e.to_string())? {
            Value::Null => Mapping::new(),
            Value::Mapping(map) => map,
            _ => return Err("Write the profile options as YAML keys and values".into()),
        };
        let mut r = Recipe { description: text(raw.get("description"), "description")?, ..Recipe::default() };
        if let Some(runtime) = mapping(raw.get("runtime"), "runtime")? {
            r.command = list(runtime.get("command"), "runtime.command")?;
            r.interactive = runtime.get("agent").is_some_and(|a| !a.is_null());
            r.agent = text(runtime.get("agent"), "runtime.agent")?;
            r.user = text(runtime.get("user"), "runtime.user")?;
            r.workdir = text(runtime.get("workdir"), "runtime.workdir")?;
            r.live_mounts = match runtime.get("liveMounts") {
                None | Some(Value::Null) => None,
                Some(level) => Some(match level.as_str() {
                    Some("deny") => LiveMounts::Deny,
                    Some("read-only") => LiveMounts::ReadOnly,
                    Some("read-write") => LiveMounts::ReadWrite,
                    _ => return Err("runtime.liveMounts must be deny, read-only or read-write".into()),
                }),
            };
            r.live_mount_paths = list(runtime.get("liveMountPaths"), "runtime.liveMountPaths")?;
            r.disposable_jobs = flag(runtime.get("disposableJobs"), "runtime.disposableJobs")?;
            r.tools_inside = flag(runtime.get("toolsInside"), "runtime.toolsInside")?;
        }
        (r.network, r.domains, r.policy) = runtime_net(raw.get("network"));
        r.required_https = list(raw.get("requiredHttps"), "requiredHttps")?;
        r.lockdown = flag(raw.get("lockdown"), "lockdown")?.unwrap_or(false);
        if let Some(build) = mapping(raw.get("build"), "build")? {
            r.packages = list(build.get("packages"), "build.packages")?;
            r.npm = list(build.get("npm"), "build.npm")?;
            r.pypi = list(build.get("pypi"), "build.pypi")?;
            if let Some(commands) = build.get("commands") {
                let rows = commands.as_sequence().ok_or("build.commands must be a list of argument lists")?;
                for (i, row) in rows.iter().enumerate() {
                    let path = format!("build.commands[{i}]");
                    if !row.is_sequence() {
                        return Err(format!("{path} must be an argument list"));
                    }
                    r.build_commands.push(list(Some(row), &path)?);
                }
            }
            if build.get("network").is_some_and(|block| !block.is_mapping()) {
                return Err("build.network must be a mapping".into());
            }
            (r.build_network, r.build_domains) = build_net(build.get("network"));
            r.build_env = pairs(build.get("environment"), "build.environment")?;
        }
        r.environment = pairs(raw.get("environment"), "environment")?;
        for (name, spec) in mapping(raw.get("mcpServers"), "mcpServers")?.into_iter().flatten() {
            let name = text(Some(name), "mcpServers")?;
            let path = format!("mcpServers.{name}");
            let spec = mapping(Some(spec), &path)?.cloned().unwrap_or_default();
            r.servers.push(Server {
                description: text(spec.get("description"), &format!("{path}.description"))?,
                command: text(spec.get("command"), &format!("{path}.command"))?,
                args: list(spec.get("args"), &format!("{path}.args"))?,
                env: pairs(spec.get("env"), &format!("{path}.env"))?,
                cwd: text(spec.get("cwd"), &format!("{path}.cwd"))?,
                original: Some(name.clone()),
                name,
            });
        }
        r.raw = raw;
        Ok(r)
    }

    /// Seed the scoped editor from the selected preset or the original, unmodelled policy.
    pub fn build_network_yaml(&self) -> String {
        let value = match self.build_network {
            Net::Advanced(_) => self.raw.get("build").and_then(|b| b.get("network")).cloned(),
            _ => net_value(&self.build_network, &self.build_domains, &Policy::default()),
        };
        let Some(Value::Mapping(map)) = value else { return "mode: none".into() };
        let mut out = String::new();
        write_map(&mut out, &map, 0);
        out.trim_end().to_owned()
    }

    pub fn set_custom_build_network(&mut self, value: Value) {
        let mode = value.get("mode").and_then(Value::as_str).unwrap_or("custom");
        self.build_network = Net::Advanced(mode.to_owned());
        let mut build = child(&self.raw, "build");
        build.insert("network".into(), value);
        self.raw.insert("build".into(), Value::Mapping(build));
    }

    /// The options with the managed keys rewritten and every other key kept in place.
    pub fn to_mapping(&self) -> Mapping {
        let mut out = self.raw.clone();
        put(&mut out, "description", some_text(&self.description));
        let mut runtime = child(&self.raw, "runtime");
        put(&mut runtime, "command", seq(&self.command));
        put(&mut runtime, "agent", if self.interactive { some_text(&self.agent) } else { None });
        put(&mut runtime, "user", some_text(&self.user));
        put(&mut runtime, "workdir", some_text(&self.workdir));
        put(&mut runtime, "liveMounts", self.live_mounts.map(|level| live_name(level).into()));
        put(&mut runtime, "liveMountPaths", seq(&self.live_mount_paths));
        put(&mut runtime, "disposableJobs", self.disposable_jobs.map(Value::Bool));
        put(&mut runtime, "toolsInside", self.tools_inside.map(Value::Bool));
        put(&mut out, "runtime", filled(runtime));
        if !matches!(self.network, Net::Advanced(_)) {
            put(&mut out, "network", net_value(&self.network, &self.domains, &self.policy));
        }
        put(&mut out, "requiredHttps", seq(&self.required_https));
        put(&mut out, "lockdown", self.lockdown.then_some(Value::Bool(true)));
        let mut build = child(&self.raw, "build");
        put(&mut build, "packages", seq(&self.packages));
        put(&mut build, "npm", seq(&self.npm));
        put(&mut build, "pypi", seq(&self.pypi));
        // Unlike package names, empty and space-padded command arguments are significant.
        let commands = (!self.build_commands.is_empty()).then(|| {
            Value::Sequence(self.build_commands.iter().map(|args| Value::Sequence(args.iter().cloned().map(Value::from).collect())).collect())
        });
        put(&mut build, "commands", commands);
        if !matches!(self.build_network, Net::Advanced(_)) {
            put(&mut build, "network", net_value(&self.build_network, &self.build_domains, &Policy::default()));
        }
        put(&mut build, "environment", env_value(&self.build_env));
        put(&mut out, "build", filled(build));
        put(&mut out, "environment", env_value(&self.environment));
        let old = child(&self.raw, "mcpServers");
        let mut servers = Mapping::new();
        for server in &self.servers {
            let Some(name) = some_text(&server.name) else { continue };
            let mut spec = server.original.as_deref().map(|o| child(&old, o)).unwrap_or_default();
            put(&mut spec, "description", some_text(&server.description));
            put(&mut spec, "command", some_text(&server.command));
            put(&mut spec, "args", (!server.args.is_empty()).then(|| server.args.iter().cloned().map(Value::from).collect()));
            put(&mut spec, "env", env_value(&server.env));
            put(&mut spec, "cwd", some_text(&server.cwd));
            servers.insert(name, Value::Mapping(spec));
        }
        put(&mut out, "mcpServers", filled(servers));
        out
    }

    pub fn to_yaml(&self) -> String {
        let mut out = String::new();
        write_map(&mut out, &self.to_mapping(), 0);
        out.truncate(out.trim_end().len());
        out
    }

    /// Keys that the visual editor keeps as written, e.g. unmodelled runtime network rules.
    pub fn preserved(&self) -> Vec<String> {
        let mut found = Vec::new();
        for (key, value) in &self.raw {
            let key = key.as_str().map_or_else(|| format!("{key:?}"), String::from);
            match key.as_str() {
                "runtime" => extra_keys(&mut found, "runtime", value, &RUNTIME_KEYS),
                "network" => match &self.network {
                    Net::Advanced(mode) => found.push(format!("network ({mode})")),
                    Net::Policy(mode) => found.extend(self.policy.preserved(*mode)),
                    _ => {}
                },
                "build" => extra_keys(&mut found, "build", value, &BUILD_KEYS),
                "mcpServers" => {
                    for (name, spec) in value.as_mapping().into_iter().flatten() {
                        extra_keys(&mut found, &format!("mcpServers.{}", name.as_str().unwrap_or("?")), spec, &SERVER_KEYS);
                    }
                }
                known if KEYS.contains(&known) => {}
                _ => found.push(key),
            }
        }
        found
    }

    /// The first problem with `runtime.liveMountPaths`. Rows that are blank are left out, as writing drops them.
    pub fn mount_paths_problem(&self) -> Option<String> {
        let folders: Vec<&str> = self.live_mount_paths.iter().map(|f| f.trim()).filter(|f| !f.is_empty()).collect();
        if folders.len() > MAX_PATHS {
            return Some(format!("runtime.liveMountPaths: list at most {MAX_PATHS} folders"));
        }
        if let Some((folder, why)) = folders.iter().find_map(|f| paths::root_problem(f).map(|why| (f, why))) {
            return Some(format!("runtime.liveMountPaths: `{folder}`: {why}"));
        }
        let written_empty = self.raw.get("runtime").and_then(|r| r.get("liveMountPaths")).and_then(Value::as_sequence).is_some_and(Vec::is_empty);
        (written_empty && self.live_mount_paths.is_empty()).then(|| "runtime.liveMountPaths: list at least one folder".into())
    }

    /// The first problem the backend would report, for the preview's live check.
    pub fn check(&self) -> Result<(), String> {
        for (key, _) in &self.raw {
            let key = key.as_str().unwrap_or_default();
            if FORM_KEYS.contains(&key) {
                return Err(format!("Use the form for {key}"));
            }
            if !KEYS.contains(&key) {
                return Err(format!("unknown field `{key}`"));
            }
        }
        if let Some(key) = self.preserved().iter().find(|k| k.starts_with("runtime.") || k.starts_with("mcpServers.")) {
            return Err(format!("unknown field `{key}`"));
        }
        if self.command.first().is_some_and(|c| c.trim().is_empty()) {
            return Err("expected a non-empty command argument list".into());
        }
        if !self.user.is_empty() && !matches!(self.user.as_str(), "user" | "root") {
            return Err("runtime.user must be user or root".into());
        }
        if !self.workdir.is_empty() && !self.workdir.starts_with('/') {
            return Err("use an absolute Linux workdir".into());
        }
        let agent = self.agent.trim();
        if self.interactive && (agent.is_empty() || agent.chars().count() > 64 || agent.contains(char::is_control)) {
            return Err("runtime.agent must be a name of 1-64 printable characters".into());
        }
        if self.lockdown && matches!(self.live_mounts, Some(LiveMounts::ReadOnly | LiveMounts::ReadWrite)) {
            return Err("lockdown forbids live mounts; set runtime.liveMounts: deny".into());
        }
        if let Some(problem) = self.mount_paths_problem() {
            return Err(problem);
        }
        for (net, domains) in [(&self.network, &self.domains), (&self.build_network, &self.build_domains)] {
            if matches!(net, Net::Allowlist | Net::Denylist) && domains.is_empty() {
                return Err("network.domains needs at least one domain".into());
            }
            if let Net::Policy(mode) = net {
                if let Some(issue) = self.policy.issues(*mode, domains).into_iter().find(|i| !i.warning) {
                    return Err(issue.text);
                }
                continue;
            }
            if let Some(bad) = domains.iter().find(|d| domain(d, true).is_err()) {
                return Err(format!("invalid domain: {bad}"));
            }
        }
        if let Some(bad) = self.required_https.iter().find(|d| domain(d, false).is_err()) {
            return Err(format!("requiredHttps needs exact DNS names: {bad}"));
        }
        if self.packages.iter().chain(&self.npm).chain(&self.pypi).any(|p| package(p).is_err()) {
            return Err("invalid package name; use commands for advanced installs".into());
        }
        for (i, args) in self.build_commands.iter().enumerate() {
            if args.first().is_none_or(String::is_empty) || args.iter().any(|s| s.contains('\0')) {
                return Err(format!("build.commands[{i}] needs a non-empty program and arguments without NUL"));
            }
        }
        if matches!(self.build_network, Net::Advanced(_)) {
            let block = self.raw.get("build").and_then(|b| b.get("network")).ok_or("Enter a custom build network")?;
            if let Some(error) = build_network_report(block).first_error() {
                return Err(error.text());
            }
        }
        for (key, _) in self.environment.iter().chain(&self.build_env) {
            if !env_name(key) {
                return Err(format!("invalid environment variable name: {key}"));
            }
        }
        if self.servers.len() > MAX_SERVERS {
            return Err(format!("Declare at most {MAX_SERVERS} MCP servers"));
        }
        if self.tools_inside == Some(false) && !self.servers.is_empty() {
            return Err(TOOLS_OFF_SERVERS.into());
        }
        for server in &self.servers {
            server.spec().validate().map_err(|e| format!("mcpServers.{}: {e}", server.name))?;
        }
        if let Some(problem) = server_names_valid(&self.servers) {
            return Err(format!("mcpServers: {problem}"));
        }
        Ok(())
    }

    /// Whether switching the runtime network to `to` drops something the current one says.
    pub fn switch_loses(&self, to: &Net) -> bool {
        match (&self.network, to) {
            (from, to) if from == to => false,
            (Net::Advanced(_), _) => true,
            (Net::Policy(from), Net::Policy(policy::Mode::Hybrid)) => !self.policy.hybrid_keeps(*from),
            (Net::Policy(from), Net::Allowlist) => !self.policy.is_allowlist(*from, &self.domains),
            (Net::Policy(from), Net::Denylist) => !self.policy.is_denylist(*from, &self.domains),
            (Net::Policy(from), _) => !(self.policy.is_blank(*from) && self.domains.is_empty()),
            _ => false,
        }
    }

    /// Switches the runtime network, carrying names over: an allowlist becomes the hybrid
    /// `domains` shorthand, a denylist a deny rule, and a policy its allowed or denied names.
    pub fn switch_network(&mut self, to: Net) {
        let from = std::mem::replace(&mut self.network, to.clone());
        match (from, to) {
            (Net::Policy(from), Net::Policy(policy::Mode::Hybrid)) => self.policy.make_hybrid(from),
            (Net::Policy(from), to) => {
                self.domains = match to {
                    Net::Allowlist => self.policy.names(&self.domains, false),
                    Net::Denylist => self.policy.names(&self.domains, true),
                    _ if self.policy.is_blank(from) => std::mem::take(&mut self.domains),
                    _ => Vec::new(),
                };
                self.policy = Policy::default();
            }
            (Net::Allowlist, Net::Policy(_)) => self.policy = Policy::deny_by_default(),
            (Net::Denylist, Net::Policy(_)) => {
                self.policy = Policy::deny_by_default();
                let blocked = std::mem::take(&mut self.domains);
                if !blocked.is_empty() {
                    let mut rule = Rule::new(true, "", Hint::Broker);
                    rule.name = "blocked".into();
                    rule.domains = blocked;
                    self.policy.rules.push(rule);
                }
            }
            (_, Net::Policy(_)) => {
                self.domains.clear();
                self.policy = Policy::deny_by_default();
            }
            _ => {}
        }
    }

    /// Fills in a ready-to-run agent. Lists are merged, so a preset never removes anything.
    pub fn preset(&mut self, preset: Preset) {
        fn merge(list: &mut Vec<String>, items: &[&str]) {
            for item in items {
                if !list.iter().any(|x| x == item) {
                    list.push((*item).into());
                }
            }
        }
        self.interactive = true;
        match preset {
            Preset::Shell => {
                self.command = vec!["/bin/sh".into(), "-i".into()];
                self.agent = "Shell".into();
            }
            Preset::Copilot => {
                self.command = vec!["copilot".into(), "--allow-all-tools".into()];
                self.agent = "GitHub Copilot CLI".into();
                merge(&mut self.packages, &["nodejs", "npm", "git"]);
                merge(&mut self.npm, &["@github/copilot"]);
                if !matches!(self.build_network, Net::Advanced(_) | Net::Open) {
                    self.build_network = Net::Allowlist;
                    merge(&mut self.build_domains, &[ALPINE_MIRROR, NPM_REGISTRY]);
                }
                // Lockdown forbids networking; every other mode must reach the required hosts.
                if !self.lockdown {
                    merge(&mut self.required_https, &COPILOT_HOSTS);
                    match self.network {
                        Net::Offline => {
                            self.network = Net::Allowlist;
                            merge(&mut self.domains, &COPILOT_HOSTS);
                        }
                        Net::Allowlist | Net::Policy(policy::Mode::Hybrid | policy::Mode::Brokered) => {
                            merge(&mut self.domains, &COPILOT_HOSTS)
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Preset {
    Shell,
    Copilot,
}

pub const ALPINE_MIRROR: &str = "dl-cdn.alpinelinux.org";
pub const NPM_REGISTRY: &str = "registry.npmjs.org";
/// What GitHub Copilot CLI needs at runtime, per GitHub's Copilot allowlist: device-flow sign-in on
/// github.com, account and token APIs on api.github.com, and inference on the Copilot API host for
/// each plan. Telemetry hosts are left out.
pub const COPILOT_HOSTS: [&str; 6] = [
    "github.com",
    "api.github.com",
    "api.githubcopilot.com",
    "api.individual.githubcopilot.com",
    "api.business.githubcopilot.com",
    "api.enterprise.githubcopilot.com",
];

pub fn build_network_report(block: &Value) -> cdsbx_spec::Report {
    let mut report = cdsbx_spec::schema::network_report(block, "build.network");
    if let (Net::Allowlist | Net::Denylist, domains) = net(Some(block)) {
        if domains.is_empty() {
            report.error("no-domains", "build.network.domains", "Supply at least one domain");
        } else if let Some(bad) = domains.iter().find(|d| domain(d, true).is_err()) {
            report.error("invalid-domain", "build.network.domains", format!("invalid domain: {bad}"));
        }
    }
    report
}

/// Build hosts that the chosen packages need but the build network does not allow yet.
pub fn build_suggestions(r: &Recipe) -> Vec<&'static str> {
    if matches!(r.build_network, Net::Advanced(_) | Net::Open) {
        return Vec::new();
    }
    let allowed = |host: &str| r.build_network == Net::Allowlist && r.build_domains.iter().any(|d| d == host);
    let npm = !r.npm.is_empty();
    let python = !r.pypi.is_empty();
    [(!r.packages.is_empty() || npm || python, ALPINE_MIRROR), (npm, NPM_REGISTRY), (python, "pypi.org"), (python, "files.pythonhosted.org")]
        .into_iter()
        .filter(|(needed, host)| *needed && !allowed(host))
        .map(|(_, host)| host)
        .collect()
}

pub fn live_name(level: LiveMounts) -> &'static str {
    match level {
        LiveMounts::Deny => "deny",
        LiveMounts::ReadOnly => "read-only",
        LiveMounts::ReadWrite => "read-write",
    }
}

/// Whether rewriting `source` from the visual editor would drop comments.
pub fn has_comments(source: &str) -> bool {
    source.lines().any(|line| line.trim_start().starts_with('#') || line.contains(" #"))
}

/// What `cdsbx validate` says about the `network:` block of `source`, with the lines to look at.
/// Nothing when the YAML does not parse, which the editor reports on its own.
pub fn diagnose(source: &str) -> Vec<cdsbx_spec::Diagnostic> {
    let Ok(Value::Mapping(doc)) = serde_yaml::from_str::<Value>(source) else { return Vec::new() };
    let Some(network) = doc.get("network") else { return Vec::new() };
    let mut report = cdsbx_spec::schema::network_report(network, "network");
    report.locate(source);
    report.items
}

/// A lowercase DNS name from what the user typed or pasted, e.g. a URL.
pub fn domain(input: &str, wildcard: bool) -> Result<String, &'static str> {
    let text = input.trim();
    let text = text.split_once("://").map_or(text, |(_, rest)| rest);
    let text = text.split(['/', '?', '#']).next().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
    let host = if wildcard { text.strip_prefix("*.").unwrap_or(&text) } else { &text };
    let valid = (1..=253).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    match (valid, wildcard) {
        (true, _) => Ok(text),
        (false, true) => Err("Use a DNS name like example.org or *.example.org"),
        (false, false) => Err("Use an exact DNS name like api.example.org"),
    }
}

pub fn package(input: &str) -> Result<String, &'static str> {
    let name = input.trim();
    if name.is_empty() || name.starts_with('-') || name.contains(char::is_whitespace) {
        return Err("Use a package name without spaces or a leading dash");
    }
    Ok(name.into())
}

pub fn env_name(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty()
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Names that usually hold credentials, which do not belong in a recipe.
pub fn secret_like(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    ["TOKEN", "SECRET", "PASSWORD", "PASSWD", "KEY"].iter().any(|word| name.contains(word))
}

pub fn server_names_valid(servers: &[Server]) -> Option<String> {
    let mut seen = BTreeMap::new();
    for server in servers {
        let name = server.name.trim();
        if !valid_server_name(name) {
            return Some(format!("{}: use 1–24 lowercase letters, digits or hyphens", if name.is_empty() { "Server" } else { name }));
        }
        if seen.insert(name, ()).is_some() {
            return Some(format!("{name} is declared twice"));
        }
    }
    None
}

// ---------- A small YAML writer with flow lists, e.g. `command: [copilot, --allow-all-tools]` ----------

fn scalar(value: &Value) -> Option<String> {
    if matches!(value, Value::Mapping(_) | Value::Sequence(_) | Value::Tagged(_)) {
        return None;
    }
    let text = serde_yaml::to_string(value).ok()?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    (!text.contains('\n')).then(|| text.to_owned())
}

fn flow_item(value: &Value) -> Option<String> {
    let text = scalar(value)?;
    match value {
        Value::String(s) if text == *s && s.contains([',', '[', ']', '{', '}', ':', '#']) => serde_json::to_string(s).ok(),
        _ => Some(text),
    }
}

fn flow_list(items: &[Value]) -> Option<String> {
    let items = items.iter().map(flow_item).collect::<Option<Vec<_>>>()?;
    Some(format!("[{}]", items.join(", ")))
}

/// A short mapping on one line, e.g. a test `{request: "https://x", expect: allow}`.
fn flow_map(map: &Mapping) -> Option<String> {
    if map.len() > 3 {
        return None;
    }
    let parts = map
        .iter()
        .map(|(key, value)| {
            let value = match value {
                Value::Sequence(items) => flow_list(items)?,
                Value::Mapping(_) => return None,
                other => flow_item(other)?,
            };
            Some(format!("{}: {value}", flow_item(key)?))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(format!("{{{}}}", parts.join(", ")))
}

/// A rule written on one line, `allow: https://api.github.com`, which reads best as a block.
fn one_line_rule(map: &Mapping) -> bool {
    ["allow", "deny", "call"].iter().any(|key| map.contains_key(*key))
}

/// The targets of a one-line rule: URLs are plain text, since a colon without a space after it is safe in a list.
fn target_list(items: &[Value]) -> Option<String> {
    let items = items
        .iter()
        .map(|item| match item {
            Value::String(s) if scalar(item).is_some_and(|t| t == *s) && !s.contains([',', '[', ']', '{', '}', '#']) && !s.contains(": ") => {
                Some(s.clone())
            }
            other => flow_item(other),
        })
        .collect::<Option<Vec<_>>>()?;
    Some(format!("[{}]", items.join(", ")))
}

/// One `- item` of a block list at `indent`; false when only the fallback can write it.
fn write_item(out: &mut String, item: &Value, indent: usize) -> bool {
    let dash = format!("{}- ", " ".repeat(indent));
    let line = match item {
        Value::Sequence(inner) => flow_list(inner),
        Value::Mapping(map) if !map.is_empty() => {
            match flow_map(map).filter(|flow| dash.len() + flow.len() <= 96 && !one_line_rule(map)) {
                Some(flow) => Some(flow),
                None => {
                    let mut block = String::new();
                    write_map(&mut block, map, indent + 2);
                    out.push_str(&dash);
                    out.push_str(&block[indent + 2..]);
                    return true;
                }
            }
        }
        other => scalar(other),
    };
    let Some(line) = line else { return false };
    out.push_str(&format!("{dash}{line}\n"));
    true
}

fn write_entry_fallback(out: &mut String, key: &Value, value: &Value, pad: &str) {
    let mut one = Mapping::new();
    one.insert(key.clone(), value.clone());
    for line in serde_yaml::to_string(&one).unwrap_or_default().lines() {
        out.push_str(pad);
        out.push_str(line);
        out.push('\n');
    }
}

fn write_map(out: &mut String, map: &Mapping, indent: usize) {
    let pad = " ".repeat(indent);
    for (key, value) in map {
        let Some(name) = scalar(key) else {
            write_entry_fallback(out, key, value, &pad);
            continue;
        };
        match value {
            Value::Mapping(inner) if !inner.is_empty() => {
                out.push_str(&format!("{pad}{name}:\n"));
                write_map(out, inner, indent + 2);
            }
            Value::Sequence(items) if !items.is_empty() => {
                let list = match name.as_str() {
                    "allow" | "deny" => target_list(items),
                    // Folders read best as plain text in a block, not as `"C:\\work"` in a flow list.
                    "liveMountPaths" => None,
                    _ => flow_list(items),
                };
                match list.filter(|flow| pad.len() + name.len() + flow.len() <= 88) {
                    Some(flow) => out.push_str(&format!("{pad}{name}: {flow}\n")),
                    None => {
                        let mut block = String::new();
                        if items.iter().all(|item| write_item(&mut block, item, indent + 2)) {
                            out.push_str(&format!("{pad}{name}:\n{block}"));
                        } else {
                            write_entry_fallback(out, key, value, &pad);
                        }
                    }
                }
            }
            other => match scalar(other) {
                Some(text) => out.push_str(&format!("{pad}{name}: {text}\n")),
                None => write_entry_fallback(out, key, value, &pad),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HYBRID: &str = "# Shop CI
description: Shop builds
network:
  mode: hybrid
  domains: [registry-1.docker.io]
  rules:
    - {host: auth.docker.io, methods: [GET]}
build:
  packages: [git]
  commands:
    - [/bin/sh, -c, 'echo ready > /etc/motd']
custom: kept
";

    #[test]
    fn managed_keys_round_trip_in_a_stable_order() {
        let mut recipe = Recipe {
            description: "  Agent box ".into(),
            command: vec!["copilot".into(), "--allow-all-tools".into(), "two words".into()],
            interactive: true,
            agent: "GitHub Copilot CLI".into(),
            user: "root".into(),
            live_mounts: Some(LiveMounts::ReadOnly),
            live_mount_paths: vec![r"C:\work".into(), "/Users/me/work".into()],
            network: Net::Allowlist,
            domains: vec!["api.github.com".into(), "*.githubusercontent.com".into()],
            required_https: vec!["api.githubcopilot.com".into()],
            packages: vec!["git".into(), "nodejs".into()],
            npm: vec!["@github/copilot".into()],
            build_network: Net::Allowlist,
            build_domains: vec!["dl-cdn.alpinelinux.org".into()],
            environment: vec![("LOG_LEVEL".into(), "warn".into()), ("PORT".into(), "8080".into())],
            servers: vec![Server {
                name: "repo".into(),
                command: "/usr/local/bin/repo-mcp".into(),
                args: vec!["--stdio".into(), "a,b".into()],
                cwd: "/workspace".into(),
                ..Server::default()
            }],
            ..Recipe::default()
        };
        let yaml = recipe.to_yaml();
        assert!(yaml.starts_with("description: Agent box\nruntime:\n  command: [copilot, --allow-all-tools, two words]\n  agent: GitHub Copilot CLI\n"), "{yaml}");
        assert!(yaml.contains("    args: [--stdio, \"a,b\"]\n"), "{yaml}");
        assert!(yaml.contains("  liveMounts: read-only\n  liveMountPaths:\n    - C:\\work\n    - /Users/me/work\n"), "{yaml}");
        assert!(yaml.contains("  PORT: '8080'"), "{yaml}");
        for key in FORM_KEYS {
            assert!(!yaml.contains(&format!("{key}:")), "{yaml}");
        }
        let parsed = Recipe::parse(&yaml).unwrap();
        recipe.description = "Agent box".into();
        recipe.servers[0].original = Some("repo".into());
        assert_eq!(Recipe { raw: Mapping::new(), ..parsed }, recipe);
    }

    #[test]
    fn unknown_keys_stay_where_they_were() {
        let mut recipe = Recipe::parse(HYBRID).unwrap();
        assert_eq!(recipe.network, Net::Advanced("hybrid".into()));
        assert_eq!(recipe.preserved(), ["network (hybrid)", "custom"]);
        recipe.packages.push("ripgrep".into());
        recipe.lockdown = true;
        let yaml = recipe.to_yaml();
        assert!(yaml.starts_with("description: Shop builds\nnetwork:\n  mode: hybrid\n"), "{yaml}");
        assert!(yaml.contains("    - {host: auth.docker.io, methods: [GET]}") || yaml.contains("host: auth.docker.io"), "{yaml}");
        assert!(yaml.contains("  packages: [git, ripgrep]\n  commands:\n    - [/bin/sh, -c, echo ready > /etc/motd]\n"), "{yaml}");
        assert!(yaml.contains("custom: kept\nlockdown: true"), "{yaml}");
        let again = Recipe::parse(&yaml).unwrap();
        assert_eq!(again.to_mapping(), recipe.to_mapping());
        assert!(has_comments(HYBRID) && !has_comments(&yaml));
    }

    #[test]
    fn empty_values_are_omitted() {
        let mut recipe = Recipe::parse("runtime:\n  command: [sh]\n  extra: 1\nenvironment:\n  A: b").unwrap();
        recipe.command.clear();
        recipe.environment = vec![("".into(), "ignored".into())];
        recipe.interactive = true;
        recipe.servers.push(Server::default());
        assert_eq!(recipe.to_yaml(), "runtime:\n  extra: 1");
        recipe.raw = Mapping::new();
        assert_eq!(recipe.to_yaml(), "");
        assert_eq!(Recipe::parse("# only a comment\n").unwrap(), Recipe::default());
    }

    #[test]
    fn build_steps_and_custom_policy_round_trip_without_changing_runtime() {
        let mut r = Recipe::parse("network: {mode: none}\nbuild:\n  pypi: ['requests[socks]>=2,<3']\n  commands: [[echo, '', '  spaced  '], [mkdir, -p, /opt/tools]]").unwrap();
        assert_eq!(build_suggestions(&r), [ALPINE_MIRROR, "pypi.org", "files.pythonhosted.org"]);
        assert_eq!(r.build_network_yaml(), "mode: none");
        let custom = "mode: rules\ndns: policy\nrules:\n  - allow: https://example.org";
        r.set_custom_build_network(yaml(custom));
        r.build_commands.swap(0, 1);
        assert!(build_suggestions(&r).is_empty());
        let parsed = Recipe::parse(&r.to_yaml()).unwrap();
        assert!(parsed.preserved().is_empty());
        assert_eq!(parsed.pypi, ["requests[socks]>=2,<3"]);
        assert_eq!(parsed.build_commands[0], ["mkdir", "-p", "/opt/tools"]);
        assert_eq!(parsed.build_commands[1], ["echo", "", "  spaced  "]);
        assert_eq!(parsed.network, Net::Offline);
        assert_eq!(yaml(&parsed.build_network_yaml()), yaml(custom));
        assert_eq!(parsed.check(), Ok(()));

        r.build_network = Net::Inherit;
        r.build_commands.clear();
        assert_eq!(yaml(&r.to_yaml())["build"], yaml("pypi: ['requests[socks]>=2,<3']"));
    }

    #[test]
    fn custom_build_network_includes_denylist_and_preserves_allowlist_seeds() {
        let mut r = Recipe::parse("build: {network: {mode: denylist, domains: [example.org]}}").unwrap();
        assert_eq!(r.build_network, Net::Advanced("denylist".into()));
        assert_eq!(yaml(&r.build_network_yaml())["domains"][0], "example.org");
        r.build_network = Net::Allowlist;
        r.build_domains = vec!["other.org".into()];
        assert_eq!(yaml(&r.build_network_yaml()), yaml("mode: allowlist\ndomains: [other.org]"));
    }

    #[test]
    fn invalid_yaml_and_wrong_types_are_reported() {
        assert!(Recipe::parse("runtime: [").is_err());
        assert!(Recipe::parse("- a list").unwrap_err().contains("keys and values"));
        assert_eq!(Recipe::parse("runtime:\n  command: sh").unwrap_err(), "runtime.command must be a list");
        assert!(Recipe::parse("runtime:\n  liveMounts: yes").unwrap_err().contains("read-only"));
        assert_eq!(Recipe::parse("lockdown: maybe").unwrap_err(), "lockdown must be true or false");
    }

    #[test]
    fn checks_follow_the_backend_rules() {
        let check = |text: &str| Recipe::parse(text).unwrap().check();
        assert!(check("runtime:\n  command: [copilot]\n  agent: Copilot\n  liveMounts: read-only").is_ok());
        for (text, error) in [
            ("extends: dev", "Use the form for extends"),
            ("agnet: x", "unknown field `agnet`"),
            ("runtime:\n  agent: ''", "runtime.agent"),
            ("runtime:\n  workdir: work", "absolute"),
            ("lockdown: true\nruntime:\n  liveMounts: read-write", "lockdown"),
            ("runtime:\n  liveMountPaths: [work]", "runtime.liveMountPaths: `work`: use a fully qualified folder"),
            ("runtime:\n  liveMountPaths: ['C:work']", "fully qualified"),
            ("runtime:\n  liveMountPaths: ['\\\\server\\share']", "not a network share"),
            ("runtime:\n  liveMountPaths: []", "at least one folder"),
            ("network:\n  mode: allowlist", "at least one domain"),
            ("requiredHttps: ['*.example.org']", "exact DNS"),
            ("build:\n  packages: [-x]", "package"),
            ("build:\n  pypi: [--target]", "package"),
            ("build:\n  commands: [[]]", "build.commands"),
            ("build:\n  network: {mode: denylist}", "domain"),
            ("mcpServers:\n  Repo:\n    command: x", "mcpServers.Repo"),
        ] {
            assert!(check(text).unwrap_err().contains(error), "{text}");
        }
        let mut twice = Recipe::parse("mcpServers:\n  repo:\n    command: x").unwrap();
        twice.servers.push(twice.servers[0].clone());
        assert!(twice.check().unwrap_err().contains("repo is declared twice"));
    }

    #[test]
    fn presets_merge_and_suggest_build_hosts() {
        let npm = Recipe::parse("build:\n  npm: [typescript]").unwrap();
        assert_eq!(build_suggestions(&npm), [ALPINE_MIRROR, NPM_REGISTRY]);
        let mut recipe = Recipe::parse("build:\n  packages: [git, ripgrep]").unwrap();
        assert_eq!(build_suggestions(&recipe), [ALPINE_MIRROR]);
        recipe.preset(Preset::Copilot);
        assert_eq!(recipe.packages, ["git", "ripgrep", "nodejs", "npm"]);
        assert!(build_suggestions(&recipe).is_empty());
        assert!(recipe.check().is_ok());
        recipe.preset(Preset::Shell);
        assert_eq!((recipe.agent.as_str(), recipe.command.len()), ("Shell", 2));
        assert!(recipe.to_yaml().contains("  network:\n    mode: allowlist\n    domains: [dl-cdn.alpinelinux.org, registry.npmjs.org]"));
        assert_eq!(recipe.required_https, COPILOT_HOSTS);
        assert_eq!(recipe.network, Net::Inherit);
    }

    #[test]
    fn the_copilot_preset_opens_the_runtime_network_to_its_hosts() {
        let copilot = |yaml: &str| {
            let mut recipe = Recipe::parse(yaml).unwrap();
            recipe.preset(Preset::Copilot);
            assert!(recipe.check().is_ok(), "{yaml}");
            recipe
        };
        let offline = copilot("network: {mode: none}");
        assert_eq!((offline.network, offline.domains), (Net::Allowlist, COPILOT_HOSTS.map(String::from).to_vec()));
        let listed = copilot("network: {mode: allowlist, domains: [example.org]}");
        assert_eq!(listed.domains.len(), 1 + COPILOT_HOSTS.len());
        let hybrid = copilot("network: {mode: hybrid, default: deny}");
        assert_eq!(hybrid.domains, COPILOT_HOSTS);
        let locked = copilot("lockdown: true");
        assert!(locked.required_https.is_empty() && locked.network == Net::Inherit);
    }

    #[test]
    fn live_mount_folders_are_a_block_list_that_leaves_other_keys_alone() {
        let text = "runtime:\n  liveMounts: read-write\n  liveMountPaths:\n    - C:\\work\n    - /Users/me/work\n  extra: 1";
        let mut recipe = Recipe::parse(text).unwrap();
        assert_eq!(recipe.live_mount_paths, [r"C:\work", "/Users/me/work"]);
        assert_eq!(recipe.preserved(), ["runtime.extra"]);
        assert_eq!(recipe.to_yaml(), text);
        // A list written inline is read, and written as a block, which keeps Windows paths readable.
        assert_eq!(Recipe::parse("runtime:\n  liveMountPaths: ['C:\\work', /srv]").unwrap().to_yaml(), "runtime:\n  liveMountPaths:\n    - C:\\work\n    - /srv");
        // Rows are trimmed and blank rows dropped; the key stays where it was, and goes when no folder is left.
        recipe.live_mount_paths = vec![r" D:\reference ".into(), "".into(), "  ".into()];
        assert_eq!(recipe.to_yaml(), "runtime:\n  liveMounts: read-write\n  liveMountPaths:\n    - D:\\reference\n  extra: 1");
        recipe.live_mount_paths = vec![String::new()];
        assert_eq!(recipe.to_yaml(), "runtime:\n  liveMounts: read-write\n  extra: 1");
        assert_eq!(Recipe::parse("runtime:\n  liveMountPaths: C:\\work").unwrap_err(), "runtime.liveMountPaths must be a list");
    }

    #[test]
    fn live_mount_folders_are_checked_per_row_and_in_all() {
        let mut recipe = Recipe::parse("runtime:\n  liveMountPaths:\n    - C:\\work\n    - ' '").unwrap();
        // The row that is still being typed is not a problem; it is dropped when written.
        assert_eq!(recipe.check(), Ok(()));
        recipe.live_mount_paths.push(r"..\work".into());
        assert_eq!(recipe.check().unwrap_err(), "runtime.liveMountPaths: `..\\work`: use a fully qualified folder, such as C:\\work or /Users/me/work");
        recipe.live_mount_paths = (0..=MAX_PATHS).map(|i| format!(r"C:\work\{i}")).collect();
        assert_eq!(recipe.check().unwrap_err(), "runtime.liveMountPaths: list at most 32 folders");
        recipe.live_mount_paths.pop();
        assert_eq!(recipe.check(), Ok(()));
    }

    #[test]
    fn workflow_opt_outs_round_trip_and_block_servers() {
        let mut recipe = Recipe::parse("runtime:\n  disposableJobs: false\n  toolsInside: false").unwrap();
        assert_eq!((recipe.disposable_jobs, recipe.tools_inside), (Some(false), Some(false)));
        assert!(recipe.preserved().is_empty() && recipe.check().is_ok());
        assert_eq!(recipe.to_yaml(), "runtime:\n  disposableJobs: false\n  toolsInside: false");
        recipe.servers.push(Server { name: "repo".into(), command: "repo-mcp".into(), ..Server::default() });
        assert_eq!(recipe.check().unwrap_err(), TOOLS_OFF_SERVERS);
        recipe.tools_inside = None;
        assert!(recipe.check().is_ok());
        assert_eq!(Recipe::parse("runtime:\n  toolsInside: no").unwrap_err(), "runtime.toolsInside must be true or false");
    }

    #[test]
    fn build_network_can_allow_everything() {
        let mut recipe = Recipe::parse("build:\n  packages: [git]\n  network: {dns: true, default: allow, mode: firewall}").unwrap();
        assert_eq!(recipe.build_network, Net::Open);
        assert!(build_suggestions(&recipe).is_empty() && recipe.preserved().is_empty() && recipe.check().is_ok());
        recipe.preset(Preset::Copilot);
        assert_eq!(recipe.build_network, Net::Open);
        // The retired spelling is read, and saved the current way.
        let yaml = recipe.to_yaml();
        assert!(yaml.contains("  network:\n    mode: rules\n    dns: open\n    rules:\n      - allow: any"), "{yaml}");
        assert!(!yaml.contains("firewall"), "{yaml}");
        assert_eq!(Recipe::parse(&yaml).unwrap().build_network, Net::Open);
        let narrower = Recipe::parse("build:\n  network: {mode: firewall, default: allow}").unwrap();
        assert_eq!(narrower.build_network, Net::Advanced("firewall".into()));
        let rules = Recipe::parse("build:\n  network: {mode: rules, rules: [{allow: https://example.org}]}").unwrap();
        assert_eq!(rules.build_network, Net::Advanced("rules".into()));
    }

    #[test]
    fn typed_hosts_and_names_are_normalized() {
        assert_eq!(domain(" https://API.Example.org/path ", false).unwrap(), "api.example.org");
        assert_eq!(domain("*.example.org", true).unwrap(), "*.example.org");
        assert!(domain("*.example.org", false).is_err());
        assert!(domain("bad_host", true).is_err());
        assert!(package("-rf").is_err() && package("nodejs").is_ok());
        assert!(env_name("LOG_LEVEL") && !env_name("1A") && !env_name("A-B"));
        assert!(secret_like("github_token") && !secret_like("LOG_LEVEL"));
        let twice = [Server { name: "a".into(), ..Server::default() }, Server { name: "a".into(), ..Server::default() }];
        assert!(server_names_valid(&twice).unwrap().contains("twice"));
    }

    /// The enterprise example from docs/cdsbx-firewall.md, without the form's `version`.
    const ENTERPRISE: &str = r#"network:
  mode: rules
  enforce: enforce
  dns: policy
  transparent: true
  quic: block
  upstream: system
  sets:
    github: {feed: github-meta, domains: true}
    corp-db: {destinations: [10.20.40.15]}
  rules:
    - name: github
      action: allow
      protocol: https
      domains: [$github]
    - name: copilot-api
      action: allow
      protocol: https
      domains: [api.githubcopilot.com]
      inspect: true
      methods: [POST]
      paths: [/chat/completions]
      inject: {credential: copilot}
      limits: {requestsPerMinute: 30, bytesPerSecond: 8388608, uploadBytes: 16777216}
    - name: postgres
      action: allow
      protocol: tcp
      destinations: [$corp-db]
      ports: [5432]
      private: true
    - name: ntp
      action: allow
      protocol: udp
      destinations: [10.20.40.20]
      ports: [123]
      private: true
      expires: 2027-03-31
    - name: no-home-lan
      action: deny
      destinations: [192.168.0.0/16]
  tests:
    - {request: "https://github.com/qxsch/ContainerDesktop", expect: allow}
    - {request: "tcp://192.168.1.10:22", expect: deny}
    - {request: "https://api.githubcopilot.com/chat/completions", method: POST, expect: allow}
"#;

    fn yaml(text: &str) -> Value {
        serde_yaml::from_str(text).unwrap()
    }

    fn hybrid_rule(rule: &str) -> policy::Rule {
        let recipe = Recipe::parse(&format!("network:\n  mode: hybrid\n  rules:\n    - {rule}")).unwrap();
        assert_eq!(recipe.network, Net::Policy(policy::Mode::Hybrid), "{rule}");
        recipe.policy.rules[0].clone()
    }

    #[test]
    fn hybrid_policies_round_trip_and_keep_what_the_editor_does_not_model() {
        let mut recipe = Recipe::parse(ENTERPRISE).unwrap();
        assert_eq!(recipe.network, Net::Policy(policy::Mode::Hybrid));
        assert_eq!(recipe.preserved(), ["network.quic", "network.sets"]);
        assert_eq!(recipe.policy.rules[1].inject, "copilot", "the credential of an inspected rule is modelled, not kept");
        assert_eq!(recipe.check(), Ok(()));
        let p = &recipe.policy;
        assert_eq!((p.dns.as_str(), p.transparent, p.upstream.as_str(), p.rules.len(), p.tests.len()), ("policy", true, "system", 5, 3));
        assert_eq!(p.sets, [("github".into(), Some(policy::SetKind::Domains)), ("corp-db".into(), Some(policy::SetKind::Destinations))]);
        assert_eq!(p.rules[1].limits, [Some(30), Some(8388608), Some(16777216)]);
        let warnings: Vec<_> = p.issues(policy::Mode::Hybrid, &recipe.domains).into_iter().map(|i| (i.rule, i.warning)).collect();
        assert_eq!(warnings, [(Some(3), true)], "only the native expiry warns");
        assert_eq!(yaml(&recipe.to_yaml()), yaml(ENTERPRISE));

        recipe.policy.rules[1].limits[0] = Some(60);
        recipe.policy.rules[1].inject = "model-api".into();
        recipe.policy.rules.swap(3, 4);
        recipe.policy.tests.push(policy::Probe::default());
        let edited = Recipe::parse(&recipe.to_yaml()).unwrap();
        assert_eq!(edited.policy.rules[1].limits[0], Some(60));
        assert_eq!((edited.policy.rules[3].name.as_str(), edited.policy.tests.len()), ("no-home-lan", 3));
        assert_eq!(edited.preserved(), recipe.preserved());
        assert_eq!(yaml(&edited.to_yaml())["network"]["rules"][1]["inject"], yaml("{credential: model-api}"));
        recipe.policy.rules[1].inject.clear();
        assert!(yaml(&recipe.to_yaml())["network"]["rules"][1].get("inject").is_none(), "clearing the credential removes the key");
    }

    #[test]
    fn an_inspected_rule_names_its_credential_and_the_old_shapes_are_findings() {
        let text = "network:\n  mode: rules\n  rules:\n    - allow: https://api.example.org\n      inspect: true\n      inject: {credential: github}\n";
        let mut recipe = Recipe::parse(text).unwrap();
        assert_eq!(recipe.network, Net::Policy(policy::Mode::Hybrid));
        assert_eq!(recipe.policy.rules[0].inject, "github");
        assert!(recipe.preserved().is_empty());
        assert_eq!(
            recipe.policy.rules[0].summary(policy::Mode::Hybrid),
            "Allow HTTPS to api.example.org via broker, adding the credential github"
        );
        assert_eq!(yaml(&recipe.to_yaml())["network"]["rules"][0]["inject"], yaml("{credential: github}"));
        recipe.policy.rules[0].inject = "Not A Name".into();
        assert!(recipe.check().unwrap_err().contains("inject.credential"));
        // The old shapes are not read: the policy stays as written, and the finding says what to write instead.
        for old in ["{header: Authorization, credential: github}", "{bearer: github}"] {
            let text = format!("network:\n  mode: rules\n  rules:\n    - allow: https://api.example.org\n      inspect: true\n      inject: {old}\n");
            assert_eq!(Recipe::parse(&text).unwrap().network, Net::Advanced("rules".into()), "{old}");
            let found = diagnose(&text);
            assert!(found.iter().any(|d| d.message.contains("is gone from `inject`")), "{old}: {found:?}");
        }
    }

    #[test]
    fn rule_kinds_follow_the_backend() {
        use policy::{Kind, Mode, Target};
        let https = hybrid_rule("{action: allow, protocol: https, domains: [a.example.org]}");
        assert_eq!([Mode::Hybrid, Mode::Brokered, Mode::Firewall].map(|m| https.kind(m)), [Kind::Broker, Kind::Broker, Kind::Native]);
        assert_eq!(https.summary(Mode::Hybrid), "Allow HTTPS to a.example.org via broker");
        let db = hybrid_rule("{action: allow, protocol: tcp, destinations: [10.0.0.5], ports: [5432], private: true}");
        assert_eq!((db.kind(Mode::Hybrid), db.fixed(Mode::Hybrid)), (Kind::Native, true));
        let lan = hybrid_rule("{action: deny, destinations: [192.168.0.0/16]}");
        assert_eq!(lan.summary(Mode::Hybrid), "Deny all traffic to 192.168.0.0/16 natively");
        let host = hybrid_rule("{action: allow, protocol: tcp, host: true, ports: [8080]}");
        assert_eq!((host.kind(Mode::Hybrid), host.target()), (Kind::Broker, Target::Host));
        let peer = hybrid_rule("{action: allow, protocol: tcp, peers: [webapp], ports: [80]}");
        assert_eq!((peer.kind(Mode::Hybrid), peer.target()), (Kind::Broker, Target::Peers));
        let resolved = hybrid_rule("{action: allow, protocol: https, domains: [db.corp.example], destinations: [10.20.0.0/16], private: true}");
        assert_eq!(resolved.kind(Mode::Hybrid), Kind::Broker);

        let mut udp = policy::Template::Udp.rule();
        assert_eq!((udp.kind(Mode::Hybrid), udp.fixed(Mode::Hybrid)), (Kind::Native, false));
        udp.domains.push("time.example.org".into());
        udp.settle(Mode::Hybrid);
        assert_eq!((udp.kind(Mode::Hybrid), udp.protocol.as_str()), (Kind::Broker, "https"));
        let mut tcp = policy::Template::Https.rule();
        tcp.destinations.push("10.1.0.0/16".into());
        assert!(tcp.needs_private());
        tcp.hint = Some(policy::Hint::Native);
        tcp.settle(Mode::Hybrid);
        assert_eq!((tcp.kind(Mode::Hybrid), tcp.protocol.as_str()), (Kind::Native, "tcp"));
    }

    #[test]
    fn network_switches_keep_names_or_ask_first() {
        let hybrid = Net::Policy(policy::Mode::Hybrid);
        let mut recipe = Recipe::parse("network:\n  mode: allowlist\n  domains: [github.com, api.github.com]").unwrap();
        assert!(!recipe.switch_loses(&hybrid));
        recipe.switch_network(hybrid.clone());
        assert_eq!((recipe.domains.len(), recipe.policy.default.as_str()), (2, "deny"));
        assert_eq!(recipe.check(), Ok(()));
        assert!(recipe.to_yaml().contains("  mode: rules\n  domains: [github.com, api.github.com]"), "{}", recipe.to_yaml());

        let mut objects = policy::Template::Https.rule();
        objects.domains.push("objects.example.org".into());
        recipe.policy.rules.push(objects);
        assert!(!recipe.switch_loses(&Net::Allowlist));
        let mut lossless = recipe.clone();
        lossless.switch_network(Net::Allowlist);
        assert_eq!(lossless.domains, ["github.com", "api.github.com", "objects.example.org"]);
        assert_eq!(lossless.policy, policy::Policy::default());

        let mut db = policy::Template::Tcp.rule();
        db.destinations.push("10.0.0.5".into());
        recipe.policy.rules.push(db);
        assert!(recipe.switch_loses(&Net::Allowlist) && recipe.switch_loses(&Net::Offline));
        assert!(recipe.switch_loses(&Net::Policy(policy::Mode::Firewall)));

        let mut blocked = Recipe::parse("network:\n  mode: denylist\n  domains: [ads.example.org]").unwrap();
        blocked.switch_network(hybrid.clone());
        assert_eq!((blocked.domains.len(), blocked.policy.rules[0].deny), (0, true));
        assert!(blocked.check().unwrap_err().contains("at least one allow rule"));

        let brokered = "network:\n  mode: brokered\n  default: deny\n  rules:\n    - {action: allow, protocol: https, domains: [a.example.org]}";
        let mut recipe = Recipe::parse(brokered).unwrap();
        assert!(!recipe.switch_loses(&hybrid));
        assert!(Recipe::parse(&format!("{brokered}\n  logging: true")).unwrap().switch_loses(&hybrid));
        recipe.switch_network(hybrid.clone());
        assert_eq!(recipe.check(), Ok(()));
        let firewall = "network:\n  mode: firewall\n  dns: true\n  rules:\n    - {action: allow, protocol: udp, destinations: [10.0.0.9], ports: [123], private: true}";
        let mut recipe = Recipe::parse(firewall).unwrap();
        recipe.switch_network(hybrid);
        assert_eq!((recipe.policy.dns.as_str(), recipe.policy.rules[0].kind(policy::Mode::Hybrid)), ("open", policy::Kind::Native));
    }

    #[test]
    fn the_retired_firewall_reads_both_spellings_of_dns_and_writes_the_current_one() {
        for (text, open) in [("dns: open", true), ("dns: true", true), ("dns: off", false), ("dns: false", false), ("# no dns", false)] {
            let recipe = Recipe::parse(&format!("network:\n  mode: firewall\n  {text}\n  rules:\n    - {{action: allow, protocol: udp, destinations: [10.0.0.9], ports: [123], private: true}}")).unwrap();
            assert_eq!(recipe.policy.firewall_dns, open, "{text}");
            let yaml = recipe.to_yaml();
            assert_eq!(yaml.contains("dns: open"), open, "{yaml}");
            assert!(!yaml.contains("dns: true"), "{yaml}");
        }
        let unreadable = Recipe::parse("network:\n  mode: firewall\n  dns: policy").unwrap();
        assert_eq!(unreadable.network, Net::Advanced("firewall".into()));
    }

    #[test]
    fn backend_errors_point_at_rules_and_tests() {
        let recipe = Recipe::parse(ENTERPRISE).unwrap();
        let (p, mode) = (&recipe.policy, policy::Mode::Hybrid);
        assert_eq!(p.rule_at(mode, false, "network.rules[2].ports: bad"), Some(2));
        assert_eq!(p.rule_at(mode, false, "network.broker.rules[1]: bad"), Some(1));
        assert_eq!(p.rule_at(mode, true, "network.broker.rules[0]: bad"), None);
        assert_eq!(p.rule_at(mode, true, "network.broker.rules[2]: bad"), Some(1));
        assert_eq!(p.rule_at(mode, false, "network.broker.rules[2]: bad"), None);
        assert_eq!(policy::test_at("network.tests[1] expected deny, got allow"), Some(1));
    }

    #[test]
    fn rule_entries_are_validated_like_the_backend() {
        use policy::{class, destination, expiry, method, path, port, rule_domain, Class};
        assert_eq!(rule_domain("*.example.org").unwrap(), "*.example.org");
        assert_eq!(rule_domain(" $github ").unwrap(), "$github");
        assert!(rule_domain("bad_host").is_err());
        assert!(destination("10.20.0.0/16").is_ok() && destination("10.20.0.0/33").is_err());
        assert!(port("443").is_ok() && port("8000-8100").is_ok() && port("0").is_err() && port("9-1").is_err());
        assert_eq!(method("post").unwrap(), "POST");
        assert!(method("CONNECT").is_err());
        assert!(path("/v1/*").is_ok() && path("v1").is_err() && path("/a/../b").is_err() && path("/a*b").is_err());
        assert!(expiry("2027-03-31") && expiry("2027-03-31T12:00:00Z") && !expiry("2027-13-01") && !expiry("tomorrow"));
        assert_eq!(["8.8.8.8", "10.1.0.0/16", "169.254.169.254", "0.0.0.0/0"].map(class), [
            Some(Class::Public),
            Some(Class::Private),
            Some(Class::Reserved),
            Some(Class::Mixed),
        ]);
    }

    /// The fluent forms of rules mode: one line per rule, `any`, and `deny` for every protocol.
    const FLUENT: &str = "network:
  mode: rules
  rules:
    - allow: https://api.github.com
    - name: packages
      allow: [https://registry.npmjs.org, https://pypi.org]
      inspect: true
      methods: [GET]
    - allow: tcp://10.20.0.15:5432
      private: true
    - deny: any://*.tracker.example
    - allow: any
";

    #[test]
    fn one_line_rules_are_read_like_their_long_form_and_written_the_way_they_were_read() {
        use policy::Mode;
        let recipe = Recipe::parse(FLUENT).unwrap();
        assert_eq!(recipe.network, Net::Policy(Mode::Hybrid));
        assert_eq!(recipe.check(), Ok(()));
        let rules = &recipe.policy.rules;
        assert!(rules.len() == 5 && rules.iter().all(|r| r.short));
        assert_eq!((rules[0].protocol.as_str(), rules[0].domains.as_slice()), ("https", ["api.github.com".to_owned()].as_slice()));
        assert_eq!(rules[1].domains, ["registry.npmjs.org", "pypi.org"]);
        assert_eq!((rules[2].destinations.as_slice(), rules[2].ports.as_slice(), rules[2].private), (["10.20.0.15".to_owned()].as_slice(), ["5432".to_owned()].as_slice(), true));
        assert!(rules[3].deny && rules[3].protocol.is_empty() && rules[3].domains == ["*.tracker.example"]);
        assert!(rules[4].any_address() && !rules[4].deny);
        assert_eq!(rules[2].line().as_deref(), Some("allow: tcp://10.20.0.15:5432"));
        assert_eq!(rules[4].summary(Mode::Hybrid), "Allow all traffic to any address natively");

        let written = recipe.to_yaml();
        assert_eq!(yaml(&written), yaml(FLUENT), "{written}");
        for line in ["    - allow: https://api.github.com\n", "      allow: [https://registry.npmjs.org, https://pypi.org]\n", "    - allow: any"] {
            assert!(written.contains(line), "{line}\n{written}");
        }

        // The long form says the same thing, and a rule that was written long stays long.
        let mut long = Recipe::parse(FLUENT).unwrap();
        long.policy.rules.iter_mut().for_each(|r| r.short = false);
        let text = long.to_yaml();
        assert!(text.contains("action: allow") && !text.contains("allow: https"), "{text}");
        let summaries = |r: &Recipe| r.policy.rules.iter().map(|r| r.summary(Mode::Hybrid)).collect::<Vec<_>>();
        assert_eq!(summaries(&Recipe::parse(&text).unwrap()), summaries(&recipe));
        assert!(Recipe::parse(&text).unwrap().policy.rules.iter().all(|r| !r.short));
    }

    #[test]
    fn an_edited_one_line_rule_stays_one_line_while_it_can() {
        let mut recipe = Recipe::parse(FLUENT).unwrap();
        recipe.policy.rules[0].ports.push("8443".into());
        recipe.policy.rules[1].except.push("10.0.0.0/8".into());
        recipe.policy.rules[1].domains.clear();
        recipe.policy.rules[1].destinations.push("93.184.216.0/24".into());
        recipe.policy.rules[1].protocol = "tcp".into();
        let doc = yaml(&recipe.to_yaml());
        let rules = &doc["network"]["rules"];
        assert_eq!(rules[0]["allow"], Value::from("https://api.github.com:8443"));
        assert_eq!(rules[1]["allow"], Value::from("tcp://93.184.216.0/24"));
        assert_eq!(rules[1]["except"][0], Value::from("10.0.0.0/8"));
        // Two kinds of target in one rule have no one-line form.
        recipe.policy.rules[0].destinations.push("93.184.216.0/24".into());
        let doc = yaml(&recipe.to_yaml());
        assert_eq!(doc["network"]["rules"][0]["action"], Value::from("allow"));
        assert!(doc["network"]["rules"][0].get("allow").is_none());
    }

    #[test]
    fn targets_survive_being_written_and_read_again() {
        for target in [
            "https://*.example.org",
            "tcp://[2001:db8::/32]:443",
            "udp://162.159.200.1:123",
            "tcp://host.cdsbx.internal:8080",
            "tcp://web.peer.cdsbx.internal:80",
            "tcp://any:443",
            "any://ads.example.org",
        ] {
            let verb = if target.starts_with("any") { "deny" } else { "allow" };
            let recipe = Recipe::parse(&format!("network:\n  mode: rules\n  rules:\n    - {verb}: '{target}'\n")).unwrap();
            assert_eq!(recipe.network, Net::Policy(policy::Mode::Hybrid), "{target}");
            let written = recipe.to_yaml();
            assert_eq!(yaml(&written)["network"]["rules"][0][verb], Value::from(target), "{written}");
            assert_eq!(Recipe::parse(&written).unwrap().to_yaml(), written);
        }
    }

    #[test]
    fn calls_are_cards_of_their_own_and_cannot_share_a_policy_with_rules() {
        let calls = "network:
  mode: rules
  rules:
    - call: POST https://api.example.org/v1/run
      as: MODEL
      credential: dev
";
        let mut recipe = Recipe::parse(calls).unwrap();
        assert_eq!(recipe.network, Net::Policy(policy::Mode::Hybrid));
        assert_eq!((recipe.policy.rules.len(), recipe.policy.calls.len()), (0, 1));
        assert_eq!(recipe.check(), Ok(()));
        let call = &recipe.policy.calls[0];
        assert_eq!(
            (call.addresses[0].method.as_str(), call.addresses[0].url.as_str(), call.variable().as_str()),
            ("POST", "https://api.example.org/v1/run", "CDSBX_MODEL_BASE")
        );
        assert_eq!(call.credential, "dev");
        assert!(call.exact(&recipe.policy.calls), "one literal path is also CDSBX_MODEL_URL");
        assert_eq!(call.line(), "call: POST https://api.example.org/v1/run");
        assert_eq!(yaml(&recipe.to_yaml()), yaml(calls));

        recipe.policy.calls[0].addresses[0].method = "TRACE".into();
        assert!(recipe.check().unwrap_err().contains("is not a method"));
        recipe.policy.calls[0].addresses[0].method = "GET".into();
        recipe.policy.calls.push(policy::Call::new());
        assert!(recipe.check().is_err(), "a new call has no address and no name yet");
        recipe.policy.calls.pop();

        recipe.policy.rules.push(policy::Template::Https.rule());
        assert!(recipe.check().unwrap_err().contains("calls cannot share a policy"));
        assert!(recipe.switch_loses(&Net::Offline));
    }

    #[test]
    fn a_call_keeps_its_wildcards_credential_query_and_headers() {
        let text = "network:
  mode: rules
  rules:
    - call: GET|POST https://api.github.com/repos/*/issues/**
      as: GITHUB
      credential: github
      query: [page, per_page]
      send: {Accept: application/vnd.github+json}
";
        let mut recipe = Recipe::parse(text).unwrap();
        assert_eq!(recipe.check(), Ok(()));
        let call = &recipe.policy.calls[0];
        assert_eq!(call.addresses[0].methods(), ["GET", "POST"]);
        assert_eq!((call.host(), call.addresses[0].path()), ("api.github.com", "/repos/*/issues/**"));
        assert!(!call.exact(&recipe.policy.calls), "a wildcard is not one path, so there is no CDSBX_GITHUB_URL");
        assert_eq!(call.query, ["page", "per_page"]);
        assert_eq!(call.send, [("Accept".to_owned(), "application/vnd.github+json".to_owned())]);
        assert_eq!(call.summary(), "The sandbox may GET or POST https://api.github.com/repos/*/issues/** through CDSBX_GITHUB_BASE; the host adds the credential github");
        assert_eq!(yaml(&recipe.to_yaml()), yaml(text));

        let call = &mut recipe.policy.calls[0];
        call.addresses[0].toggle_method("POST");
        assert_eq!(call.addresses[0].method, "GET");
        call.addresses[0].toggle_method("DELETE");
        call.addresses[0].toggle_method("PUT");
        assert_eq!(call.addresses[0].method, "GET|PUT|DELETE", "methods keep the order that the engine writes");
        call.send.push(("Authorization".into(), "token x".into()));
        assert!(recipe.check().unwrap_err().contains("Authorization"), "a credential sends that header, not a call");
    }

    #[test]
    fn a_call_begins_from_a_credential_and_is_named_after_it() {
        let mut call = policy::Call::new();
        assert!(call.untouched());
        call.use_credential(" model-api ");
        assert_eq!((call.credential.as_str(), call.name.as_str()), ("model-api", "MODEL_API"));
        assert!(!call.untouched());
        call.name = "MINE".into();
        call.use_credential("github");
        assert_eq!(call.name, "MINE", "a name that was written stays");
        call.use_credential("");
        assert_eq!((call.credential.as_str(), call.name.as_str()), ("", "MINE"), "none takes the credential away and nothing else");
        assert_eq!(policy::Call::name_after("a-1"), Some("A_1".into()));
        assert_eq!((policy::Call::name_after(&"a".repeat(49)), policy::Call::name_after("")), (None, None));
    }

    #[test]
    fn a_second_host_of_a_credential_gets_a_name_of_its_own() {
        let text = "network:
  mode: rules
  rules:
    - call: GET https://api.github.com/user
      as: GITHUB
      credential: github
";
        let mut recipe = Recipe::parse(text).unwrap();
        recipe.policy.calls.push(policy::Call::new());
        recipe.policy.pick_credential(1, "github", &[]);
        assert_eq!(recipe.policy.calls[1].name, "GITHUB", "named after the credential before an address is chosen");
        recipe.policy.add_scope(1, "", "https://uploads.github.com/**");
        let second = &recipe.policy.calls[1];
        assert_eq!((second.name.as_str(), second.addresses[0].url.as_str()), ("GITHUB_UPLOADS", "https://uploads.github.com/**"));
        assert_eq!(recipe.check(), Ok(()));

        // The same host is one service with several operations: the name stays.
        recipe.policy.calls.push(policy::Call::new());
        recipe.policy.pick_credential(2, "github", &[]);
        recipe.policy.add_scope(2, "GET", "https://api.github.com/repos/*/issues/**");
        assert_eq!(recipe.policy.calls[2].name, "GITHUB");
        assert_eq!(recipe.check(), Ok(()));

        // A name that was written is never replaced.
        recipe.policy.calls[1].name = "MINE".into();
        recipe.policy.calls[1].addresses = vec![policy::Address::new()];
        recipe.policy.add_scope(1, "", "https://uploads.github.com/**");
        assert_eq!(recipe.policy.calls[1].name, "MINE");

        // Written by hand, the clash is found on the card of the second call and nowhere else.
        recipe.policy.calls[1].name = "GITHUB".into();
        let clash: Vec<_> = recipe.policy.issues(policy::Mode::Hybrid, &[]).into_iter().filter(|i| i.call.is_some()).collect();
        assert_eq!(clash.len(), 1, "{clash:?}");
        assert_eq!((clash[0].call, clash[0].row), (Some(1), None), "the name is the card's, not a row's");
        assert!(clash[0].text.contains("`GITHUB` already names calls to api.github.com with credential `github`"), "{}", clash[0].text);
        assert!(clash[0].text.contains("use another name"), "{}", clash[0].text);
        assert!(recipe.check().unwrap_err().contains("already names calls to"));
    }

    #[test]
    fn a_call_names_several_addresses_as_a_list_and_is_written_the_way_it_was_read() {
        let text = "network:
  mode: rules
  rules:
    - call:
        - GET https://api.github.com/user
        - GET|POST https://api.github.com/repos/*/issues/**
      as: GITHUB
      credential: github
";
        let mut recipe = Recipe::parse(text).unwrap();
        assert_eq!(recipe.check(), Ok(()));
        let call = &recipe.policy.calls[0];
        assert_eq!(call.addresses.len(), 2);
        assert_eq!((call.addresses[0].method.as_str(), call.addresses[0].url.as_str()), ("GET", "https://api.github.com/user"));
        assert_eq!(call.addresses[1].methods(), ["GET", "POST"]);
        assert_eq!(call.host(), "api.github.com");
        assert!(!call.exact(&recipe.policy.calls), "two addresses are not one exact address, so there is no CDSBX_GITHUB_URL");
        assert_eq!(
            call.summary(),
            "The sandbox may GET https://api.github.com/user and GET or POST https://api.github.com/repos/*/issues/** through CDSBX_GITHUB_BASE; the host adds the credential github"
        );
        assert_eq!(call.line(), "call:\n  - GET https://api.github.com/user\n  - GET|POST https://api.github.com/repos/*/issues/**");
        assert_eq!(yaml(&recipe.to_yaml()), yaml(text));

        // Written as a list, it stays a list with one address left.
        recipe.policy.calls[0].addresses.pop();
        let rule = &yaml(&recipe.to_yaml())["network"]["rules"][0]["call"];
        assert_eq!(rule, &Value::Sequence(vec!["GET https://api.github.com/user".into()]));

        // Written as text, it becomes a list only when it names several addresses, and a new one is on the same host.
        let mut single = Recipe::parse("network:\n  mode: rules\n  rules:\n    - {call: GET https://api.github.com/user, as: GITHUB}\n").unwrap();
        assert!(single.policy.calls[0].exact(&single.policy.calls), "one literal address is also CDSBX_GITHUB_URL");
        assert_eq!(yaml(&single.to_yaml())["network"]["rules"][0]["call"], Value::from("GET https://api.github.com/user"));
        single.policy.calls[0].add_address();
        let added = single.policy.calls[0].addresses[1].clone();
        assert_eq!((added.method.as_str(), added.url.as_str()), ("POST", "https://api.github.com/"));
        single.policy.calls[0].addresses[1].url = "https://api.github.com/repos/*/issues".into();
        assert_eq!(
            yaml(&single.to_yaml())["network"]["rules"][0]["call"],
            Value::Sequence(vec!["GET https://api.github.com/user".into(), "POST https://api.github.com/repos/*/issues".into()])
        );
        assert_eq!(single.check(), Ok(()));
        for _ in 0..cdsbx_spec::network::MAX_ADDRESSES {
            single.policy.calls[0].add_address();
        }
        assert_eq!(single.policy.calls[0].addresses.len(), cdsbx_spec::network::MAX_ADDRESSES, "no more than the engine reads");

        // Calls of one name name their addresses together: two of them are not one address either.
        let mut twice = Recipe::parse("network:\n  mode: rules\n  rules:\n    - {call: GET https://a.org/x, as: A}\n    - {call: GET https://a.org/y, as: A}\n").unwrap();
        assert!(!twice.policy.calls[0].exact(&twice.policy.calls));
        twice.policy.calls.pop();
        assert!(twice.policy.calls[0].exact(&twice.policy.calls));
    }

    #[test]
    fn what_is_wrong_with_a_call_is_pinned_to_the_address_that_it_is_about() {
        let text = "network:\n  mode: rules\n  rules:\n    - call: [GET https://api.github.com/user, POST https://api.github.com/x]\n      as: GITHUB\n";
        let mut recipe = Recipe::parse(text).unwrap();
        let found = |recipe: &Recipe| recipe.policy.issues(policy::Mode::Hybrid, &[]).into_iter().filter(|i| i.call == Some(0)).collect::<Vec<_>>();
        assert!(found(&recipe).is_empty());

        recipe.policy.calls[0].addresses[1].url = "https://uploads.github.com/x".into();
        let other_host = found(&recipe);
        assert_eq!(other_host.len(), 1, "{other_host:?}");
        assert_eq!(other_host[0].row, Some(1));
        assert!(other_host[0].text.contains("a call has one host: this one is uploads.github.com, the first is api.github.com"), "{}", other_host[0].text);

        recipe.policy.calls[0].addresses[1].url = "https://api.github.com/x".into();
        recipe.policy.calls[0].addresses[0].method = String::new();
        let no_method = found(&recipe);
        assert_eq!((no_method.len(), no_method[0].row), (1, Some(0)), "{no_method:?}");
        assert_eq!(no_method[0].text, "choose the methods of this address");

        recipe.policy.calls[0].addresses[0].method = "FETCH".into();
        let unknown = found(&recipe);
        assert_eq!(unknown[0].row, Some(0));
        assert!(unknown[0].text.contains("is not a method"), "what the engine says, when it says more than the card can: {}", unknown[0].text);

        recipe.policy.calls[0].addresses = vec![policy::Address { method: "GET".into(), url: "http://api.github.com/x".into() }];
        let one = found(&recipe);
        assert_eq!(one[0].row, Some(0), "the only address is the one that the engine means, written as text or not");
        assert!(one[0].text.contains("a call is an https:// URL"), "{}", one[0].text);

        recipe.policy.calls[0].addresses.clear();
        let none = found(&recipe);
        assert_eq!(none[0].row, None);
        assert!(none[0].text.contains("a call names 1 to 32 addresses"), "{}", none[0].text);

        let not_text = Recipe::parse("network:\n  mode: rules\n  rules:\n    - call: [{a: b}]\n      as: X\n").unwrap();
        assert!(matches!(not_text.network, Net::Advanced(_)), "a mapping is no address: the policy stays as written, for the YAML editor");
    }

    #[test]
    fn a_credential_gives_a_call_its_addresses_and_offers_the_rest() {
        let mut policy = policy::Policy::default();
        policy.calls.push(policy::Call::new());
        let scope = |methods: &str, address: &str| (methods.to_owned(), address.to_owned());
        let github = [
            scope("GET", "https://api.github.com/user"),
            scope("", "https://api.github.com/repos/*/issues/**"),
            scope("GET", "https://uploads.github.com/**"),
        ];
        let texts = |call: &policy::Call| call.addresses.iter().map(policy::Address::text).collect::<Vec<_>>();
        policy.pick_credential(0, "github", &github);
        assert_eq!(policy.calls[0].name, "GITHUB");
        assert_eq!(
            texts(&policy.calls[0]),
            ["GET https://api.github.com/user", "GET https://api.github.com/repos/*/issues/**"],
            "the scopes on the first host; a scope for every method starts with reading"
        );

        // Another scope on the host is another address; on another host it is a call of its own, with the same credential.
        policy.add_scope(0, "POST|PUT", "https://api.github.com/repos/*/*/pulls/**");
        assert_eq!(policy.calls[0].addresses.len(), 3);
        assert_eq!(policy.calls[0].addresses[2].text(), "POST|PUT https://api.github.com/repos/*/*/pulls/**");
        policy.add_scope(0, "GET", "https://uploads.github.com/**");
        assert_eq!(policy.calls.len(), 2);
        let other = &policy.calls[1];
        assert_eq!((other.credential.as_str(), other.name.as_str(), texts(other)), ("github", "GITHUB_UPLOADS", vec!["GET https://uploads.github.com/**".to_owned()]));
        assert_eq!(policy.calls[0].name, "GITHUB", "the first call keeps its name");

        // What was written is not widened by a pick, and a credential that names no scope leaves the card as it is.
        let mut written = policy::Call::new();
        written.addresses[0].url = "https://api.example.org/v1/run".into();
        policy.calls.push(written);
        policy.pick_credential(2, "github", &github);
        assert_eq!(texts(&policy.calls[2]), ["POST https://api.example.org/v1/run"]);
        policy.calls.push(policy::Call::new());
        policy.pick_credential(3, "model-api", &[]);
        assert_eq!((policy.calls[3].credential.as_str(), policy.calls[3].name.as_str()), ("model-api", "MODEL_API"));
        assert_eq!(policy.calls[3].addresses, vec![policy::Address::new()], "no scope, no address to begin with");

        let mut row = policy::Address::new();
        row.type_url("get|post https://api.example.org/v1/**");
        assert_eq!((row.method.as_str(), row.url.as_str()), ("GET|POST", "https://api.example.org/v1/**"), "methods typed in front are picked, in order");
        row.type_url("https://api.example.org/v2");
        assert_eq!((row.method.as_str(), row.url.as_str()), ("GET|POST", "https://api.example.org/v2"));
        row.type_url("DELETE https://api.example.org/v3");
        assert_eq!(row.methods(), ["GET", "POST", "DELETE"]);
    }

    #[test]
    fn bearer_is_gone_and_the_finding_says_what_to_write() {
        let old = "network:\n  mode: rules\n  rules:\n    - {call: POST https://api.example.org/v1/run, as: MODEL, bearer: dev}\n";
        let recipe = Recipe::parse(old).unwrap();
        let error = recipe.check().unwrap_err();
        assert!(error.contains("`bearer` is gone") && error.contains("credential: github"), "{error}");
        // The retired services mode is no longer read as calls: it stays as written, for the YAML editor.
        let services = "network:\n  mode: services\n  services:\n    - {name: MODEL, domain: api.example.org, path: /v1/run, method: POST}\n";
        let recipe = Recipe::parse(services).unwrap();
        assert_eq!(recipe.network, Net::Advanced("services".into()));
        assert_eq!(yaml(&recipe.to_yaml()), yaml(services));
    }

    #[test]
    fn rules_has_two_older_spellings_and_takes_a_single_domain() {
        for mode in ["rules", "advanced", "hybrid"] {
            let recipe = Recipe::parse(&format!("network:\n  mode: {mode}\n  domains: a.example.org\n")).unwrap();
            assert_eq!(recipe.network, Net::Policy(policy::Mode::Hybrid), "{mode}");
            assert_eq!(recipe.domains, ["a.example.org"]);
            assert!(recipe.to_yaml().contains("  mode: rules\n  domains: [a.example.org]"), "{}", recipe.to_yaml());
        }
        let list = Recipe::parse("network:\n  mode: allowlist\n  domains: a.example.org\n").unwrap();
        assert_eq!((list.network, list.domains), (Net::Allowlist, vec!["a.example.org".to_owned()]));
    }

    #[test]
    fn a_rule_that_cannot_be_read_stays_as_written_and_the_findings_say_where() {
        let bad = "network:\n  mode: rules\n  rules:\n    - allow: api.github.com\n";
        let recipe = Recipe::parse(bad).unwrap();
        assert_eq!(recipe.network, Net::Advanced("rules".into()));
        assert_eq!(recipe.to_yaml(), bad.trim_end());
        let found = diagnose(bad);
        let first = found.first().expect("a finding");
        assert_eq!((first.path.as_str(), first.line), ("network.rules[0].allow", Some(4)));
        assert!(first.message.contains("expected a URL"), "{}", first.message);
        assert!(diagnose("network:\n  mode: rulez\n").iter().any(|d| d.hint.as_deref().is_some_and(|h| h.contains("rules"))));
        assert!(diagnose(FLUENT).is_empty() && diagnose("description: x").is_empty() && diagnose("a: [").is_empty());
    }

    #[test]
    fn new_rules_are_written_the_short_way_and_any_has_its_own_template() {
        use policy::{Mode, Template};
        let mut recipe = Recipe::parse("network:\n  mode: rules\n  domains: [github.com]\n").unwrap();
        let mut ads = Template::DenyDomains.rule();
        ads.domains.push("ads.example.org".into());
        recipe.policy.rules.push(ads);
        recipe.policy.rules.push(Template::Any.rule());
        let written = recipe.to_yaml();
        assert!(written.contains("    - deny: any://ads.example.org\n    - allow: any"), "{written}");
        assert_eq!(recipe.check(), Ok(()));
        let warnings: Vec<_> = recipe.policy.issues(Mode::Hybrid, &recipe.domains).into_iter().filter(|i| i.warning).collect();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].text.contains("every address"), "{}", warnings[0].text);
        assert!(Recipe::parse(&written).unwrap().policy.rules.iter().all(|r| r.short));
        assert!(Template::for_mode(Mode::Hybrid).contains(&Template::Any));
    }
}
