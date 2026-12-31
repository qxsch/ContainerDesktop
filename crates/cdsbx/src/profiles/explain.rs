//! `cdsbx plan`: the sandbox that a file resolves to, value by value, and where each value comes from.
use super::{plan_id, read_yaml, Project, ProjectPlan};
use crate::{Host, LiveMounts, Policy, Profile};
use anyhow::Result;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

/// Where a value of the effective sandbox comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// Written in the sandbox file.
    Here,
    /// Inherited from the profile that the file names.
    Profile,
    /// Neither says it: the default of the base image (`base`, `dev` or `docker`).
    Default,
}

#[derive(Clone, Debug, Serialize)]
pub struct Setting {
    /// Such as `resources.cpus`, `environment.KEY` or `mounts[0]`.
    pub path: String,
    pub value: Value,
    pub from: Origin,
}

#[derive(Debug)]
pub struct Explained {
    pub plan: ProjectPlan,
    pub file: PathBuf,
    /// The profile the file names.
    pub profile: String,
    /// The base image under it.
    pub base: Profile,
    pub settings: Vec<Setting>,
    /// What the network allows, in words.
    pub network: Vec<String>,
}

fn size(mib: u64) -> String {
    if mib % 1024 == 0 {
        format!("{}GiB", mib / 1024)
    } else {
        format!("{mib}MiB")
    }
}

/// Seconds in the largest unit that divides them: 7200 is `2h`.
pub fn duration(secs: u64) -> String {
    for (unit, scale) in [("d", 86400), ("h", 3600), ("m", 60)] {
        if secs % scale == 0 {
            return format!("{}{unit}", secs / scale);
        }
    }
    format!("{secs}s")
}

fn origin(here: bool, inherited: bool) -> Origin {
    if here {
        Origin::Here
    } else if inherited {
        Origin::Profile
    } else {
        Origin::Default
    }
}

/// The mode as a file says it today: every engine form of rules mode, and the retired modes that load as it, is `rules`.
fn mode(policy: &Policy) -> &'static str {
    match policy {
        Policy::Hybrid(_) | Policy::Services(_) | Policy::Brokered(_) | Policy::Firewall(_) => "rules",
        other => other.mode(),
    }
}

impl Host {
    /// [`Host::plan`], explained: every effective value with where it comes from. The plan, and so its hash, is the
    /// one `plan` returns.
    pub fn explain(&self, path: &Path) -> Result<Explained> {
        let plan = self.plan(path)?;
        let file = path.canonicalize()?;
        let project: Project = read_yaml(&file)?;
        let parent = self.profile(&project.profile)?;
        let c = &plan.config;
        let mut settings = Vec::new();
        let mut set = |path: &str, value: Value, from: Origin| {
            settings.push(Setting { path: path.into(), value, from });
        };
        set("name", json!(plan.name), Origin::Here);
        set("profile", json!(project.profile), Origin::Here);
        let (own, inherited) = (&project.resources, &parent.resources);
        set("resources.cpus", json!(c.cpus()), origin(own.cpus.is_some(), inherited.cpus.is_some()));
        set(
            "resources.memory",
            json!(size(c.memory_mib())),
            origin(own.memory_mib.is_some(), inherited.memory_mib.is_some()),
        );
        set(
            "resources.disk",
            json!(size(c.disk_bytes() >> 20)),
            origin(own.disk_mib.is_some(), inherited.disk_mib.is_some()),
        );
        let runtime = &project.runtime;
        let command = if c.command.is_empty() { Value::Null } else { json!(c.command) };
        set("runtime.command", command, origin(runtime.command.is_some(), !parent.command.is_empty()));
        if let Some(user) = &c.user {
            set("runtime.user", json!(user), origin(runtime.user.is_some(), true));
        }
        if let Some(workdir) = &c.workdir {
            set("runtime.workdir", json!(workdir), origin(runtime.workdir.is_some(), true));
        }
        if let Some(agent) = &c.agent {
            set("runtime.agent", json!(agent), origin(runtime.agent.is_some(), true));
        }
        if c.live_mounts != LiveMounts::Deny {
            set("runtime.liveMounts", serde_json::to_value(c.live_mounts)?, Origin::Profile);
        }
        for (key, value) in &c.env {
            set(&format!("environment.{key}"), json!(value), origin(project.environment.contains_key(key), true));
        }
        if let Some(source) = &c.workspace {
            set("workspace.source", json!(source), Origin::Here);
            set("workspace.mode", json!(if c.git_clone { "clone" } else { "copy" }), Origin::Here);
        }
        let access = |writable: bool| if writable { "read-write" } else { "read-only" };
        for mount in c.mounts.iter().filter(|m| m.guest == "/workspace") {
            set("workspace.source", json!(mount.host), Origin::Here);
            set("workspace.mode", json!(access(mount.writable)), Origin::Here);
        }
        for (i, mount) in c.mounts.iter().filter(|m| m.guest != "/workspace").enumerate() {
            let value = json!({"source": mount.host, "target": mount.guest, "mode": access(mount.writable)});
            set(&format!("mounts[{i}]"), value, Origin::Here);
        }
        let network = origin(project.network.is_some(), !matches!(parent.network, Policy::None));
        set("network.mode", json!(mode(&c.network)), network);
        if let Policy::Allowlist(domains) | Policy::Denylist(domains) = &c.network {
            set("network.domains", json!(domains), network);
        }
        set("lockdown", json!(c.lockdown), origin(project.lockdown, parent.lockdown));
        for (i, port) in c.publish.iter().enumerate() {
            set(&format!("publish[{i}]"), json!({"host": port.host, "guest": port.guest, "protocol": "tcp"}), Origin::Here);
        }
        for (port, alias) in &c.publish_auth {
            set(&format!("publishAuth.{port}"), json!(alias), Origin::Here);
        }
        let (pause, stop) = project.timers()?;
        set(
            "idle.pause",
            c.idle_pause_secs.map(duration).into(),
            origin(pause.is_some(), parent.idle_pause_secs.is_some()),
        );
        set(
            "idle.stop",
            c.idle_stop_secs.map(duration).into(),
            origin(stop.is_some(), parent.idle_stop_secs.is_some()),
        );
        if !c.required_https.is_empty() {
            set("requiredHttps", json!(c.required_https), Origin::Profile);
        }
        Ok(Explained {
            network: c.network.describe(),
            base: c.profile,
            plan,
            file,
            profile: project.profile,
            settings,
        })
    }
}

/// A YAML scalar that reads back as the same string.
fn scalar(text: &str) -> String {
    let plain = !text.is_empty()
        && text.trim() == text
        && (text.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '/' || c == '.')
            || (text.starts_with('-') && text.len() > 1 && !text[1..].starts_with(' ')))
        && text.chars().all(|c| c.is_ascii_alphanumeric() || " _./@+-".contains(c))
        && text.parse::<f64>().is_err()
        && !matches!(
            text.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "y" | "n" | "~"
        );
    if plain {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "''"))
    }
}

/// A value in YAML flow style, on one line. Mappings list `source`, `target`, `mode`, `host` and `guest` first.
pub fn flow(value: &Value) -> String {
    const FIRST: [&str; 5] = ["source", "target", "mode", "host", "guest"];
    match value {
        Value::Null => "~".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => scalar(s),
        Value::Array(items) => format!("[{}]", items.iter().map(flow).collect::<Vec<_>>().join(", ")),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by_key(|k| (FIRST.iter().position(|f| f == k).unwrap_or(FIRST.len()), k.as_str()));
            let pairs: Vec<String> = keys.iter().map(|k| format!("{}: {}", scalar(k), flow(&map[k.as_str()]))).collect();
            format!("{{{}}}", pairs.join(", "))
        }
    }
}

/// `resources.cpus` is `("resources", Some("cpus"))`, `mounts[0]` is `("mounts", None)` and so is `name`.
fn split(path: &str) -> (&str, Option<&str>) {
    if let Some((top, key)) = path.split_once('.') {
        return (top, Some(key));
    }
    (path.split('[').next().unwrap_or(path), None)
}

impl Explained {
    fn label(&self, from: Origin) -> String {
        match from {
            Origin::Here => "set here".into(),
            Origin::Profile => format!("from {}", self.profile),
            Origin::Default => "default".into(),
        }
    }

    /// The effective sandbox as YAML, each value followed by `# set here`, `# from PROFILE` or `# default`.
    /// Values only a profile can set are shown as comments, and the network as its mode and a summary.
    pub fn yaml(&self) -> String {
        const PROFILE_ONLY: [&str; 2] = ["requiredHttps", "runtime.liveMounts"];
        let line = |text: String, comment: &str| format!("{text:<40} # {comment}\n");
        let file = self.file.display().to_string();
        let mut out = format!(
            "# The sandbox that {} resolves to. After each value: where it comes from; `default` is the {} image's.\n\
             version: 1\nkind: Sandbox\n",
            file.strip_prefix(r"\\?\").unwrap_or(&file),
            self.base.name()
        );
        let mut i = 0;
        while i < self.settings.len() {
            let (top, _) = split(&self.settings[i].path);
            let group: Vec<&Setting> = self.settings[i..]
                .iter()
                .take_while(|s| split(&s.path).0 == top)
                .collect();
            i += group.len();
            let first = group[0];
            if group.len() == 1 && first.path == top {
                let hide = if PROFILE_ONLY.contains(&top) { "# " } else { "" };
                out.push_str(&line(format!("{hide}{top}: {}", flow(&first.value)), &self.label(first.from)));
                continue;
            }
            out.push_str(&format!("{top}:\n"));
            for s in &group {
                let hide = if PROFILE_ONLY.contains(&s.path.as_str()) { "# " } else { "" };
                let text = match split(&s.path) {
                    (_, Some(key)) => format!("  {hide}{}: {}", scalar(key), flow(&s.value)),
                    (_, None) => format!("  - {}", flow(&s.value)),
                };
                out.push_str(&line(text, &self.label(s.from)));
            }
            if top == "network" {
                for words in &self.network {
                    out.push_str(&format!("  # {words}\n"));
                }
            }
        }
        out
    }

    /// The effective values as one document, where each comes from by path, and the plan.
    pub fn json(&self, approved: bool) -> Result<Value> {
        let mut effective = Map::new();
        effective.insert("version".into(), 1.into());
        effective.insert("kind".into(), "Sandbox".into());
        let mut sources = Map::new();
        for s in &self.settings {
            sources.insert(s.path.clone(), serde_json::to_value(s.from)?);
            match split(&s.path) {
                (top, Some(key)) => {
                    let section = effective.entry(top).or_insert_with(|| Value::Object(Map::new()));
                    if let Value::Object(section) = section {
                        section.insert(key.into(), s.value.clone());
                    }
                }
                (top, None) if s.path != top => {
                    let list = effective.entry(top).or_insert_with(|| Value::Array(Vec::new()));
                    if let Value::Array(list) = list {
                        list.push(s.value.clone());
                    }
                }
                (top, None) => {
                    effective.insert(top.into(), s.value.clone());
                }
            }
        }
        let file = self.file.display().to_string();
        Ok(json!({
            "file": file.strip_prefix(r"\\?\").unwrap_or(&file),
            "name": self.plan.name,
            "profile": self.profile,
            "base": self.base.name(),
            "effective": effective,
            "sources": sources,
            "network": self.network,
            "approved": approved,
            "planSha256": plan_id(&self.plan)?,
            "config": self.plan.config,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_read_back_as_written() {
        for text in ["dev", "GitHub Copilot CLI", "C:\\work\\app", "true", "8080", "", "it's", "*.example.org", "/bin/sh", "off"] {
            let yaml = format!("v: {}", scalar(text));
            let back: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(back["v"].as_str(), Some(text), "{yaml}");
        }
        assert_eq!(
            flow(&json!({"host": 8080, "mode": "read-only", "argv": ["/bin/sh", "-i"]})),
            "{mode: read-only, host: 8080, argv: [/bin/sh, -i]}"
        );
        let units: Vec<String> = [900, 7200, 90, 86400].map(duration).into();
        assert_eq!(units, ["15m", "2h", "90s", "1d"]);
    }
}
