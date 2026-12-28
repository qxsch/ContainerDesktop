//! Creating containers and volumes: what the dialogs send, and the checks both sides share.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Whether the engine accepts `name` for a container or a volume.
pub fn valid_object_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.len() >= 2
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Splits an image reference into the repository and the tag (or digest) that gets pulled.
/// A reference without either pulls `latest`, like `docker pull` does.
pub fn split_image(reference: &str) -> (String, String) {
    // A colon before the last slash belongs to a registry port (`localhost:5000/app`).
    fn tag_at(text: &str) -> Option<usize> {
        let colon = text.rfind(':')?;
        (!text[colon..].contains('/')).then_some(colon)
    }
    let reference = reference.trim();
    if let Some((name, digest)) = reference.split_once('@') {
        let name = tag_at(name).map_or(name, |at| &name[..at]);
        return (name.to_string(), digest.to_string());
    }
    match tag_at(reference) {
        Some(at) => (reference[..at].to_string(), reference[at + 1..].to_string()),
        None => (reference.to_string(), "latest".to_string()),
    }
}

/// How the engine names an image, so that `nginx` and `docker.io/library/nginx:latest` compare equal.
pub fn canonical_image(reference: &str) -> String {
    let (repository, tag) = split_image(reference);
    let repository = repository.strip_prefix("docker.io/").unwrap_or(&repository);
    let repository = repository.strip_prefix("library/").unwrap_or(repository);
    format!("{repository}:{tag}")
}

/// Splits a command line the way a shell would: spaces separate words, quotes group them.
pub fn split_command(text: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    // A pair of quotes is a word even when nothing is inside.
    let mut open = false;
    let mut quote: Option<char> = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => match chars.next() {
                Some(next @ ('"' | '\\' | '$' | '`')) => word.push(next),
                Some(next) => {
                    word.push('\\');
                    word.push(next);
                }
                None => return Err("The command ends with a backslash.".to_string()),
            },
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                open = true;
            }
            (None, '\\') => match chars.next() {
                Some(next) => {
                    word.push(next);
                    open = true;
                }
                None => return Err("The command ends with a backslash.".to_string()),
            },
            (None, c) if c.is_whitespace() => {
                if open {
                    words.push(std::mem::take(&mut word));
                    open = false;
                }
            }
            (None, c) => {
                word.push(c);
                open = true;
            }
        }
    }
    if quote.is_some() {
        return Err("The command has a quote that is never closed.".to_string());
    }
    if open {
        words.push(word);
    }
    Ok(words)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct VolumeCreate {
    /// Empty lets the engine pick a name.
    pub name: String,
    /// Empty means `local`.
    pub driver: String,
    pub labels: BTreeMap<String, String>,
    pub options: BTreeMap<String, String>,
}

impl VolumeCreate {
    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if !name.is_empty() && !valid_object_name(name) {
            return Err("A volume name uses letters, digits and _ . - (at least 2 characters, starting with a letter or digit).".to_string());
        }
        if crate::is_save_point_volume(name) || self.labels.contains_key(crate::labels::SAVEPOINT) {
            return Err("That volume name or label is reserved for save points.".into());
        }
        if self.driver.trim().chars().any(char::is_whitespace) {
            return Err("A driver name has no spaces.".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MountKind {
    /// A named volume managed by the engine.
    #[default]
    Volume,
    /// A folder on this machine.
    Bind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MountSpec {
    pub kind: MountKind,
    /// The volume name, or the folder for a bind mount.
    pub source: String,
    /// Where it appears inside the container.
    pub target: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PortSpec {
    /// The address to listen on; empty means every address.
    pub host_ip: String,
    /// 0 lets the engine pick a free port.
    pub host_port: u16,
    pub container_port: u16,
    /// `tcp` (also when empty), `udp` or `sctp`.
    pub proto: String,
}

impl PortSpec {
    pub fn proto(&self) -> &str {
        if self.proto.is_empty() { "tcp" } else { &self.proto }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct EnvSpec {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ContainerCreate {
    pub image: String,
    /// Empty lets the engine pick a name.
    pub name: String,
    /// Replaces the image's command; split like a shell does.
    pub command: String,
    /// Replaces the image's entrypoint; split like a shell does.
    pub entrypoint: String,
    pub ports: Vec<PortSpec>,
    pub env: Vec<EnvSpec>,
    pub mounts: Vec<MountSpec>,
    /// A network name, `host` or `none`; empty means the default bridge.
    pub network: String,
    /// `no` (also when empty), `always`, `unless-stopped` or `on-failure`.
    pub restart: String,
    pub working_dir: String,
    pub user: String,
    /// 0 means no limit.
    pub memory_mb: u64,
    /// 0 means no limit.
    pub cpus: f64,
    /// A terminal with open stdin, which keeps shells such as `sh` and `bash` running.
    pub interactive: bool,
    /// Remove the container when it stops.
    pub auto_remove: bool,
    pub start: bool,
    /// Pull the image even when it is on this machine already.
    pub pull_always: bool,
    pub labels: BTreeMap<String, String>,
    /// GPUs for the container; none by default.
    #[serde(default)]
    pub gpus: crate::GpuRequest,
}

impl ContainerCreate {
    pub fn command_args(&self) -> Result<Vec<String>, String> {
        split_command(&self.command)
    }

    pub fn entrypoint_args(&self) -> Result<Vec<String>, String> {
        split_command(&self.entrypoint).map_err(|e| e.replace("command", "entrypoint"))
    }

    pub fn validate(&self) -> Result<(), String> {
        let image = self.image.trim();
        if image.is_empty() {
            return Err("Pick an image to run.".to_string());
        }
        if image.chars().any(char::is_whitespace) {
            return Err("An image name has no spaces.".to_string());
        }
        let name = self.name.trim();
        if !name.is_empty() && !valid_object_name(name) {
            return Err("A container name uses letters, digits and _ . - (at least 2 characters, starting with a letter or digit).".to_string());
        }
        self.command_args()?;
        self.entrypoint_args()?;

        let mut published: Vec<(&str, u16, &str)> = Vec::new();
        for port in &self.ports {
            if port.container_port == 0 {
                return Err("Every published port needs a container port.".to_string());
            }
            if !matches!(port.proto(), "tcp" | "udp" | "sctp") {
                return Err(format!("Port protocol {} is not tcp, udp or sctp.", port.proto()));
            }
            if port.host_port != 0 {
                let key = (port.host_ip.trim(), port.host_port, port.proto());
                if published.contains(&key) {
                    return Err(format!("Host port {}/{} is published twice.", port.host_port, port.proto()));
                }
                published.push(key);
            }
        }

        let mut named: Vec<&str> = Vec::new();
        for var in &self.env {
            let var_name = var.name.trim();
            if var_name.is_empty() {
                return Err("Every environment variable needs a name.".to_string());
            }
            if var_name.contains('=') {
                return Err(format!("The variable name {var_name} has an equals sign; put the value in the value field."));
            }
            if named.contains(&var_name) {
                return Err(format!("The variable {var_name} is set twice."));
            }
            named.push(var_name);
        }

        let mut targets: Vec<&str> = Vec::new();
        for mount in &self.mounts {
            let target = mount.target.trim();
            if !target.starts_with('/') {
                return Err(format!("The container path {} must start with /.", if target.is_empty() { "of a mount" } else { target }));
            }
            if mount.source.trim().is_empty() {
                return Err(match mount.kind {
                    MountKind::Volume => format!("Pick a volume for {target}."),
                    MountKind::Bind => format!("Give the folder to mount at {target}."),
                });
            }
            if mount.kind == MountKind::Volume && crate::is_save_point_volume(mount.source.trim()) {
                return Err("Restore the save point into a new volume before mounting it.".into());
            }
            if targets.contains(&target) {
                return Err(format!("Two mounts use {target}."));
            }
            targets.push(target);
        }

        if !self.working_dir.trim().is_empty() && !self.working_dir.trim().starts_with('/') {
            return Err("The working directory must start with /.".to_string());
        }
        if !matches!(self.restart.as_str(), "" | "no" | "always" | "unless-stopped" | "on-failure") {
            return Err(format!("{} is not a restart policy.", self.restart));
        }
        if self.auto_remove && !matches!(self.restart.as_str(), "" | "no") {
            return Err("A container that removes itself when it stops cannot restart as well.".to_string());
        }
        if self.memory_mb != 0 && self.memory_mb < 6 {
            return Err("The memory limit is at least 6 MB.".to_string());
        }
        if !self.cpus.is_finite() || self.cpus < 0.0 {
            return Err("The CPU limit is a number of CPUs, such as 1.5.".to_string());
        }
        if self.labels.keys().any(|k| k.trim().is_empty()) {
            return Err("A label needs a key.".to_string());
        }
        self.gpus.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ContainerCreated {
    pub id: String,
    pub name: String,
    pub started: bool,
    /// The image had to be pulled first.
    pub pulled: bool,
}

/// How far an image pull has come, summed over its layers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PullProgress {
    pub image: String,
    /// What the engine says it is doing, such as "Downloading" or "Extracting".
    pub status: String,
    pub current: u64,
    pub total: u64,
    pub layers: u32,
    pub layers_done: u32,
    pub done: bool,
}

impl PullProgress {
    /// The share of the download that is done, 0 to 100, when its size is known yet.
    pub fn percent(&self) -> Option<f64> {
        if self.done {
            Some(100.0)
        } else if self.total > 0 {
            Some((self.current as f64 / self.total as f64 * 100.0).clamp(0.0, 100.0))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str) -> Vec<String> {
        split_command(text).unwrap()
    }

    fn run(image: &str) -> ContainerCreate {
        ContainerCreate { image: image.to_string(), start: true, ..Default::default() }
    }

    #[test]
    fn images_split_into_repository_and_tag() {
        let split = |r: &str| split_image(r);
        assert_eq!(split("nginx"), ("nginx".into(), "latest".into()));
        assert_eq!(split("nginx:1.27"), ("nginx".into(), "1.27".into()));
        assert_eq!(split("localhost:5000/app"), ("localhost:5000/app".into(), "latest".into()));
        assert_eq!(split("localhost:5000/app:2"), ("localhost:5000/app".into(), "2".into()));
        assert_eq!(split("ghcr.io/acme/app@sha256:abc"), ("ghcr.io/acme/app".into(), "sha256:abc".into()));
        assert_eq!(split("app:1@sha256:abc"), ("app".into(), "sha256:abc".into()));
        assert_eq!(canonical_image("nginx"), canonical_image("docker.io/library/nginx:latest"));
        assert_eq!(canonical_image("docker.io/grafana/grafana:11"), "grafana/grafana:11");
        assert_ne!(canonical_image("nginx:1.27"), canonical_image("nginx"));
    }

    #[test]
    fn commands_split_like_a_shell() {
        assert_eq!(words("sleep 30"), ["sleep", "30"]);
        assert_eq!(words("  sh   -c  'echo hi there'  "), ["sh", "-c", "echo hi there"]);
        assert_eq!(words(r#"echo "say \"hi\"" a\ b"#), ["echo", r#"say "hi""#, "a b"]);
        assert_eq!(words(r#"printf '' x"#), ["printf", "", "x"]);
        assert!(words("").is_empty());
        assert!(split_command("echo 'open").unwrap_err().contains("quote"));
        assert!(split_command("echo \\").unwrap_err().contains("backslash"));
    }

    #[test]
    fn names_follow_the_engine_rules() {
        assert!(valid_object_name("web-1"));
        assert!(valid_object_name("a.b_c"));
        assert!(!valid_object_name("a"));
        assert!(!valid_object_name("-web"));
        assert!(!valid_object_name("my web"));
        assert!(VolumeCreate::default().validate().is_ok());
        assert!(VolumeCreate { name: "data!".into(), ..Default::default() }.validate().is_err());
    }

    #[test]
    fn ordinary_volumes_and_containers_cannot_claim_save_point_storage() {
        let reserved = "cdsp-0123456789abcdef";
        let mut volume = VolumeCreate { name: reserved.into(), ..Default::default() };
        assert!(volume.validate().is_err());
        volume.name = "cdsp-project".into();
        assert!(volume.validate().is_ok());
        volume.labels.insert(crate::labels::SAVEPOINT.into(), "1".into());
        assert!(volume.validate().is_err());
        let mut c = run("busybox");
        c.mounts.push(MountSpec { source: reserved.into(), target: "/data".into(), ..Default::default() });
        assert!(c.validate().unwrap_err().contains("save point"));
    }

    #[test]
    fn a_plain_run_is_valid_and_asks_for_the_image() {
        assert!(run("nginx").validate().is_ok());
        assert_eq!(run(" ").validate().unwrap_err(), "Pick an image to run.");
        assert!(run("my image").validate().is_err());
    }

    #[test]
    fn ports_environment_and_mounts_are_checked() {
        let port = |host, container| PortSpec { host_port: host, container_port: container, ..Default::default() };
        let mut c = run("nginx");
        c.ports = vec![port(8080, 80), port(8080, 81)];
        assert!(c.validate().unwrap_err().contains("8080/tcp"));
        c.ports = vec![port(0, 80), port(0, 80)];
        assert!(c.validate().is_ok());
        c.ports = vec![port(8080, 0)];
        assert!(c.validate().is_err());
        c.ports.clear();

        c.env = vec![EnvSpec { name: "A=1".into(), value: String::new() }];
        assert!(c.validate().unwrap_err().contains("equals"));
        c.env = vec![EnvSpec { name: "A".into(), value: "1".into() }, EnvSpec { name: "A".into(), value: "2".into() }];
        assert!(c.validate().unwrap_err().contains("twice"));
        c.env.clear();

        let mount = |source: &str, target: &str| MountSpec { source: source.into(), target: target.into(), ..Default::default() };
        c.mounts = vec![mount("data", "var/lib")];
        assert!(c.validate().unwrap_err().contains("start with /"));
        c.mounts = vec![mount("", "/data")];
        assert!(c.validate().unwrap_err().contains("Pick a volume"));
        c.mounts = vec![mount("a", "/data"), mount("b", "/data")];
        assert!(c.validate().unwrap_err().contains("Two mounts"));
        c.mounts = vec![mount("a", "/data"), mount("b", "/more")];
        assert!(c.validate().is_ok());
    }

    #[test]
    fn options_that_cannot_go_together_are_refused() {
        let mut c = run("nginx");
        c.auto_remove = true;
        c.restart = "always".into();
        assert!(c.validate().unwrap_err().contains("restart"));
        c.restart = "no".into();
        assert!(c.validate().is_ok());
        c.memory_mb = 2;
        assert!(c.validate().unwrap_err().contains("6 MB"));
        c.memory_mb = 512;
        c.cpus = -1.0;
        assert!(c.validate().is_err());
        c.cpus = 1.5;
        c.command = "sh -c 'x".into();
        assert!(c.validate().unwrap_err().contains("quote"));
        c.command.clear();
        c.entrypoint = "sh -c 'x".into();
        assert!(c.validate().unwrap_err().contains("entrypoint"));
    }

    #[test]
    fn a_gpu_request_is_part_of_the_check() {
        let mut c = run("nvidia/cuda");
        c.gpus = crate::GpuRequest { selection: crate::GpuSelection::All, ..Default::default() };
        assert!(c.validate().is_ok());
        c.gpus.selection = crate::GpuSelection::Count(0);
        assert!(c.validate().unwrap_err().contains("at least one GPU"));
        // A request from before GPUs existed has no field for them.
        let old: ContainerCreate = serde_json::from_str(&serde_json::to_string(&run("nginx")).unwrap().replace(r#","gpus":{"selection":{"kind":"none"},"capabilities":[],"path":"runtime"}"#, "")).unwrap();
        assert!(!old.gpus.is_requested());
    }

    #[test]
    fn pull_progress_reports_the_download_share() {
        let mut p = PullProgress { total: 200, current: 50, ..Default::default() };
        assert_eq!(p.percent(), Some(25.0));
        p.total = 0;
        assert_eq!(p.percent(), None);
        p.done = true;
        assert_eq!(p.percent(), Some(100.0));
    }
}
