//! A snapshot of the editable settings, not a substitute for the engine's full inspect response.

use crate::{split_image, valid_object_name, ContainerCreate, ContainerSummary};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ContainerTemplate {
    pub id: String,
    pub config: ContainerCreate,
    /// Preserve device configurations the GPU picker cannot round-trip.
    #[serde(default)]
    pub gpu_locked: bool,
    /// Settings we can't safely transfer. In-place changes can still be made.
    pub recreate_blocker: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ContainerEdit {
    pub source: ContainerTemplate,
    pub config: ContainerCreate,
    pub duplicate: bool,
}

#[derive(Default, Debug, PartialEq)]
pub struct ContainerChanges {
    pub live: Vec<&'static str>,
    pub recreate: Vec<&'static str>,
}

pub fn managed_container_name(name: &str) -> bool {
    matches!(name, "cd-k3s" | "cd-k3s-previous") || name.starts_with("cd-s2s-") || name.starts_with("buildx_buildkit_")
}

fn compose_label(key: &str) -> bool {
    key.starts_with("com.docker.compose.")
}

impl ContainerTemplate {
    pub fn duplicate(&self, containers: &[ContainerSummary]) -> ContainerCreate {
        let mut copy = self.config.clone();
        let base = format!("{}-copy", copy.name);
        copy.name = base.clone();
        let mut n = 2;
        while containers.iter().any(|c| c.name == copy.name) {
            copy.name = format!("{base}-{n}");
            n += 1;
        }
        for port in &mut copy.ports {
            port.host_port = 0;
        }
        copy.labels.retain(|key, _| !compose_label(key));
        copy.auto_remove = false;
        if copy.mounts.iter().any(|m| !m.read_only) {
            copy.start = false;
        }
        copy
    }
}

impl ContainerEdit {
    /// Both sides classify the same fields. Never trust a UI decision to replace a container.
    pub fn changes(&self) -> Result<ContainerChanges, String> {
        let old = &self.source.config;
        let new = &self.config;
        if !valid_object_name(&new.name) || managed_container_name(&new.name) {
            return Err("Choose a valid, non-reserved container name.".into());
        }
        if !self.duplicate && old.labels.keys().any(|k| compose_label(k)) {
            return Err("Edit this service in its Compose project instead.".into());
        }
        if new.labels.keys().any(|k| compose_label(k)) {
            return Err("Compose labels belong to a Compose project.".into());
        }
        if !self.duplicate && old.start != new.start {
            return Err("Start or stop the container separately.".into());
        }
        if self.source.gpu_locked && old.gpus != new.gpus {
            return Err("This container uses custom device settings. Keep its existing GPUs.".into());
        }
        let mut changes = ContainerChanges::default();
        for (changed, field, live) in [
            (old.name != new.name, "Name", true),
            (old.restart != new.restart, "Restart policy", true),
            (old.cpus != new.cpus, "CPU limit", new.cpus > 0.0),
            (old.memory_mb != new.memory_mb, "Memory limit", new.memory_mb > 0),
            (old.image != new.image || new.pull_always, "Image", false),
            (old.command != new.command, "Command", false),
            (old.entrypoint != new.entrypoint, "Entrypoint", false),
            (old.ports != new.ports, "Published ports", false),
            (old.mounts != new.mounts, "Volumes and folders", false),
            (old.env != new.env, "Environment variables", false),
            (old.network != new.network, "Network", false),
            (old.gpus != new.gpus, "GPU devices", false),
            (old.working_dir != new.working_dir, "Working directory", false),
            (old.user != new.user, "User", false),
            (old.interactive != new.interactive, "Terminal", false),
            (old.auto_remove != new.auto_remove, "Auto-remove", false),
            (old.labels != new.labels, "Labels", false),
        ] {
            if changed {
                if live {
                    changes.live.push(field)
                } else {
                    changes.recreate.push(field)
                }
            }
        }
        if self.duplicate || !changes.recreate.is_empty() {
            if let Some(reason) = &self.source.recreate_blocker {
                return Err(reason.clone());
            }
            if !self.duplicate && (old.auto_remove || new.auto_remove) {
                return Err("Auto-remove containers cannot be safely replaced. Duplicate instead.".into());
            }
            if self.duplicate && old.name == new.name {
                return Err("Give the duplicate a different name.".into());
            }
            new.validate()?;
        } else {
            if changes.live.is_empty() {
                return Err("No settings have changed.".into());
            }
            // Unrelated advanced Docker settings need not be representable to rename or update.
            ContainerCreate {
                image: old.image.clone(),
                restart: new.restart.clone(),
                auto_remove: new.auto_remove,
                cpus: new.cpus,
                memory_mb: new.memory_mb,
                ..Default::default()
            }
            .validate()?;
        }
        Ok(changes)
    }

    pub fn check_conflicts(&self, containers: &[ContainerSummary]) -> Result<(), String> {
        for c in containers.iter().filter(|c| self.duplicate || c.id != self.source.id) {
            if c.name == self.config.name {
                return Err(format!("{} is already in use. Choose another name.", c.name));
            }
            if !matches!(c.state.as_str(), "running" | "paused" | "restarting") {
                continue;
            }
            for p in self.config.ports.iter().filter(|p| p.host_port != 0) {
                if c.ports.iter().any(|b| {
                    b.public_port == Some(p.host_port)
                        && b.proto == p.proto()
                        && (matches!(p.host_ip.as_str(), "" | "0.0.0.0" | "::") || matches!(b.ip.as_str(), "" | "0.0.0.0" | "::") || b.ip == p.host_ip)
                }) {
                    return Err(format!("Host port {}/{} is used by {}. Leave it blank for a free port.", p.host_port, p.proto(), c.name));
                }
            }
        }
        Ok(())
    }
}

pub fn commit_target(reference: &str) -> Result<(String, String), String> {
    let (repo, tag) = split_image(reference);
    if reference.contains('@')
        || repo.is_empty()
        || repo.chars().any(char::is_whitespace)
        || tag.is_empty()
        || tag.len() > 128
        || tag.starts_with(['.', '-'])
        || !tag.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err("Enter an image repository and optional tag, not a digest.".into());
    }
    Ok((repo, tag))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PortMapping, PortSpec};

    fn source() -> ContainerTemplate {
        let config = ContainerCreate {
            name: "web".into(),
            image: "nginx".into(),
            start: true,
            ports: vec![PortSpec { host_port: 8080, container_port: 80, ..Default::default() }],
            ..Default::default()
        };
        ContainerTemplate { id: "a".into(), config, ..Default::default() }
    }

    #[test]
    fn live_and_replacement_changes_are_distinct() {
        let source = source();
        let mut edit = ContainerEdit { config: source.config.clone(), source, duplicate: false };
        assert!(edit.changes().is_err());
        edit.config.name = "app".into();
        edit.config.restart = "always".into();
        edit.config.memory_mb = 256;
        assert_eq!(edit.changes().unwrap().live, ["Name", "Restart policy", "Memory limit"]);
        edit.config.ports.clear();
        assert_eq!(edit.changes().unwrap().recreate, ["Published ports"]);
        edit.source.config.auto_remove = true;
        assert!(edit.changes().is_err());
        edit.source.config.labels.insert("com.docker.compose.project".into(), "shop".into());
        assert!(edit.changes().unwrap_err().contains("Compose"));
    }

    #[test]
    fn duplicate_detaches_compose_and_avoids_conflicts() {
        let mut source = source();
        source.config.labels.insert("com.docker.compose.project".into(), "shop".into());
        let containers = [ContainerSummary {
            name: "web-copy".into(),
            state: "running".into(),
            ports: vec![PortMapping { public_port: Some(8080), proto: "tcp".into(), ..Default::default() }],
            ..Default::default()
        }];
        let mut edit = ContainerEdit { config: source.duplicate(&containers), source, duplicate: true };
        assert_eq!(edit.config.name, "web-copy-2");
        assert!(edit.config.labels.is_empty());
        assert_eq!(edit.config.ports[0].host_port, 0);
        edit.changes().unwrap();
        edit.check_conflicts(&containers).unwrap();
        edit.config.ports[0].host_port = 8080;
        assert!(edit.check_conflicts(&containers).is_err());
        edit.config.ports[0].proto = "udp".into();
        edit.check_conflicts(&containers).unwrap();
    }

    #[test]
    fn commit_targets_distinguish_registry_ports_and_tags() {
        assert_eq!(commit_target("localhost:5000/app").unwrap(), ("localhost:5000/app".into(), "latest".into()));
        assert!(commit_target("app@sha256:123").is_err());
        assert!(commit_target("app:").is_err());
    }
}
