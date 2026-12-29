//! Creating volumes and containers. A container's image is pulled first when the engine does not have it.

use crate::client::Engine;
use crate::networks::opt;
use anyhow::{anyhow, Result};
use bollard::errors::Error as DockerError;
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models as m;
use futures_util::StreamExt;
use std::collections::HashMap;
use std::time::{Duration, Instant};

mod lifecycle;

/// The engine's own words, without the transport details bollard puts around them.
pub(crate) fn said(e: DockerError) -> anyhow::Error {
    match e {
        DockerError::DockerResponseServerError { message, .. } => anyhow!(message),
        DockerError::DockerStreamError { error } => anyhow!(error),
        other => anyhow!("{other}"),
    }
}

/// A start error of a container that asked for GPUs, said as what to do about it.
fn gpu_error(req: &m::ContainerCreate, e: anyhow::Error) -> anyhow::Error {
    if req.gpus.is_requested() { crate::gpu::explain_start_error(e) } else { e }
}

/// A folder on this machine as the engine sees it: on Windows the engine runs in a Linux VM that has the Windows
/// drives under /mnt. On macOS the engine's VM shares the Mac's folders at the same paths, so only `~` needs expanding.
fn engine_path(path: &str) -> String {
    let path = path.trim();
    if !cfg!(windows) && (path == "~" || path.starts_with("~/")) {
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return format!("{}{}", home.to_string_lossy().trim_end_matches('/'), &path[1..]);
        }
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes.get(2), None | Some(b'\\' | b'/')) {
        let drive = bytes[0].to_ascii_lowercase() as char;
        let rest = path[2..].replace('\\', "/");
        let rest = rest.trim_matches('/');
        return if rest.is_empty() { format!("/mnt/{drive}") } else { format!("/mnt/{drive}/{rest}") };
    }
    path.to_string()
}

fn map_of(map: &std::collections::BTreeMap<String, String>) -> Option<HashMap<String, String>> {
    (!map.is_empty()).then(|| map.clone().into_iter().collect())
}

/// The create request the engine gets for what the dialog collected.
fn container_body(req: &m::ContainerCreate) -> Result<bm::ContainerCreateBody> {
    let command = req.command_args().map_err(|e| anyhow!(e))?;
    let entrypoint = req.entrypoint_args().map_err(|e| anyhow!(e))?;

    let mut exposed: HashMap<String, HashMap<(), ()>> = HashMap::new();
    let mut bindings: HashMap<String, Option<Vec<bm::PortBinding>>> = HashMap::new();
    for port in &req.ports {
        let key = format!("{}/{}", port.container_port, port.proto());
        exposed.insert(key.clone(), HashMap::new());
        bindings.entry(key).or_default().get_or_insert_with(Vec::new).push(bm::PortBinding {
            host_ip: opt(&port.host_ip),
            host_port: (port.host_port != 0).then(|| port.host_port.to_string()),
        });
    }

    let mounts: Vec<bm::Mount> = req
        .mounts
        .iter()
        .map(|mount| match mount.kind {
            m::MountKind::Volume => bm::Mount {
                typ: Some(bm::MountTypeEnum::VOLUME),
                source: Some(mount.source.trim().to_string()),
                target: Some(mount.target.trim().to_string()),
                read_only: Some(mount.read_only),
                ..Default::default()
            },
            m::MountKind::Bind => bm::Mount {
                typ: Some(bm::MountTypeEnum::BIND),
                source: Some(engine_path(&mount.source)),
                target: Some(mount.target.trim().to_string()),
                read_only: Some(mount.read_only),
                // Like -v, make the folder when it is not there yet.
                bind_options: Some(bm::MountBindOptions { create_mountpoint: Some(true), ..Default::default() }),
                ..Default::default()
            },
        })
        .collect();

    let host_config = bm::HostConfig {
        port_bindings: (!bindings.is_empty()).then_some(bindings),
        mounts: (!mounts.is_empty()).then_some(mounts),
        network_mode: opt(&req.network),
        restart_policy: (!matches!(req.restart.as_str(), "" | "no")).then(|| restart_policy(&req.restart)),
        auto_remove: req.auto_remove.then_some(true),
        memory: (req.memory_mb > 0).then(|| i64::try_from(req.memory_mb).unwrap_or(i64::MAX).saturating_mul(1 << 20)),
        nano_cpus: (req.cpus > 0.0).then(|| (req.cpus * 1e9).round() as i64),
        device_requests: crate::gpu::device_requests(&req.gpus),
        ..Default::default()
    };

    Ok(bm::ContainerCreateBody {
        image: Some(req.image.trim().to_string()),
        cmd: (!command.is_empty()).then_some(command),
        entrypoint: (!entrypoint.is_empty()).then_some(entrypoint),
        env: (!req.env.is_empty()).then(|| req.env.iter().map(|e| format!("{}={}", e.name.trim(), e.value)).collect()),
        working_dir: opt(&req.working_dir),
        user: opt(&req.user),
        tty: req.interactive.then_some(true),
        open_stdin: req.interactive.then_some(true),
        labels: map_of(&req.labels),
        exposed_ports: (!exposed.is_empty()).then_some(exposed),
        host_config: Some(host_config),
        ..Default::default()
    })
}

fn restart_policy(value: &str) -> bm::RestartPolicy {
    let name = match value {
        "always" => bm::RestartPolicyNameEnum::ALWAYS,
        "unless-stopped" => bm::RestartPolicyNameEnum::UNLESS_STOPPED,
        "on-failure" => bm::RestartPolicyNameEnum::ON_FAILURE,
        _ => bm::RestartPolicyNameEnum::NO,
    };
    bm::RestartPolicy { name: Some(name), maximum_retry_count: None }
}

/// How far one layer of a pull has come.
#[derive(Default)]
struct Layer {
    current: u64,
    total: u64,
    /// 0 queued, 1 downloading, 2 downloaded, 3 extracting, 4 done.
    stage: u8,
}

fn track(layers: &mut HashMap<String, Layer>, id: String, status: &str, detail: &bm::ProgressDetail) {
    // The containerd image store also reports blobs that are no layers, such as the image
    // configuration, and only ever says they are downloaded.
    if !layers.contains_key(&id) && matches!(status, "Verifying Checksum" | "Download complete") {
        return;
    }
    let layer = layers.entry(id).or_default();
    match status {
        "Downloading" => {
            layer.stage = 1;
            layer.current = detail.current.unwrap_or_default().max(0) as u64;
            layer.total = detail.total.unwrap_or_default().max(0) as u64;
        }
        "Verifying Checksum" | "Download complete" => {
            layer.stage = 2;
            layer.current = layer.total;
        }
        "Extracting" => {
            layer.stage = 3;
            layer.current = layer.total;
        }
        "Pull complete" | "Already exists" => {
            layer.stage = 4;
            layer.current = layer.total;
        }
        _ => {}
    }
}

fn summarize(image: &str, status: &str, layers: &HashMap<String, Layer>) -> m::PullProgress {
    let phase = match layers.values().map(|l| l.stage).min() {
        None => status.to_string(),
        Some(0 | 1) => "Downloading".to_string(),
        Some(2 | 3) => "Extracting".to_string(),
        Some(_) => "Finishing".to_string(),
    };
    m::PullProgress {
        image: image.to_string(),
        status: phase,
        current: layers.values().map(|l| l.current).sum(),
        total: layers.values().map(|l| l.total).sum(),
        layers: layers.len() as u32,
        layers_done: layers.values().filter(|l| l.stage == 4).count() as u32,
        done: false,
    }
}

const LAYER_STATUSES: [&str; 8] = ["Pulling fs layer", "Waiting", "Downloading", "Verifying Checksum", "Download complete", "Extracting", "Pull complete", "Already exists"];

impl Engine {
    pub async fn volume_create(&self, req: &m::VolumeCreate) -> Result<String> {
        req.validate().map_err(|e| anyhow!(e))?;
        // The engine would hand back the existing volume, which reads as a new, empty one.
        if !req.name.is_empty() {
            match self.docker().inspect_volume(&req.name).await {
                Ok(_) => return Err(anyhow!("A volume named {} already exists. Pick another name.", req.name)),
                Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => {}
                Err(e) => return Err(said(e)),
            }
        }
        let body = bm::VolumeCreateOptions {
            name: opt(&req.name),
            driver: opt(&req.driver),
            driver_opts: map_of(&req.options),
            labels: map_of(&req.labels),
            cluster_volume_spec: None,
        };
        Ok(self.docker().create_volume(body).await.map_err(said)?.name)
    }

    pub async fn pull_image(&self, reference: &str, report: &(impl Fn(m::PullProgress) + Send + Sync)) -> Result<()> {
        self.pull_with_auth(reference, None, report).await
    }

    pub(crate) async fn pull_with_auth(&self, reference: &str, credentials: Option<bollard::auth::DockerCredentials>, report: &(impl Fn(m::PullProgress) + Send + Sync)) -> Result<()> {
        let (repository, tag) = m::split_image(reference);
        let options = qp::CreateImageOptionsBuilder::default().from_image(&repository).tag(&tag).build();
        let mut stream = self.docker().create_image(Some(options), None, credentials);

        let mut layers: HashMap<String, Layer> = HashMap::new();
        let mut status = "Starting".to_string();
        report(summarize(reference, &status, &layers));
        let mut last = Instant::now();
        while let Some(item) = stream.next().await {
            let info = item.map_err(said)?;
            if let Some(error) = info.error.as_deref().filter(|e| !e.is_empty()) {
                return Err(anyhow!("{error}"));
            }
            if let Some(detail) = info.error_detail {
                return Err(anyhow!("{}", detail.message.as_deref().unwrap_or("The engine could not pull the image")));
            }
            let line = info.status.unwrap_or_default();
            match info.id {
                Some(id) if LAYER_STATUSES.contains(&line.as_str()) => track(&mut layers, id, &line, &info.progress_detail.unwrap_or_default()),
                _ if !line.is_empty() => status = line,
                _ => {}
            }
            if last.elapsed() >= Duration::from_millis(120) {
                last = Instant::now();
                report(summarize(reference, &status, &layers));
            }
        }
        let mut finished = summarize(reference, &status, &layers);
        finished.current = finished.total;
        finished.layers_done = finished.layers;
        finished.done = true;
        report(finished);
        Ok(())
    }

    /// Creates a container, and starts it when asked to. Pulls the image first when the engine has no
    /// copy of it (or when the request wants the newest one). A container that cannot start is removed
    /// again, so the same request can be tried once the problem is fixed.
    pub async fn container_create(&self, req: &m::ContainerCreate, report: impl Fn(m::PullProgress) + Send + Sync) -> Result<m::ContainerCreated> {
        req.validate().map_err(|e| anyhow!(e))?;
        if let Some(known) = crate::gpu::cached_report(self).filter(|r| r.ready()) {
            req.gpus.check_against(&known).map_err(|e| anyhow!(e))?;
        }
        let mut body = container_body(req)?;
        if !matches!(req.network.as_str(), "" | "none" | "bridge" | "host" | "default") {
            if let Some(dns) = self.s2s_dns(&req.network).await? {
                body.host_config.get_or_insert_default().dns = Some(vec![dns]);
            }
        }
        let image = req.image.trim();
        let pulled = self.ensure_image(image, req.pull_always, &report).await?;
        let docker = self.docker();

        let options = opt(&req.name).map(|name| qp::CreateContainerOptionsBuilder::default().name(&name).build());
        let created = docker.create_container(options, body).await.map_err(said).map_err(|e| gpu_error(req, e))?;
        if req.start {
            if let Err(e) = docker.start_container(&created.id, None::<qp::StartContainerOptions>).await {
                let remove = qp::RemoveContainerOptionsBuilder::default().force(true).v(true).build();
                let _ = docker.remove_container(&created.id, Some(remove)).await;
                return Err(gpu_error(req, said(e)));
            }
        }
        let name = docker
            .inspect_container(&created.id, None::<qp::InspectContainerOptions>)
            .await
            .ok()
            .and_then(|c| c.name)
            .map(|n| n.trim_start_matches('/').to_string())
            .unwrap_or_else(|| m::short_id(&created.id));
        Ok(m::ContainerCreated { id: created.id, name, started: req.start, pulled })
    }

    async fn ensure_image(&self, image: &str, always: bool, report: &(impl Fn(m::PullProgress) + Send + Sync)) -> Result<bool> {
        let missing = match self.docker().inspect_image(image).await {
            Ok(_) => false,
            Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => true,
            Err(e) => return Err(said(e)),
        };
        let pulled = missing || always;
        if pulled {
            self.registry_pull(image, report).await?;
        }
        Ok(pulled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(image: &str) -> m::ContainerCreate {
        m::ContainerCreate { image: image.to_string(), start: true, ..Default::default() }
    }

    #[test]
    #[cfg(unix)]
    fn mac_folders_stay_where_they_are() {
        assert_eq!(engine_path("/Users/me/code"), "/Users/me/code");
        let home = std::env::var("HOME").unwrap();
        assert_eq!(engine_path("~/code"), format!("{}/code", home.trim_end_matches('/')));
        assert_eq!(engine_path("~other/code"), "~other/code");
    }

    #[test]
    fn windows_folders_are_found_under_mnt() {
        assert_eq!(engine_path(r"C:\Users\me\code"), "/mnt/c/Users/me/code");
        assert_eq!(engine_path("d:/data/"), "/mnt/d/data");
        assert_eq!(engine_path(r"E:\"), "/mnt/e");
        assert_eq!(engine_path("C:"), "/mnt/c");
        assert_eq!(engine_path("/home/me"), "/home/me");
        assert_eq!(engine_path("relative/dir"), "relative/dir");
    }

    #[test]
    fn a_plain_request_sets_nothing_but_the_image() {
        let body = container_body(&run("nginx")).unwrap();
        assert_eq!(body.image.as_deref(), Some("nginx"));
        assert!(body.cmd.is_none() && body.env.is_none() && body.tty.is_none() && body.exposed_ports.is_none());
        let host = body.host_config.unwrap();
        assert!(host.port_bindings.is_none() && host.mounts.is_none() && host.restart_policy.is_none() && host.memory.is_none());
        assert!(host.device_requests.is_none(), "no GPU unless asked");
    }

    #[test]
    fn gpus_reach_the_engine_as_device_requests() {
        let mut req = run("nvidia/cuda:12.6.0-base-ubuntu24.04");
        req.gpus = m::GpuRequest { selection: m::GpuSelection::Devices(vec!["0".into()]), ..Default::default() };
        let requests = container_body(&req).unwrap().host_config.unwrap().device_requests.unwrap();
        assert_eq!((requests.len(), requests[0].device_ids.clone()), (1, Some(vec!["0".to_string()])));
        let hint = gpu_error(&req, anyhow!(r#"could not select device driver "" with capabilities: [[gpu]]"#)).to_string();
        assert!(hint.contains("NVIDIA container toolkit"), "{hint}");
        assert_eq!(gpu_error(&run("nginx"), anyhow!("port is already allocated")).to_string(), "port is already allocated");
    }

    #[test]
    fn ports_mounts_and_limits_reach_the_engine() {
        let mut req = run("postgres:17");
        req.command = "postgres -c 'log_statement=all'".into();
        req.ports = vec![
            m::PortSpec { host_ip: "127.0.0.1".into(), host_port: 5432, container_port: 5432, proto: String::new() },
            m::PortSpec { host_port: 0, container_port: 53, proto: "udp".into(), ..Default::default() },
        ];
        req.env = vec![m::EnvSpec { name: "POSTGRES_PASSWORD".into(), value: "a=b c".into() }];
        req.mounts = vec![
            m::MountSpec { kind: m::MountKind::Volume, source: "pgdata".into(), target: "/var/lib/postgresql/data".into(), read_only: false },
            m::MountSpec { kind: m::MountKind::Bind, source: r"C:\work\src".into(), target: "/src".into(), read_only: true },
        ];
        req.restart = "unless-stopped".into();
        req.memory_mb = 512;
        req.cpus = 1.5;
        req.interactive = true;

        let body = container_body(&req).unwrap();
        assert_eq!(body.cmd, Some(vec!["postgres".to_string(), "-c".to_string(), "log_statement=all".to_string()]));
        assert_eq!(body.env, Some(vec!["POSTGRES_PASSWORD=a=b c".to_string()]));
        assert_eq!((body.tty, body.open_stdin), (Some(true), Some(true)));
        assert!(body.exposed_ports.unwrap().contains_key("5432/tcp"));

        let host = body.host_config.unwrap();
        let ports = host.port_bindings.unwrap();
        let tcp = ports["5432/tcp"].as_ref().unwrap();
        assert_eq!((tcp[0].host_ip.as_deref(), tcp[0].host_port.as_deref()), (Some("127.0.0.1"), Some("5432")));
        let udp = ports["53/udp"].as_ref().unwrap();
        assert_eq!((udp[0].host_ip.as_deref(), udp[0].host_port.as_deref()), (None, None));

        let mounts = host.mounts.unwrap();
        assert_eq!(mounts[0].typ, Some(bm::MountTypeEnum::VOLUME));
        assert_eq!(mounts[0].source.as_deref(), Some("pgdata"));
        assert_eq!(mounts[1].typ, Some(bm::MountTypeEnum::BIND));
        assert_eq!((mounts[1].source.as_deref(), mounts[1].read_only), (Some("/mnt/c/work/src"), Some(true)));
        assert_eq!(host.restart_policy.unwrap().name, Some(bm::RestartPolicyNameEnum::UNLESS_STOPPED));
        assert_eq!(host.memory, Some(512 * 1024 * 1024));
        assert_eq!(host.nano_cpus, Some(1_500_000_000));
    }

    #[test]
    fn pull_progress_adds_up_the_layers() {
        let mut layers = HashMap::new();
        let detail = |current, total| bm::ProgressDetail { current: Some(current), total: Some(total) };
        track(&mut layers, "a".into(), "Downloading", &detail(30, 100));
        track(&mut layers, "b".into(), "Pulling fs layer", &detail(0, 0));
        track(&mut layers, "c".into(), "Pull complete", &detail(0, 0));
        let p = summarize("nginx", "Pulling from library/nginx", &layers);
        assert_eq!((p.status.as_str(), p.current, p.total, p.layers, p.layers_done), ("Downloading", 30, 100, 3, 1));

        track(&mut layers, "a".into(), "Extracting", &detail(0, 0));
        track(&mut layers, "b".into(), "Pull complete", &detail(0, 0));
        let p = summarize("nginx", "", &layers);
        assert_eq!((p.status.as_str(), p.current, p.total, p.layers_done), ("Extracting", 100, 100, 2));
        assert_eq!(summarize("nginx", "Pulling from library/nginx", &HashMap::new()).status, "Pulling from library/nginx");

        track(&mut layers, "config".into(), "Download complete", &detail(0, 0));
        assert_eq!(summarize("nginx", "", &layers).layers, 3);
    }
}
