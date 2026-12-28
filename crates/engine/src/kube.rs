//! Opt-in single-node Kubernetes: a k3s container with its own data volume. Everything it
//! creates (container, volume, kubeconfig entries) can be removed again.

use crate::client::Engine;
use anyhow::{anyhow, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models::*;
use futures_util::StreamExt;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

pub mod helm;
mod forward;
mod resources;
pub use forward::Forwards;

pub const CONTAINER: &str = "cd-k3s";
const K3S_CONFIG: &str = "/etc/rancher/k3s/k3s.yaml";
/// The old cluster container is parked under this name during an upgrade, for rollback.
const PREVIOUS: &str = "cd-k3s-previous";
const DATA_VOLUME: &str = "cd-k3s-data";
pub const DEFAULT_VERSION: &str = crate::kube_releases::BUILT_IN[0];
pub const KUBE_LABEL: &str = "dev.containerdesktop.kube";
pub const CONTEXT_NAME: &str = "container-desktop";
const API_PORT: u16 = 6443;
const HTTP_PORT: u16 = 8880;
const HTTPS_PORT: u16 = 8443;
const NODE_PORTS: std::ops::RangeInclusive<u16> = 30000..=30009;
const K3S_IMAGE: &str = "rancher/k3s";

#[derive(Clone, Default)]
struct Runtime {
    progress: Option<String>,
    error: Option<String>,
}

// Background operations can outlive a context change and an engine reconnect.
static RUNTIMES: LazyLock<Mutex<HashMap<String, Runtime>>> = LazyLock::new(Default::default);

impl Engine {
    fn kube_progress(&self, text: Option<&str>) {
        RUNTIMES.lock().unwrap().entry(self.endpoint.clone()).or_default().progress = text.map(str::to_owned);
    }

    fn kube_error(&self, text: Option<String>) {
        RUNTIMES.lock().unwrap().entry(self.endpoint.clone()).or_default().error = text;
    }
}

fn home() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn kube_dir() -> PathBuf {
    home().join(".kube")
}

pub fn own_kubeconfig_path() -> PathBuf {
    kube_dir().join("container-desktop.yaml")
}

fn default_kubeconfig_path() -> PathBuf {
    std::env::var_os("KUBECONFIG")
        .and_then(|v| std::env::split_paths(&v).next())
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| kube_dir().join("config"))
}

// ---- kubeconfig handling (pure functions, unit tested) ----

fn yaml_str(v: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(v.to_string())
}

fn seq_mut<'a>(doc: &'a mut serde_yaml::Value, key: &str) -> &'a mut Vec<serde_yaml::Value> {
    let map = doc.as_mapping_mut().expect("kubeconfig is a mapping");
    let entry = map.entry(yaml_str(key)).or_insert_with(|| serde_yaml::Value::Sequence(Vec::new()));
    if !entry.is_sequence() {
        *entry = serde_yaml::Value::Sequence(Vec::new());
    }
    entry.as_sequence_mut().unwrap()
}

fn name_of(v: &serde_yaml::Value) -> Option<&str> {
    v.get("name").and_then(|n| n.as_str())
}

/// Rewrites the k3s kubeconfig so it names things `container-desktop` and points at localhost.
pub fn rewrite_k3s_kubeconfig(raw: &str, port: u16) -> Result<serde_yaml::Value> {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(raw).map_err(|_| anyhow!("Invalid k3s kubeconfig."))?;
    for (list, key) in [("clusters", "cluster"), ("contexts", "context"), ("users", "user")] {
        if !doc.get(list).and_then(|v| v.as_sequence()).is_some_and(|items| {
            items.len() == 1 && items[0].get(key).is_some_and(|v| v.is_mapping())
        }) {
            return Err(anyhow!("Expected one k3s {key} in the managed kubeconfig."));
        }
    }
    let user = &doc["users"][0]["user"];
    if user.get("exec").is_some() || user.get("auth-provider").is_some() {
        return Err(anyhow!("The managed k3s kubeconfig must not use credential plugins."));
    }
    for cluster in seq_mut(&mut doc, "clusters") {
        cluster["name"] = yaml_str(CONTEXT_NAME);
        cluster["cluster"]["server"] = yaml_str(&format!("https://127.0.0.1:{port}"));
    }
    for user in seq_mut(&mut doc, "users") {
        user["name"] = yaml_str(CONTEXT_NAME);
    }
    for ctx in seq_mut(&mut doc, "contexts") {
        ctx["name"] = yaml_str(CONTEXT_NAME);
        ctx["context"]["cluster"] = yaml_str(CONTEXT_NAME);
        ctx["context"]["user"] = yaml_str(CONTEXT_NAME);
    }
    doc["current-context"] = yaml_str(CONTEXT_NAME);
    Ok(doc)
}

fn strip_ours(doc: &mut serde_yaml::Value) {
    for key in ["clusters", "users", "contexts"] {
        seq_mut(doc, key).retain(|e| name_of(e) != Some(CONTEXT_NAME));
    }
}

/// Adds our cluster, user and context to an existing kubeconfig (replacing earlier copies).
pub fn merge_kubeconfig(existing: &str, ours: &serde_yaml::Value, make_current: bool) -> Result<String> {
    let mut doc: serde_yaml::Value = if existing.trim().is_empty() {
        serde_yaml::from_str("apiVersion: v1\nkind: Config\npreferences: {}\n")?
    } else {
        serde_yaml::from_str(existing)?
    };
    if !doc.is_mapping() {
        return Err(anyhow!("the existing kubeconfig is not valid"));
    }
    strip_ours(&mut doc);
    for key in ["clusters", "users", "contexts"] {
        let additions: Vec<serde_yaml::Value> = ours.get(key).and_then(|v| v.as_sequence()).cloned().unwrap_or_default();
        seq_mut(&mut doc, key).extend(additions);
    }
    let current = doc.get("current-context").and_then(|c| c.as_str()).unwrap_or("").to_string();
    if make_current || current.is_empty() {
        doc["current-context"] = yaml_str(CONTEXT_NAME);
    }
    Ok(serde_yaml::to_string(&doc)?)
}

pub fn unmerge_kubeconfig(existing: &str) -> Result<String> {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(existing)?;
    if !doc.is_mapping() {
        return Err(anyhow!("the existing kubeconfig is not valid"));
    }
    strip_ours(&mut doc);
    if doc.get("current-context").and_then(|c| c.as_str()) == Some(CONTEXT_NAME) {
        doc["current-context"] = yaml_str("");
    }
    Ok(serde_yaml::to_string(&doc)?)
}

pub fn kubeconfig_contains_ours(text: &str) -> bool {
    serde_yaml::from_str::<serde_yaml::Value>(text)
        .ok()
        .and_then(|d| d.get("contexts").and_then(|c| c.as_sequence()).cloned())
        .map(|seq| seq.iter().any(|c| name_of(c) == Some(CONTEXT_NAME)))
        .unwrap_or(false)
}

// ---- JSON helpers ----

fn text(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for p in path {
        match cur.get(*p) {
            Some(next) => cur = next,
            None => return String::new(),
        }
    }
    cur.as_str().map(|s| s.to_string()).unwrap_or_else(|| if cur.is_number() { cur.to_string() } else { String::new() })
}

fn num(v: &Value, path: &[&str]) -> u32 {
    let mut cur = v;
    for p in path {
        match cur.get(*p) {
            Some(next) => cur = next,
            None => return 0,
        }
    }
    cur.as_u64().unwrap_or(0) as u32
}

fn map_node(v: &Value) -> KubeNode {
    let conditions = v["status"]["conditions"].as_array().cloned().unwrap_or_default();
    let ready = conditions.iter().any(|c| c["type"] == "Ready" && c["status"] == "True");
    let mut roles: Vec<String> = v["metadata"]["labels"]
        .as_object()
        .map(|l| l.keys().filter_map(|k| k.strip_prefix("node-role.kubernetes.io/").map(|r| r.to_string())).collect())
        .unwrap_or_default();
    roles.sort();
    let ip = v["status"]["addresses"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "InternalIP"))
        .map(|x| text(x, &["address"]))
        .unwrap_or_default();
    KubeNode {
        name: text(v, &["metadata", "name"]),
        ready,
        roles: roles.join(","),
        version: text(v, &["status", "nodeInfo", "kubeletVersion"]),
        cpu: text(v, &["status", "capacity", "cpu"]),
        memory: text(v, &["status", "capacity", "memory"]),
        internal_ip: ip,
        created: text(v, &["metadata", "creationTimestamp"]),
    }
}

fn map_pod(v: &Value) -> KubePod {
    let statuses = v["status"]["containerStatuses"].as_array().cloned().unwrap_or_default();
    let total = v["spec"]["containers"].as_array().map(|c| c.len()).unwrap_or(0);
    let ready = statuses.iter().filter(|s| s["ready"] == true).count();
    let restarts: u32 = statuses.iter().map(|s| s["restartCount"].as_u64().unwrap_or(0) as u32).sum();
    let mut phase = text(v, &["status", "phase"]);
    if v["metadata"]["deletionTimestamp"].is_string() {
        phase = "Terminating".to_string();
    } else {
        for s in &statuses {
            if let Some(reason) = s["state"]["waiting"]["reason"].as_str() {
                phase = reason.to_string();
                break;
            }
            if let Some(reason) = s["state"]["terminated"]["reason"].as_str() {
                if phase != "Succeeded" {
                    phase = reason.to_string();
                }
            }
        }
    }
    KubePod {
        namespace: text(v, &["metadata", "namespace"]),
        name: text(v, &["metadata", "name"]),
        ready: format!("{ready}/{total}"),
        phase,
        restarts,
        node: text(v, &["spec", "nodeName"]),
        ip: text(v, &["status", "podIP"]),
        created: text(v, &["metadata", "creationTimestamp"]),
        containers: v["spec"]["containers"]
            .as_array()
            .map(|c| c.iter().map(|x| text(x, &["name"])).collect())
            .unwrap_or_default(),
    }
}

fn map_deployment(v: &Value) -> KubeDeployment {
    KubeDeployment {
        namespace: text(v, &["metadata", "namespace"]),
        name: text(v, &["metadata", "name"]),
        desired: num(v, &["spec", "replicas"]),
        ready: num(v, &["status", "readyReplicas"]),
        available: num(v, &["status", "availableReplicas"]),
        images: v["spec"]["template"]["spec"]["containers"]
            .as_array()
            .map(|c| c.iter().map(|x| text(x, &["image"])).collect())
            .unwrap_or_default(),
        created: text(v, &["metadata", "creationTimestamp"]),
    }
}

fn map_service(v: &Value) -> KubeService {
    let ports = v["spec"]["ports"].as_array().cloned().unwrap_or_default();
    let node_ports: Vec<u16> = ports.iter().filter_map(|p| p["nodePort"].as_u64().map(|n| n as u16)).collect();
    let rendered: Vec<String> = ports
        .iter()
        .map(|p| {
            let port = p["port"].as_u64().unwrap_or(0);
            let proto = p["protocol"].as_str().unwrap_or("TCP");
            match p["nodePort"].as_u64() {
                Some(np) => format!("{port}:{np}/{proto}"),
                None => format!("{port}/{proto}"),
            }
        })
        .collect();
    KubeService {
        namespace: text(v, &["metadata", "namespace"]),
        name: text(v, &["metadata", "name"]),
        kind: text(v, &["spec", "type"]),
        cluster_ip: text(v, &["spec", "clusterIP"]),
        ports: rendered.join(", "),
        node_ports,
        created: text(v, &["metadata", "creationTimestamp"]),
    }
}

pub fn parse_overview(json: &str) -> Result<KubeOverview> {
    let root: Value = serde_json::from_str(json)?;
    let mut out = KubeOverview::default();
    for item in root["items"].as_array().cloned().unwrap_or_default() {
        match item["kind"].as_str().unwrap_or("") {
            "Node" => out.nodes.push(map_node(&item)),
            "Namespace" => out.namespaces.push(text(&item, &["metadata", "name"])),
            "Pod" => out.pods.push(map_pod(&item)),
            "Deployment" => out.deployments.push(map_deployment(&item)),
            "Service" => out.services.push(map_service(&item)),
            _ => {}
        }
    }
    out.namespaces.sort();
    out.pods.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    out.deployments.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    out.services.sort_by(|a, b| (&a.namespace, &a.name).cmp(&(&b.namespace, &b.name)));
    Ok(out)
}

fn image_ref(version: &str) -> String {
    format!("{K3S_IMAGE}:{version}")
}

/// Whether a `kubectl get nodes --no-headers` line shows a Ready node, running `version` when given.
/// After a restart the node keeps its old Ready status until the new kubelet reports in, so an
/// upgrade also waits for the kubelet version to change.
fn node_line_ready(line: &str, version: Option<K3sVersion>) -> bool {
    let cols: Vec<&str> = line.split_whitespace().collect();
    cols.get(1) == Some(&"Ready") && version.map_or(true, |v| cols.get(4).and_then(|c| K3sVersion::parse(c)) == Some(v))
}

impl Engine {
    pub(crate) async fn kubectl(&self, args: &[&str], stdin: Option<Vec<u8>>) -> Result<String> {
        let mut cmd = vec!["kubectl", "--kubeconfig", K3S_CONFIG];
        cmd.extend_from_slice(args);
        let out = self.exec_capture(CONTAINER, &cmd, stdin).await?.ok()?;
        Ok(out.stdout_text())
    }

    pub async fn kube_status(&self) -> KubeStatus {
        let docker = self.docker();
        let Runtime { progress, error } = RUNTIMES.lock().unwrap().get(&self.endpoint).cloned().unwrap_or_default();
        let mut status = KubeStatus {
            version: DEFAULT_VERSION.to_string(),
            image: image_ref(DEFAULT_VERSION),
            api_endpoint: format!("https://127.0.0.1:{API_PORT}"),
            ingress_http: format!("http://localhost:{HTTP_PORT}"),
            context_name: CONTEXT_NAME.to_string(),
            kubeconfig_path: own_kubeconfig_path().to_string_lossy().to_string(),
            kubeconfig_written: own_kubeconfig_path().exists(),
            kubeconfig_merged: std::fs::read_to_string(default_kubeconfig_path())
                .map(|t| kubeconfig_contains_ours(&t))
                .unwrap_or(false),
            progress,
            error,
            ..Default::default()
        };
        status.data_volume = docker.inspect_volume(DATA_VOLUME).await.is_ok();
        status.image_present = docker.inspect_image(&status.image).await.is_ok();

        match docker.inspect_container(CONTAINER, None::<qp::InspectContainerOptions>).await {
            Err(_) => {
                status.state = if status.progress.is_some() { KubeState::Starting } else { KubeState::Absent };
            }
            Ok(info) => {
                if let Some(image) = info.config.as_ref().and_then(|c| c.image.clone()) {
                    status.version = image.rsplit(':').next().unwrap_or(DEFAULT_VERSION).to_string();
                    status.image = image;
                }
                let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
                if !running {
                    status.state = KubeState::Stopped;
                } else {
                    status.node_ready = self
                        .kubectl(&["get", "nodes", "--no-headers"], None)
                        .await
                        .map(|o| o.lines().any(|l| l.split_whitespace().nth(1) == Some("Ready")))
                        .unwrap_or(false);
                    status.state = if status.node_ready && status.progress.is_none() { KubeState::Running } else { KubeState::Starting };
                }
            }
        }
        if status.error.is_some() && status.state != KubeState::Running {
            status.state = if status.state == KubeState::Absent { KubeState::Error } else { status.state };
        }
        status
    }

    async fn pull(&self, image: &str) -> Result<()> {
        let (name, tag) = image.split_once(':').unwrap_or((image, "latest"));
        let opts = qp::CreateImageOptionsBuilder::default().from_image(name).tag(tag).build();
        let mut stream = self.docker().create_image(Some(opts), None, None);
        while let Some(item) = stream.next().await {
            item.map_err(|e| anyhow!("could not pull {image}: {e}"))?;
        }
        Ok(())
    }

    /// Creates the cluster container and waits until the node is ready.
    pub async fn kube_enable(&self, version: &str, on_progress: impl Fn()) -> Result<()> {
        let version = if version.trim().is_empty() { DEFAULT_VERSION } else { version.trim() };
        let image = image_ref(version);
        self.kube_error(None);
        let result = self.kube_enable_inner(version, &image, &on_progress).await;
        self.kube_progress(None);
        if let Err(e) = &result {
            self.kube_error(Some(e.to_string()));
        }
        on_progress();
        result
    }

    async fn kube_enable_inner(&self, version: &str, image: &str, on_progress: &impl Fn()) -> Result<()> {
        let docker = self.docker();
        if docker.inspect_container(CONTAINER, None::<qp::InspectContainerOptions>).await.is_ok() {
            return Err(anyhow!("the cluster already exists"));
        }
        self.kube_progress(Some(&format!("Pulling {image}")));
        on_progress();
        if docker.inspect_image(image).await.is_err() {
            self.pull(image).await?;
        }
        self.create_cluster(version, image, on_progress).await
    }

    /// Creates and starts the cluster container on the shared data volume, then waits for the node.
    async fn create_cluster(&self, version: &str, image: &str, on_progress: &impl Fn()) -> Result<()> {
        let docker = self.docker();
        self.kube_progress(Some("Creating the cluster container"));
        on_progress();
        let mut bindings: HashMap<String, Option<Vec<bm::PortBinding>>> = HashMap::new();
        let mut bind = |container_port: u16, host_port: u16| {
            bindings.insert(
                format!("{container_port}/tcp"),
                Some(vec![bm::PortBinding { host_ip: Some("127.0.0.1".to_string()), host_port: Some(host_port.to_string()) }]),
            );
        };
        bind(API_PORT, API_PORT);
        bind(80, HTTP_PORT);
        bind(443, HTTPS_PORT);
        for p in NODE_PORTS {
            bind(p, p);
        }
        let exposed: HashMap<String, HashMap<(), ()>> = bindings.keys().map(|k| (k.clone(), HashMap::new())).collect();

        let mut labels = HashMap::new();
        labels.insert(KUBE_LABEL.to_string(), "k3s".to_string());
        labels.insert("dev.containerdesktop.kube.version".to_string(), version.to_string());
        let mut tmpfs = HashMap::new();
        tmpfs.insert("/run".to_string(), String::new());
        tmpfs.insert("/var/run".to_string(), String::new());

        let body = bm::ContainerCreateBody {
            image: Some(image.to_string()),
            hostname: Some(CONTAINER.to_string()),
            cmd: Some(vec!["server".to_string(), "--tls-san=127.0.0.1".to_string()]),
            env: Some(vec!["K3S_KUBECONFIG_MODE=644".to_string()]),
            labels: Some(labels),
            exposed_ports: Some(exposed),
            host_config: Some(bm::HostConfig {
                privileged: Some(true),
                binds: Some(vec![format!("{DATA_VOLUME}:/var/lib/rancher/k3s")]),
                tmpfs: Some(tmpfs),
                port_bindings: Some(bindings),
                restart_policy: Some(bm::RestartPolicy { name: Some(bm::RestartPolicyNameEnum::UNLESS_STOPPED), maximum_retry_count: None }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let opts = qp::CreateContainerOptionsBuilder::default().name(CONTAINER).build();
        docker.create_container(Some(opts), body).await?;

        self.kube_progress(Some("Starting k3s"));
        on_progress();
        if let Err(e) = docker.start_container(CONTAINER, None::<qp::StartContainerOptions>).await {
            let _ = docker
                .remove_container(CONTAINER, Some(qp::RemoveContainerOptionsBuilder::default().force(true).v(true).build()))
                .await;
            return Err(anyhow!("could not start the cluster: {e}. Another program may be using port {API_PORT}, {HTTP_PORT} or {HTTPS_PORT}."));
        }

        self.kube_progress(Some("Waiting for the node to become ready"));
        on_progress();
        self.wait_ready(Duration::from_secs(180), Some(version)).await?;
        self.kube_progress(Some("Writing the kubeconfig"));
        on_progress();
        self.kube_write_kubeconfig().await?;
        Ok(())
    }

    /// Moves the cluster to another k3s version on the same data volume, so workloads, volumes and
    /// certificates (and with them every kubeconfig) are kept. The old container is parked and
    /// restored when the new version does not come up.
    pub async fn kube_upgrade(&self, version: &str, on_progress: impl Fn()) -> Result<()> {
        self.kube_error(None);
        let result = self.kube_upgrade_inner(version.trim(), &on_progress).await;
        self.kube_progress(None);
        if let Err(e) = &result {
            self.kube_error(Some(e.to_string()));
        }
        on_progress();
        result
    }

    async fn kube_upgrade_inner(&self, version: &str, on_progress: &impl Fn()) -> Result<()> {
        let docker = self.docker();
        // `v` also drops the anonymous volumes the k3s image declares; the named data volume stays.
        let force = || Some(qp::RemoveContainerOptionsBuilder::default().force(true).v(true).build());
        let info = docker
            .inspect_container(CONTAINER, None::<qp::InspectContainerOptions>)
            .await
            .map_err(|_| anyhow!("there is no cluster to upgrade"))?;
        let current = info
            .config
            .as_ref()
            .and_then(|c| c.image.as_deref())
            .and_then(|i| i.rsplit(':').next())
            .unwrap_or_default()
            .to_string();
        kube_check_upgrade(&current, version).map_err(|e| anyhow!(e))?;
        let was_running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
        let image = image_ref(version);
        let (from, to) = (k3s_display(&current), k3s_display(version));

        self.kube_progress(Some(&format!("Upgrading to {to}: pulling {image}")));
        on_progress();
        if docker.inspect_image(&image).await.is_err() {
            self.pull(&image).await?;
        }

        self.kube_progress(Some(&format!("Upgrading to {to}: stopping {from}")));
        on_progress();
        let _ = docker.remove_container(PREVIOUS, force()).await;
        if was_running {
            docker.stop_container(CONTAINER, Some(qp::StopContainerOptionsBuilder::default().t(30).build())).await?;
        }
        docker.rename_container(CONTAINER, qp::RenameContainerOptionsBuilder::default().name(PREVIOUS).build()).await?;

        match self.create_cluster(version, &image, on_progress).await {
            Ok(()) => {
                let _ = docker.remove_container(PREVIOUS, force()).await;
                if std::fs::read_to_string(default_kubeconfig_path()).is_ok_and(|t| kubeconfig_contains_ours(&t)) {
                    self.kube_merge_kubeconfig(true, false)?;
                }
                Ok(())
            }
            Err(e) => {
                self.kube_progress(Some(&format!("{to} did not come up, restoring {from}")));
                on_progress();
                let _ = docker.remove_container(CONTAINER, force()).await;
                docker
                    .rename_container(PREVIOUS, qp::RenameContainerOptionsBuilder::default().name(CONTAINER).build())
                    .await
                    .map_err(|re| anyhow!("{e}. Restoring {from} failed as well ({re}); its container is kept as {PREVIOUS}."))?;
                if was_running {
                    let _ = docker.start_container(CONTAINER, None::<qp::StartContainerOptions>).await;
                    let _ = self.wait_ready(Duration::from_secs(120), None).await;
                }
                Err(anyhow!("{e}. The cluster was rolled back to {from}."))
            }
        }
    }

    async fn wait_ready(&self, timeout: Duration, version: Option<&str>) -> Result<()> {
        let expected = version.and_then(K3sVersion::parse);
        let started = std::time::Instant::now();
        while started.elapsed() < timeout {
            if let Ok(out) = self.kubectl(&["get", "nodes", "--no-headers"], None).await {
                if out.lines().any(|l| node_line_ready(l, expected)) {
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        Err(anyhow!("the node did not become ready in time; check the container logs of {CONTAINER}"))
    }

    pub async fn kube_start(&self, on_progress: impl Fn()) -> Result<()> {
        self.kube_error(None);
        self.kube_progress(Some("Starting k3s"));
        on_progress();
        let result = async {
            self.docker().start_container(CONTAINER, None::<qp::StartContainerOptions>).await?;
            self.kube_progress(Some("Waiting for the node to become ready"));
            on_progress();
            self.wait_ready(Duration::from_secs(180), None).await
        }
        .await;
        self.kube_progress(None);
        if let Err(e) = &result {
            self.kube_error(Some(e.to_string()));
        }
        on_progress();
        result
    }

    pub async fn kube_stop(&self) -> Result<()> {
        let opts = qp::StopContainerOptionsBuilder::default().t(20).build();
        self.docker().stop_container(CONTAINER, Some(opts)).await?;
        Ok(())
    }

    /// Removes the cluster, its data volume, the kubeconfig entries and optionally the k3s images.
    pub async fn kube_disable(&self, remove_images: bool) -> Result<()> {
        let docker = self.docker();
        self.kube_error(None);
        let opts = qp::RemoveContainerOptionsBuilder::default().force(true).v(true).build();
        let _ = docker.remove_container(CONTAINER, Some(opts.clone())).await;
        let _ = docker.remove_container(PREVIOUS, Some(opts)).await;
        let _ = docker.remove_volume(DATA_VOLUME, Some(qp::RemoveVolumeOptionsBuilder::default().force(true).build())).await;
        let _ = std::fs::remove_file(own_kubeconfig_path());
        let _ = self.kube_merge_kubeconfig(false, false);
        if remove_images {
            let mut filters: HashMap<String, Vec<String>> = HashMap::new();
            filters.insert("reference".to_string(), vec![format!("{K3S_IMAGE}*")]);
            let opts = qp::ListImagesOptionsBuilder::default().filters(&filters).build();
            for image in docker.list_images(Some(opts)).await.unwrap_or_default() {
                let _ = docker
                    .remove_image(&image.id, Some(qp::RemoveImageOptionsBuilder::default().force(true).noprune(true).build()), None)
                    .await;
            }
        }
        Ok(())
    }

    // ---- kubeconfig ----

    async fn cluster_config(&self) -> Result<serde_yaml::Value> {
        let info = self.docker().inspect_container(CONTAINER, None::<qp::InspectContainerOptions>).await?;
        let labels = info.config.and_then(|c| c.labels).unwrap_or_default();
        if !labels.get(KUBE_LABEL).is_some_and(|v| v == "k3s") {
            return Err(anyhow!("The selected container is not a Container Desktop k3s cluster."));
        }
        let id = info.id.ok_or_else(|| anyhow!("Missing cluster container ID."))?;
        let raw = self.exec_capture(&id, &["cat", K3S_CONFIG], None).await?.ok()?.stdout_text();
        rewrite_k3s_kubeconfig(&raw, API_PORT)
    }

    /// Host tools must not accidentally talk to a different engine's cluster on localhost.
    async fn check_host_config(&self) -> Result<()> {
        let path = own_kubeconfig_path();
        let saved = tokio::fs::read_to_string(&path).await
            .map_err(|e| anyhow!("Could not read {}: {e}", path.display()))?;
        let doc: serde_yaml::Value = serde_yaml::from_str(&saved).map_err(|_| anyhow!("Invalid Container Desktop kubeconfig"))?;
        if doc != self.cluster_config().await? {
            return Err(anyhow!("The Container Desktop kubeconfig does not match the running k3s cluster. Check your engine context."));
        }
        Ok(())
    }

    pub async fn kube_write_kubeconfig(&self) -> Result<()> {
        let doc = self.cluster_config().await?;
        std::fs::create_dir_all(kube_dir())?;
        std::fs::write(own_kubeconfig_path(), serde_yaml::to_string(&doc)?)?;
        Ok(())
    }

    /// Adds (or removes) the cluster in the default kubeconfig so `kubectl` and IDEs see it.
    pub fn kube_merge_kubeconfig(&self, merge: bool, make_current: bool) -> Result<()> {
        let path = default_kubeconfig_path();
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        if merge {
            let ours: serde_yaml::Value = serde_yaml::from_str(&std::fs::read_to_string(own_kubeconfig_path())?)?;
            let updated = merge_kubeconfig(&existing, &ours, make_current)?;
            backup_once(&path, &existing);
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&path, updated)?;
        } else if kubeconfig_contains_ours(&existing) {
            let updated = unmerge_kubeconfig(&existing)?;
            backup_once(&path, &existing);
            std::fs::write(&path, updated)?;
        }
        Ok(())
    }

    // ---- resources ----

    pub async fn kube_overview(&self) -> Result<KubeOverview> {
        let json = self
            .kubectl(&["get", "nodes,namespaces,deployments,pods,services", "-A", "-o", "json"], None)
            .await?;
        parse_overview(&json)
    }

    pub async fn kube_delete(&self, kind: &str, namespace: &str, name: &str) -> Result<()> {
        resources::validate_target(namespace, name)?;
        if !matches!(kind, "pod" | "deployment" | "service") {
            return Err(anyhow!("unsupported resource kind"));
        }
        self.kubectl(&["delete", kind, name, "-n", namespace, "--wait=false"], None).await?;
        Ok(())
    }

    pub async fn kube_restart_deployment(&self, namespace: &str, name: &str) -> Result<()> {
        resources::validate_target(namespace, name)?;
        self.kubectl(&["rollout", "restart", "deployment", name, "-n", namespace], None).await?;
        Ok(())
    }

    pub async fn kube_scale(&self, namespace: &str, name: &str, replicas: u32) -> Result<()> {
        resources::validate_target(namespace, name)?;
        self.kubectl(&["scale", "deployment", name, "-n", namespace, &format!("--replicas={replicas}")], None).await?;
        Ok(())
    }

    pub async fn kube_pod_logs(&self, namespace: &str, pod: &str, tail: u32) -> Result<String> {
        resources::validate_target(namespace, pod)?;
        let tail = format!("--tail={tail}");
        self.kubectl(&["logs", pod, "-n", namespace, &tail, "--all-containers=true", "--timestamps=true"], None).await
    }

    pub async fn kube_apply(&self, yaml: &str) -> Result<String> {
        self.kube_manifest(None, yaml, false).await
    }

    /// Copies an image from the Docker engine into the cluster's own containerd (like `kind load`).
    pub async fn kube_load_image(&self, image: &str) -> Result<String> {
        let scratch = crate::fs::scratch_file("kube-load.tar");
        let result = async {
            self.export_image_to(image, &scratch).await?;
            let file = tokio::fs::File::open(&scratch).await?;
            let len = file.metadata().await?.len();
            let out = self
                .exec_pipe(CONTAINER, &["ctr", "-n", "k8s.io", "images", "import", "-"], len, file)
                .await?
                .ok()?;
            Ok::<String, anyhow::Error>(out.stdout_text().trim().to_string())
        }
        .await;
        let _ = tokio::fs::remove_file(&scratch).await;
        result
    }
}

fn backup_once(path: &std::path::Path, existing: &str) {
    if existing.trim().is_empty() {
        return;
    }
    let backup = path.with_extension("cd-backup");
    if !backup.exists() {
        let _ = std::fs::write(backup, existing);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_waits_for_the_new_kubelet_not_the_stale_ready_status() {
        let stale = "cd-k3s   Ready    control-plane,master   9m   v1.36.8+k3s1";
        let fresh = "cd-k3s   Ready    control-plane,master   9m   v1.37.4+k3s1";
        let target = K3sVersion::parse("v1.37.4-k3s1");
        assert!(node_line_ready(stale, None));
        assert!(!node_line_ready(stale, target));
        assert!(node_line_ready(fresh, target));
        assert!(!node_line_ready("cd-k3s   NotReady   control-plane,master   9m   v1.37.4+k3s1", target));
    }

    const K3S: &str = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: AAA\n    server: https://127.0.0.1:6443\n  name: default\ncontexts:\n- context:\n    cluster: default\n    user: default\n  name: default\ncurrent-context: default\nkind: Config\npreferences: {}\nusers:\n- name: default\n  user:\n    client-certificate-data: BBB\n";
    const MINE: &str = "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://prod\ncontexts:\n- name: prod\n  context:\n    cluster: prod\n    user: me\ncurrent-context: prod\nusers:\n- name: me\n  user:\n    token: t\n";

    #[test]
    fn refuses_invalid_or_plugin_based_cluster_configs() {
        assert!(rewrite_k3s_kubeconfig("incomplete", 6443).is_err());
        assert!(rewrite_k3s_kubeconfig(&K3S.replace("client-certificate-data: BBB", "exec: {}"), 6443).is_err());
    }

    #[test]
    fn merges_and_unmerges_kubeconfig() {
        let ours = rewrite_k3s_kubeconfig(K3S, 6443).unwrap();
        assert_eq!(ours["contexts"][0]["name"].as_str(), Some(CONTEXT_NAME));

        let merged = merge_kubeconfig(MINE, &ours, false).unwrap();
        assert!(kubeconfig_contains_ours(&merged));
        let doc: serde_yaml::Value = serde_yaml::from_str(&merged).unwrap();
        assert_eq!(doc["current-context"].as_str(), Some("prod"));
        assert_eq!(doc["clusters"].as_sequence().unwrap().len(), 2);

        // merging twice must not duplicate entries
        let again = merge_kubeconfig(&merged, &ours, true).unwrap();
        let doc: serde_yaml::Value = serde_yaml::from_str(&again).unwrap();
        assert_eq!(doc["contexts"].as_sequence().unwrap().len(), 2);
        assert_eq!(doc["current-context"].as_str(), Some(CONTEXT_NAME));

        let removed = unmerge_kubeconfig(&again).unwrap();
        assert!(!kubeconfig_contains_ours(&removed));
        let doc: serde_yaml::Value = serde_yaml::from_str(&removed).unwrap();
        assert_eq!(doc["clusters"].as_sequence().unwrap().len(), 1);
        assert_eq!(doc["current-context"].as_str(), Some(""));
    }

    #[test]
    fn parses_cluster_overview() {
        let json = r#"{"items":[
          {"kind":"Node","metadata":{"name":"n1","creationTimestamp":"2026-01-01T00:00:00Z","labels":{"node-role.kubernetes.io/control-plane":"true"}},"status":{"conditions":[{"type":"Ready","status":"True"}],"nodeInfo":{"kubeletVersion":"v1.37"},"capacity":{"cpu":"16","memory":"1Ki"},"addresses":[{"type":"InternalIP","address":"10.0.0.2"}]}},
          {"kind":"Pod","metadata":{"name":"p","namespace":"default"},"spec":{"nodeName":"n1","containers":[{"name":"a"}]},"status":{"phase":"Running","containerStatuses":[{"ready":false,"restartCount":3,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}},
          {"kind":"Service","metadata":{"name":"s","namespace":"default"},"spec":{"type":"NodePort","clusterIP":"10.1.1.1","ports":[{"port":80,"nodePort":30001,"protocol":"TCP"}]}},
          {"kind":"Namespace","metadata":{"name":"default"}}]}"#;
        let o = parse_overview(json).unwrap();
        assert!(o.nodes[0].ready);
        assert_eq!(o.nodes[0].roles, "control-plane");
        assert_eq!(o.pods[0].phase, "CrashLoopBackOff");
        assert_eq!(o.pods[0].restarts, 3);
        assert_eq!(o.pods[0].ready, "0/1");
        assert_eq!(o.services[0].ports, "80:30001/TCP");
        assert_eq!(o.services[0].node_ports, vec![30001]);
        assert_eq!(o.namespaces, vec!["default"]);
    }
}
