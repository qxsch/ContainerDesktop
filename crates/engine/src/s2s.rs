//! Azure site-to-site VPN for Docker networks. A privileged strongSwan container in the engine's
//! host network namespace (`cd-s2s`) runs one IKEv2 connection per virtual network gateway.
//! The WSL kernel has no ESP support, so strongSwan's userspace IPsec (kernel-libipsec) carries
//! the traffic: it routes the Azure prefixes through a TUN device for the connected Docker
//! subnets only. The container holds the whole state (labels) and the pre-shared keys
//! (environment); removing the last connection removes the container and its image.

use crate::azure::{self, Arm};
use crate::client::Engine;
use anyhow::{anyhow, Result};
use base64::Engine as _;
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models::*;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const CONTAINER: &str = "cd-s2s";
const LABEL: &str = "dev.containerdesktop.s2s";
const STATE_LABEL: &str = "dev.containerdesktop.s2s.state";
const IMAGE_REPO: &str = "container-desktop/s2s";
const DOCKERFILE: &str = include_str!("s2s/Dockerfile");
const ENTRYPOINT: &str = include_str!("s2s/entrypoint.sh");
const STRONGSWAN_CONF: &str = include_str!("s2s/strongswan.conf");
/// How often the tunnel starts over with a new connection when Azure does not answer. Behind a
/// corporate NAT that picks the public address of every new connection from a pool, Azure only
/// answers the connections that leave from the address in the local network gateway.
const NAT_RETRIES: u32 = 3;
/// The longest a connect or restart waits for the tunnel. Every attempt takes about ten seconds.
const WAIT_UP: Duration = Duration::from_secs(120);
/// Where the tunnel container's supervisor writes how far it is (see `entrypoint.sh`).
const STATE_FILE: &str = "/run/cd-s2s.state";

#[derive(Default)]
struct Runtime {
    progress: Option<String>,
    error: Option<String>,
}

fn runtime() -> &'static Mutex<Runtime> {
    static RT: OnceLock<Mutex<Runtime>> = OnceLock::new();
    RT.get_or_init(|| Mutex::new(Runtime::default()))
}

fn set_progress(text: Option<&str>) {
    runtime().lock().unwrap().progress = text.map(str::to_string);
}

fn busy() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn unix(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// The image is named after its contents, so a changed tunnel rebuilds itself.
fn image_ref() -> String {
    let mut h = Sha256::new();
    for part in [DOCKERFILE, ENTRYPOINT, STRONGSWAN_CONF] {
        h.update(unix(part).as_bytes());
    }
    let hex: String = h.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!("{IMAGE_REPO}:{hex}")
}

/// The name of a gateway's IKE connection in the tunnel.
fn conn_key(gateway_id: &str) -> String {
    let digest = Sha256::digest(gateway_id.to_lowercase().as_bytes());
    let hex: String = digest.iter().take(5).map(|b| format!("{b:02x}")).collect();
    format!("hub-{hex}")
}

fn clean_list(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items.iter().map(|i| i.trim()).filter(|i| !i.is_empty()) {
        if !out.iter().any(|o| o == item) {
            out.push(item.to_string());
        }
    }
    out
}

/// The swanctl configuration of every connection. The values are validated addresses and
/// prefixes, and the keys are base64 encoded, so nothing here can break the syntax.
pub fn render_swanctl(hubs: &[S2sHub], psks: &BTreeMap<String, String>) -> Result<String> {
    let mut conns = String::new();
    let mut secrets = String::new();
    for hub in hubs {
        let key = conn_key(&hub.gateway_id);
        let psk = psks.get(&hub.gateway_id).ok_or_else(|| anyhow!("the key for {} is missing", hub.hub_name))?;
        let local: Vec<String> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
        conns.push_str(&format!(
            "  {key} {{\n    version = 2\n    remote_addrs = {gw}\n    remote_port = 4500\n    encap = yes\n    \
             proposals = aes256-sha256-modp1024,aes256-sha1-modp1024,aes128-sha256-modp1024,aes256-sha256-modp2048,aes256-sha256-ecp256\n    \
             dpd_delay = 20s\n    keyingtries = 0\n    \
             local {{\n      auth = psk\n      id = {me}\n    }}\n    remote {{\n      auth = psk\n      id = {gw}\n    }}\n    \
             children {{\n      net {{\n        local_ts = {local}\n        remote_ts = {remote}\n        \
             esp_proposals = aes256-sha256,aes256-sha1,aes128-sha1,aes256gcm16\n        \
             start_action = start\n        dpd_action = restart\n        close_action = start\n      }}\n    }}\n  }}\n",
            gw = hub.gateway_ip,
            me = hub.public_ip,
            local = local.join(","),
            remote = hub.traffic_selectors().join(","),
        ));
        let encoded = base64::engine::general_purpose::STANDARD.encode(psk.as_bytes());
        secrets.push_str(&format!(
            "  ike-{key} {{\n    id-local = {me}\n    id-remote = {gw}\n    secret = 0s{encoded}\n  }}\n",
            me = hub.public_ip,
            gw = hub.gateway_ip,
        ));
    }
    Ok(format!("connections {{\n{conns}}}\nsecrets {{\n{secrets}}}\n"))
}

#[derive(Debug, Default, Clone, PartialEq)]
struct SaInfo {
    up: bool,
    established: Option<u64>,
    bytes_in: u64,
    bytes_out: u64,
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!(" {key}=");
    let start = text.find(&pat)? + pat.len();
    let rest = &text[start..];
    let end = rest.find([' ', '}']).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Reads `swanctl --list-sas --raw`: one `list-sa event {<name> {...}}` line per IKE SA.
fn parse_sas(raw: &str) -> HashMap<String, SaInfo> {
    let mut out: HashMap<String, SaInfo> = HashMap::new();
    for line in raw.lines() {
        let Some(rest) = line.strip_prefix("list-sa event {") else { continue };
        let Some((name, body)) = rest.split_once(" {") else { continue };
        let (ike, children) = body.split_once("child-sas {").unwrap_or((body, ""));
        let ike = format!(" {ike}");
        let mut info = SaInfo::default();
        let ike_up = field(&ike, "state") == Some("ESTABLISHED");
        let mut child_up = false;
        for child in children.split(" {name=").skip(1) {
            let child = format!(" name={child}");
            child_up |= field(&child, "state") == Some("INSTALLED");
            info.bytes_in += field(&child, "bytes-in").and_then(|v| v.parse().ok()).unwrap_or(0);
            info.bytes_out += field(&child, "bytes-out").and_then(|v| v.parse().ok()).unwrap_or(0);
        }
        info.up = ike_up && child_up;
        info.established = if ike_up { field(&ike, "established").and_then(|v| v.parse().ok()) } else { None };
        let entry = out.entry(name.to_string()).or_default();
        if info.up || !entry.up {
            *entry = info;
        }
    }
    out
}

/// Where the tunnel container's supervisor is. It starts over with a new connection while Azure
/// does not answer (see `entrypoint.sh`), and writes its progress as
/// `state phase=<phase> attempt=<n> attempts=<of>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Waiting,
    Answered,
    Up,
    Stuck,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Supervisor {
    phase: Phase,
    attempt: u32,
    attempts: u32,
}

impl Supervisor {
    fn trouble(&self) -> Trouble {
        match self.phase {
            Phase::Failed => Trouble::GaveUp,
            Phase::Stuck => Trouble::Stuck,
            Phase::Waiting if self.attempt > 1 => Trouble::NoAnswer,
            _ => Trouble::None,
        }
    }

    /// What a connect says while it waits.
    fn waiting_text(&self) -> String {
        match self.phase {
            Phase::Answered => "Azure answered, setting up the tunnel".to_string(),
            Phase::Waiting if self.attempt > 1 => {
                format!("Azure did not answer: starting over with a new connection (retry {} of {})", self.attempt - 1, self.attempts - 1)
            }
            _ => "Waiting for Azure to answer".to_string(),
        }
    }
}

fn parse_supervisor(raw: &str) -> Option<Supervisor> {
    let line = format!(" {}", raw.lines().find_map(|l| l.strip_prefix("state "))?);
    let phase = match field(&line, "phase")? {
        "waiting" => Phase::Waiting,
        "answered" => Phase::Answered,
        "up" => Phase::Up,
        "stuck" => Phase::Stuck,
        "failed" => Phase::Failed,
        _ => return None,
    };
    let number = |key: &str| field(&line, key).and_then(|v| v.parse::<u32>().ok());
    Some(Supervisor { phase, attempt: number("attempt")?.max(1), attempts: number("attempts")?.max(1) })
}

/// What the tunnel container knows.
struct Saved {
    hubs: Vec<S2sHub>,
    psks: BTreeMap<String, String>,
    running: bool,
}

impl Engine {
    async fn s2s_saved(&self) -> Saved {
        let mut saved = Saved { hubs: Vec::new(), psks: BTreeMap::new(), running: false };
        let Ok(info) = self.docker().inspect_container(CONTAINER, None::<qp::InspectContainerOptions>).await else {
            return saved;
        };
        let config = info.config.unwrap_or_default();
        if let Some(state) = config.labels.as_ref().and_then(|l| l.get(STATE_LABEL)) {
            saved.hubs = serde_json::from_str(state).unwrap_or_default();
        }
        for var in config.env.unwrap_or_default() {
            if let Some(json) = var.strip_prefix("CD_PSKS=") {
                saved.psks = serde_json::from_str(json).unwrap_or_default();
            }
        }
        saved.running = info.state.unwrap_or_default().running.unwrap_or(false);
        saved
    }

    /// The security associations and the supervisor state, in one call into the container.
    async fn s2s_tunnel(&self) -> (HashMap<String, SaInfo>, Option<Supervisor>) {
        let script = format!("cat {STATE_FILE} 2>/dev/null; swanctl --list-sas --raw 2>/dev/null");
        match self.exec_capture(CONTAINER, &["sh", "-c", &script], None).await {
            Ok(out) => {
                let text = out.stdout_text();
                (parse_sas(&text), parse_supervisor(&text))
            }
            Err(_) => (HashMap::new(), None),
        }
    }

    pub async fn s2s_status(&self) -> S2sStatus {
        let (progress, error) = {
            let rt = runtime().lock().unwrap();
            (rt.progress.clone(), rt.error.clone())
        };
        let saved = self.s2s_saved().await;
        let (sas, supervisor) = if saved.running { self.s2s_tunnel().await } else { (HashMap::new(), None) };
        let networks = self.networks().await.unwrap_or_default();
        let mut hubs = saved.hubs;
        for hub in &mut hubs {
            for n in &mut hub.networks {
                n.missing = !networks.iter().any(|d| d.name == n.name && d.subnet == n.subnet);
            }
            let sa = sas.get(&conn_key(&hub.gateway_id)).cloned().unwrap_or_default();
            hub.state = match (saved.running, sa.up) {
                (false, _) => TunnelState::Down,
                (true, true) => TunnelState::Up,
                (true, false) => TunnelState::Connecting,
            };
            hub.established = sa.established;
            hub.bytes_in = sa.bytes_in;
            hub.bytes_out = sa.bytes_out;
            hub.retry = supervisor.map_or(0, |s| s.attempt - 1);
            hub.retries = supervisor.map_or(0, |s| s.attempts - 1);
            hub.trouble = match (hub.state, supervisor) {
                (TunnelState::Connecting, Some(s)) => s.trouble(),
                _ => Trouble::None,
            };
        }
        S2sStatus { hubs, running: saved.running, progress, error }
    }

    /// Runs one change at a time and records its progress and outcome for the status.
    async fn s2s_run<F>(&self, on_progress: &impl Fn(), work: F) -> Result<()>
    where
        F: std::future::Future<Output = Result<()>>,
    {
        let Ok(_guard) = busy().try_lock() else {
            return Err(anyhow!("another Azure change is still running"));
        };
        runtime().lock().unwrap().error = None;
        let result = work.await;
        set_progress(None);
        if let Err(e) = &result {
            runtime().lock().unwrap().error = Some(e.to_string());
        }
        on_progress();
        result
    }

    fn s2s_step(&self, text: &str, on_progress: &impl Fn()) {
        set_progress(Some(text));
        on_progress();
    }

    /// Connects a Docker network to a virtual network gateway, joining this machine's existing
    /// connection to that gateway when there is one.
    pub async fn s2s_connect(&self, req: &S2sRequest, on_progress: impl Fn()) -> Result<()> {
        self.s2s_run(&on_progress, self.s2s_connect_inner(req, &on_progress)).await
    }

    async fn s2s_connect_inner(&self, req: &S2sRequest, on_progress: &impl Fn()) -> Result<()> {
        let saved = self.s2s_saved().await;
        let (mut hubs, mut psks) = (saved.hubs, saved.psks);
        let network = self
            .networks()
            .await?
            .into_iter()
            .find(|n| n.name == req.network)
            .ok_or_else(|| anyhow!("the network {} does not exist", req.network))?;
        s2s_applicable(&network).map_err(|e| anyhow!("{}: {e}", network.name))?;
        if let Some(other) = hubs.iter().find(|h| h.gateway_id != req.gateway_id && h.networks.iter().any(|n| n.name == req.network)) {
            return Err(anyhow!("{} is already connected to {}; disconnect it there first", req.network, other.hub_name));
        }

        self.s2s_step("Signing in to Azure", on_progress);
        let arm = Arm::new(&req.context).await?;
        let index = hubs.iter().position(|h| h.gateway_id.eq_ignore_ascii_case(&req.gateway_id));
        let mut hub = match index {
            Some(i) => hubs[i].clone(),
            None => {
                self.s2s_step("Reading the gateway", on_progress);
                let gw = arm.hub(&req.gateway_id).await?.ok_or_else(|| anyhow!("that is not a VPN gateway"))?;
                if let Some(why) = gw.unusable {
                    return Err(anyhow!("{}: {why}", gw.name));
                }
                let (local_gateway_name, connection_name) = azure::join_names(&gw.name);
                S2sHub {
                    gateway_id: gw.gateway_id,
                    hub_name: gw.name,
                    vnet_name: gw.vnet_name,
                    resource_group: gw.resource_group,
                    location: gw.location,
                    gateway_ip: gw.public_ip,
                    local_gateway_name,
                    connection_name,
                    ..Default::default()
                }
            }
        };
        hub.context = req.context.clone();
        hub.subscription_id = req.subscription_id.clone();
        hub.subscription_name = req.subscription_name.clone();
        hub.public_ip = req.public_ip.trim().to_string();
        hub.remote_prefixes = clean_list(&req.remote_prefixes);
        hub.networks.retain(|n| n.name != req.network);
        hub.networks.push(S2sNetwork {
            name: network.name.clone(),
            subnet: network.subnet.clone(),
            dns_servers: clean_list(&req.dns_servers),
            missing: false,
        });
        let subnets: Vec<String> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
        let others: Vec<&S2sHub> = hubs.iter().filter(|h| !h.gateway_id.eq_ignore_ascii_case(&hub.gateway_id)).collect();
        let dns: Vec<String> = hub.networks.iter().flat_map(|n| n.dns_servers.clone()).collect();
        s2s_validate(&subnets, &hub.remote_prefixes, &dns, &hub.public_ip, &others).map_err(|e| anyhow!(e))?;

        self.s2s_step(&format!("Updating the local network gateway {}", hub.local_gateway_name), on_progress);
        arm.put_local_gateway(&hub, &subnets).await?;
        self.s2s_step(&format!("Setting up the connection {} (Azure takes a minute or two)", hub.connection_name), on_progress);
        let psk = arm.ensure_connection(&hub).await?;
        psks.insert(hub.gateway_id.clone(), psk);

        let key = conn_key(&hub.gateway_id);
        match index {
            Some(i) => hubs[i] = hub,
            None => hubs.push(hub),
        }
        self.s2s_deploy(&hubs, &psks, on_progress).await?;
        self.s2s_wait_up(&[key], on_progress).await;
        Ok(())
    }

    /// Changes the DNS servers of a network, and the remote prefixes and public address of its
    /// connection. Only a new public address (or a changed Docker subnet) touches Azure, where the
    /// local network gateway is updated and the connection is checked.
    pub async fn s2s_update(&self, update: &S2sUpdate, on_progress: impl Fn()) -> Result<()> {
        self.s2s_run(&on_progress, self.s2s_update_inner(update, &on_progress)).await
    }

    async fn s2s_update_inner(&self, update: &S2sUpdate, on_progress: &impl Fn()) -> Result<()> {
        let saved = self.s2s_saved().await;
        let (mut hubs, mut psks) = (saved.hubs, saved.psks);
        let i = hubs
            .iter()
            .position(|h| h.networks.iter().any(|n| n.name == update.network))
            .ok_or_else(|| anyhow!("{} is not connected to Azure", update.network))?;
        let mut hub = hubs[i].clone();
        let networks = self.networks().await?;
        let old_subnets: Vec<String> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
        for n in &mut hub.networks {
            if let Some(d) = networks.iter().find(|d| d.name == n.name && Ipv4Net::parse(&d.subnet).is_ok()) {
                n.subnet = d.subnet.clone();
            }
            if n.name == update.network {
                n.dns_servers = clean_list(&update.dns_servers);
            }
        }
        let subnets: Vec<String> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
        let address_changed = hub.public_ip != update.public_ip.trim();
        hub.public_ip = update.public_ip.trim().to_string();
        hub.remote_prefixes = clean_list(&update.remote_prefixes);
        let others: Vec<&S2sHub> = hubs.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, h)| h).collect();
        let dns: Vec<String> = hub.networks.iter().flat_map(|n| n.dns_servers.clone()).collect();
        s2s_validate(&subnets, &hub.remote_prefixes, &dns, &hub.public_ip, &others).map_err(|e| anyhow!(e))?;

        if address_changed || subnets != old_subnets {
            self.s2s_step("Signing in to Azure", on_progress);
            let arm = Arm::new(&hub.context).await?;
            self.s2s_step(&format!("Updating the local network gateway {}", hub.local_gateway_name), on_progress);
            arm.put_local_gateway(&hub, &subnets).await?;
            // Also brings back a connection that was deleted in Azure meanwhile (with a new key).
            self.s2s_step(&format!("Checking the connection {}", hub.connection_name), on_progress);
            let psk = arm.ensure_connection(&hub).await?;
            psks.insert(hub.gateway_id.clone(), psk);
        }
        let key = conn_key(&hub.gateway_id);
        hubs[i] = hub;
        self.s2s_deploy(&hubs, &psks, on_progress).await?;
        self.s2s_wait_up(&[key], on_progress).await;
        Ok(())
    }

    /// Takes a network off its connection. With `update_azure`, the local network gateway drops
    /// its subnet, or, for the last network of a gateway, this machine's connection and local
    /// network gateway are deleted. The tunnel container and image go with the last connection.
    pub async fn s2s_disconnect(&self, network: &str, update_azure: bool, on_progress: impl Fn()) -> Result<()> {
        self.s2s_run(&on_progress, self.s2s_disconnect_inner(network, update_azure, &on_progress)).await
    }

    async fn s2s_disconnect_inner(&self, network: &str, update_azure: bool, on_progress: &impl Fn()) -> Result<()> {
        let saved = self.s2s_saved().await;
        let (mut hubs, mut psks) = (saved.hubs, saved.psks);
        let i = hubs
            .iter()
            .position(|h| h.networks.iter().any(|n| n.name == network))
            .ok_or_else(|| anyhow!("{network} is not connected to Azure"))?;
        let mut hub = hubs[i].clone();
        hub.networks.retain(|n| n.name != network);
        if update_azure {
            self.s2s_step("Signing in to Azure", on_progress);
            let arm = Arm::new(&hub.context).await?;
            if hub.networks.is_empty() {
                self.s2s_step(&format!("Removing {} and {} from Azure", hub.connection_name, hub.local_gateway_name), on_progress);
                arm.remove_connection(&hub).await?;
            } else {
                self.s2s_step(&format!("Updating the local network gateway {}", hub.local_gateway_name), on_progress);
                let subnets: Vec<String> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
                arm.put_local_gateway(&hub, &subnets).await?;
            }
        }
        if hub.networks.is_empty() {
            psks.remove(&hub.gateway_id);
            hubs.remove(i);
        } else {
            hubs[i] = hub;
        }
        if hubs.is_empty() {
            self.s2s_step("Removing the tunnel", on_progress);
            self.s2s_remove_container().await;
            self.s2s_remove_images(None).await;
            Ok(())
        } else {
            self.s2s_deploy(&hubs, &psks, on_progress).await
        }
    }

    async fn s2s_remove_container(&self) {
        let docker = self.docker();
        let _ = docker.stop_container(CONTAINER, Some(qp::StopContainerOptionsBuilder::default().t(10).build())).await;
        let _ = docker.remove_container(CONTAINER, Some(qp::RemoveContainerOptionsBuilder::default().force(true).build())).await;
    }

    /// Removes tunnel images, except `keep`.
    async fn s2s_remove_images(&self, keep: Option<&str>) {
        let docker = self.docker();
        let mut filters: HashMap<String, Vec<String>> = HashMap::new();
        filters.insert("reference".to_string(), vec![IMAGE_REPO.to_string()]);
        let opts = qp::ListImagesOptionsBuilder::default().filters(&filters).build();
        for image in docker.list_images(Some(opts)).await.unwrap_or_default() {
            if keep.is_some_and(|k| image.repo_tags.iter().any(|t| t == k)) {
                continue;
            }
            let _ = docker.remove_image(&image.id, Some(qp::RemoveImageOptionsBuilder::default().force(true).build()), None).await;
        }
    }

    async fn s2s_build_image(&self, tag: &str) -> Result<()> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, text, mode) in [("Dockerfile", DOCKERFILE, 0o644), ("entrypoint.sh", ENTRYPOINT, 0o755), ("strongswan.conf", STRONGSWAN_CONF, 0o644)] {
            let data = unix(text).into_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            tar.append_data(&mut header, name, data.as_slice())?;
        }
        let context = tar.into_inner()?;
        let opts = qp::BuildImageOptionsBuilder::default().dockerfile("Dockerfile").t(tag).rm(true).forcerm(true).build();
        let mut stream = self.docker().build_image(opts, None, Some(bollard::body_full(bytes::Bytes::from(context))));
        let mut last = String::new();
        while let Some(item) = stream.next().await {
            let info = item.map_err(|e| anyhow!("could not build the tunnel image: {e}"))?;
            if let Some(err) = info.error.or(info.error_detail.and_then(|d| d.message)) {
                return Err(anyhow!("could not build the tunnel image: {}", err.trim()));
            }
            if let Some(line) = info.stream.filter(|l| !l.trim().is_empty()) {
                last = line.trim().to_string();
            }
        }
        self.docker()
            .inspect_image(tag)
            .await
            .map(|_| ())
            .map_err(|_| anyhow!("the tunnel image was not built ({last})"))
    }

    /// (Re)creates the tunnel container for these connections.
    async fn s2s_deploy(&self, hubs: &[S2sHub], psks: &BTreeMap<String, String>, on_progress: &impl Fn()) -> Result<()> {
        let docker = self.docker();
        let image = image_ref();
        if docker.inspect_image(&image).await.is_err() {
            self.s2s_step("Building the tunnel image (first time only, about a minute)", on_progress);
            self.s2s_build_image(&image).await?;
        }
        self.s2s_step("Starting the tunnel", on_progress);
        let config = render_swanctl(hubs, psks)?;
        let stored: Vec<S2sHub> = hubs
            .iter()
            .map(|h| S2sHub {
                networks: h.networks.iter().map(|n| S2sNetwork { missing: false, ..n.clone() }).collect(),
                state: TunnelState::Down,
                established: None,
                bytes_in: 0,
                bytes_out: 0,
                trouble: Trouble::None,
                retry: 0,
                retries: 0,
                ..h.clone()
            })
            .collect();
        let mut labels = HashMap::new();
        labels.insert(LABEL.to_string(), "tunnel".to_string());
        labels.insert(STATE_LABEL.to_string(), serde_json::to_string(&stored)?);
        let env = vec![
            format!("CD_SWANCTL={}", base64::engine::general_purpose::STANDARD.encode(config.as_bytes())),
            format!("CD_PSKS={}", serde_json::to_string(psks)?),
            format!("CD_RETRIES={NAT_RETRIES}"),
        ];
        let body = bm::ContainerCreateBody {
            image: Some(image.clone()),
            labels: Some(labels),
            env: Some(env),
            host_config: Some(bm::HostConfig {
                privileged: Some(true),
                network_mode: Some("host".to_string()),
                binds: Some(vec!["/lib/modules:/lib/modules:ro".to_string()]),
                restart_policy: Some(bm::RestartPolicy { name: Some(bm::RestartPolicyNameEnum::UNLESS_STOPPED), maximum_retry_count: None }),
                ..Default::default()
            }),
            ..Default::default()
        };
        self.s2s_remove_container().await;
        let opts = qp::CreateContainerOptionsBuilder::default().name(CONTAINER).build();
        docker.create_container(Some(opts), body).await?;
        docker.start_container(CONTAINER, None::<qp::StartContainerOptions>).await?;
        self.s2s_remove_images(Some(&image)).await;
        Ok(())
    }

    /// Restarts the tunnel. It starts over with a fresh set of retries, which is what to do after
    /// it gave up on Azure not answering.
    pub async fn s2s_restart(&self, on_progress: impl Fn()) -> Result<()> {
        self.s2s_run(&on_progress, self.s2s_restart_inner(&on_progress)).await
    }

    async fn s2s_restart_inner(&self, on_progress: &impl Fn()) -> Result<()> {
        let saved = self.s2s_saved().await;
        if saved.hubs.is_empty() {
            return Err(anyhow!("no network is connected to Azure"));
        }
        self.s2s_step("Restarting the tunnel", on_progress);
        let opts = qp::RestartContainerOptionsBuilder::default().t(10).build();
        self.docker().restart_container(CONTAINER, Some(opts)).await?;
        let keys: Vec<String> = saved.hubs.iter().map(|h| conn_key(&h.gateway_id)).collect();
        self.s2s_wait_up(&keys, on_progress).await;
        Ok(())
    }

    /// Waits for the tunnel to come up, through the retries it makes itself. Not coming up is not
    /// an error: the status shows it, and why it may be.
    async fn s2s_wait_up(&self, keys: &[String], on_progress: &impl Fn()) {
        let started = Instant::now();
        let mut shown = String::new();
        while started.elapsed() < WAIT_UP {
            let (sas, supervisor) = self.s2s_tunnel().await;
            if keys.iter().all(|k| sas.get(k).is_some_and(|s| s.up)) {
                return;
            }
            if supervisor.is_some_and(|s| matches!(s.phase, Phase::Failed | Phase::Stuck)) {
                return;
            }
            let text = supervisor.map_or_else(|| "Waiting for Azure to answer".to_string(), |s| s.waiting_text());
            if text != shown {
                self.s2s_step(&text, on_progress);
                shown = text;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &str = "list-sa event {hub-1 {uniqueid=2 version=2 state=ESTABLISHED local-host=192.168.127.2 established=852 rekey-time=12478 child-sas {net-4 {name=net uniqueid=4 reqid=1 state=INSTALLED mode=TUNNEL bytes-in=9979 packets-in=21 bytes-out=3503 local-ts=[172.29.10.0/24] remote-ts=[10.100.0.0/22]}}}}\n\
list-sa event {hub-2 {uniqueid=3 version=2 state=CONNECTING local-host=192.168.127.2 child-sas {}}}\n\
list-sas reply {}\n";

    #[test]
    fn parses_security_associations() {
        let sas = parse_sas(RAW);
        assert_eq!(sas["hub-1"], SaInfo { up: true, established: Some(852), bytes_in: 9979, bytes_out: 3503 });
        assert!(!sas["hub-2"].up);
        assert_eq!(sas["hub-2"].established, None);
    }

    #[test]
    fn renders_one_connection_per_gateway() {
        let hub = S2sHub {
            gateway_id: "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/virtualNetworkGateways/vgw".into(),
            hub_name: "vgw".into(),
            gateway_ip: "198.51.100.10".into(),
            public_ip: "203.0.113.70".into(),
            remote_prefixes: vec!["10.100.0.0/22".into()],
            networks: vec![
                S2sNetwork { name: "a".into(), subnet: "172.29.10.0/24".into(), dns_servers: vec!["10.200.0.4".into()], missing: false },
                S2sNetwork { name: "b".into(), subnet: "172.29.11.0/24".into(), dns_servers: vec![], missing: false },
            ],
            ..Default::default()
        };
        let mut psks = BTreeMap::new();
        psks.insert(hub.gateway_id.clone(), "secret\"key".to_string());
        let conf = render_swanctl(&[hub.clone()], &psks).unwrap();
        let key = conn_key(&hub.gateway_id);
        assert!(conf.contains(&format!("  {key} {{\n")));
        assert!(conf.contains("local_ts = 172.29.10.0/24,172.29.11.0/24\n"));
        assert!(conf.contains("remote_ts = 10.100.0.0/22,10.200.0.4/32\n"));
        assert!(conf.contains("id = 203.0.113.70\n") && conf.contains("remote_addrs = 198.51.100.10\n"));
        assert!(conf.contains("secret = 0sc2VjcmV0ImtleQ==\n"));
        assert!(render_swanctl(&[hub], &BTreeMap::new()).is_err());
    }

    #[test]
    fn reads_the_supervisor_state() {
        let raw = "state phase=waiting attempt=2 attempts=4\nlist-sas reply {}\n";
        assert_eq!(parse_supervisor(raw), Some(Supervisor { phase: Phase::Waiting, attempt: 2, attempts: 4 }));
        assert_eq!(parse_supervisor("list-sas reply {}\n"), None);
        assert_eq!(parse_supervisor("state phase=weird attempt=1 attempts=4\n"), None);
        // the state line does not disturb the security associations around it
        assert!(parse_sas(&format!("state phase=up attempt=1 attempts=4\n{RAW}"))["hub-1"].up);
    }

    #[test]
    fn tells_why_the_tunnel_does_not_come_up() {
        let at = |phase, attempt| Supervisor { phase, attempt, attempts: 4 };
        assert_eq!(at(Phase::Waiting, 1).trouble(), Trouble::None);
        assert_eq!(at(Phase::Waiting, 3).trouble(), Trouble::NoAnswer);
        assert_eq!(at(Phase::Answered, 3).trouble(), Trouble::None);
        assert_eq!(at(Phase::Up, 2).trouble(), Trouble::None);
        assert_eq!(at(Phase::Stuck, 1).trouble(), Trouble::Stuck);
        assert_eq!(at(Phase::Failed, 4).trouble(), Trouble::GaveUp);
        assert_eq!(at(Phase::Waiting, 1).waiting_text(), "Waiting for Azure to answer");
        assert_eq!(at(Phase::Waiting, 3).waiting_text(), "Azure did not answer: starting over with a new connection (retry 2 of 3)");
    }
}
