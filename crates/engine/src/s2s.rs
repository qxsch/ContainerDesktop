//! One S2S gateway per Azure VNet. All attached Docker bridges share its transport
//! but have independent DNS listeners. Runtime keys never enter container metadata.

use crate::azure::{self, Arm};
use crate::client::Engine;
use anyhow::{anyhow, ensure, Result};
use base64::Engine as _;
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models::*;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const CONTAINER: &str = "cd-s2s";
const LABEL: &str = "dev.containerdesktop.s2s";
const STATE_LABEL: &str = "dev.containerdesktop.s2s.state";
const IMAGE_REPO: &str = "container-desktop/s2s";
const DOCKERFILE: &str = include_str!("s2s/Dockerfile");
const ENTRYPOINT: &str = include_str!("s2s/entrypoint.sh");
const GATEWAY: &str = include_str!("s2s/gateway.py");
const STRONGSWAN_CONF: &str = include_str!("s2s/strongswan.conf");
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
    for part in [DOCKERFILE, ENTRYPOINT, STRONGSWAN_CONF, GATEWAY] {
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
    running: Vec<String>,
}

fn device(id: &str) -> String {
    format!("cd{}", &conn_key(id)[4..])
}

fn gateway_name(vnet: &str) -> String {
    let clean: String = vnet.chars().map(|c| if c.is_ascii_alphanumeric() || ".-_".contains(c) { c } else { '-' }).collect();
    format!("cd-s2s-{clean}")
}

fn validate(hub: &S2sHub, others: &[S2sHub]) -> Result<()> {
    let subnets: Vec<_> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
    let dns: Vec<_> = hub.networks.iter().flat_map(|n| n.dns_servers.clone()).collect();
    let other: Vec<_> = others.iter().filter(|h| !h.gateway_id.eq_ignore_ascii_case(&hub.gateway_id)).collect();
    let ip = if hub.relay.is_some() { &hub.gateway_ip } else { &hub.public_ip };
    ensure!(!hub.remote_prefixes.is_empty(), "Enter Azure address ranges");
    ensure!(dns.iter().all(|d| d.parse::<std::net::Ipv4Addr>().is_ok()), "Enter DNS server IPv4 addresses");
    ensure!(hub.networks.iter().all(|n| n.gateway.parse::<std::net::Ipv4Addr>().is_ok()), "A Docker bridge with a gateway address is required");
    let routes = hub.traffic_selectors();
    for other in &other {
        ensure!(overlapping(&routes, &other.traffic_selectors()).is_empty(), "A route or DNS server overlaps the gateway for {}", other.vnet_name);
    }
    if let Some(relay) = &hub.relay {
        let pool = Ipv4Net::parse(&relay.pool).map_err(|e| anyhow!(e))?;
        for subnet in &subnets {
            let local = Ipv4Net::parse(subnet).map_err(|e| anyhow!(e))?;
            ensure!(pool.len <= local.len && pool.overlaps(&local), "Choose a Docker subnet within {}", relay.pool);
        }
    }
    ensure!(overlapping(&routes, std::slice::from_ref(&hub.gateway_ip)).is_empty(), "Do not route the VPN endpoint through itself");
    s2s_validate(&subnets, &routes, &dns, ip, &other).map_err(|e| anyhow!(e))
}

impl Engine {
    fn publish_dns(&self, hubs: &[S2sHub], networks: &[NetworkSummary]) {
        if self.endpoint != crate::backend::relay::PIPE_ENDPOINT || !crate::backend::is_bundled() {
            return;
        }
        let mut dns = HashMap::new();
        for n in hubs.iter().flat_map(|h| &h.networks) {
            if !n.dns_servers.is_empty() && networks.iter().any(|d| d.id == n.network_id && d.gateway == n.gateway && d.subnet == n.subnet) {
                dns.insert(n.name.clone(), n.gateway.clone());
                dns.insert(n.network_id.clone(), n.gateway.clone());
            }
        }
        *crate::backend::proxy::BRIDGE_DNS.write().unwrap() = dns;
    }

    pub(crate) async fn refresh_s2s_dns(&self) {
        if self.endpoint != crate::backend::relay::PIPE_ENDPOINT || !crate::backend::is_bundled() {
            return;
        }
        match self.s2s_saved().await {
            Ok(saved) if saved.hubs.is_empty() => self.publish_dns(&[], &[]),
            Ok(saved) => match self.networks().await {
                Ok(networks) => self.publish_dns(&saved.hubs, &networks),
                Err(e) => eprintln!("Cannot refresh S2S bridges: {e}"),
            },
            Err(e) => eprintln!("Cannot refresh S2S DNS: {e}"),
        }
    }

    pub async fn s2s_power(&self, start: bool) -> Result<()> {
        let _guard = busy().try_lock().map_err(|_| anyhow!("Another Azure change is still running"))?;
        let saved = self.s2s_saved().await?;
        let mut errors = Vec::new();
        let mut done = Vec::new();
        for hub in saved.hubs {
            if saved.running.contains(&hub.container) == start || done.contains(&hub.container) {
                continue;
            }
            let result = if start {
                self.docker().start_container(&hub.container, None::<qp::StartContainerOptions>).await
            } else {
                self.docker().stop_container(&hub.container, Some(qp::StopContainerOptionsBuilder::default().t(20).build())).await
            };
            if let Err(e) = result {
                errors.push(format!("{}: {e}", hub.container));
            }
            done.push(hub.container);
        }
        ensure!(errors.is_empty(), "{}", errors.join("; "));
        Ok(())
    }

    pub(crate) async fn s2s_dns(&self, network: &str) -> Result<Option<String>> {
        let saved = self.s2s_saved().await?;
        let Some(n) = saved.hubs.iter().flat_map(|h| &h.networks).find(|n| n.name == network || n.network_id == network) else { return Ok(None) };
        if n.gateway.is_empty() || n.dns_servers.is_empty() {
            return Ok(None);
        }
        let actual = self.docker().inspect_network(network, None::<qp::InspectNetworkOptions>).await?;
        ensure!(actual.id.as_deref() == Some(&n.network_id), "Docker network changed; reconnect it to the VNet first");
        Ok(Some(n.gateway.clone()))
    }

    async fn s2s_saved(&self) -> Result<Saved> {
        let mut saved = Saved { hubs: Vec::new(), running: Vec::new() };
        let filters = HashMap::from([("label".to_owned(), vec![LABEL.to_owned()])]);
        let opts = qp::ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
        for c in self.docker().list_containers(Some(opts)).await? {
            let labels = c.labels.unwrap_or_default();
            let name = c.names.as_ref().and_then(|a| a.first()).map(|n| n.trim_start_matches('/')).ok_or_else(|| anyhow!("Missing S2S container name"))?;
            let running = c.state.map(|s| s.to_string()).as_deref() == Some("running");
            match labels.get(LABEL).map(String::as_str) {
                Some("tunnel") if name == CONTAINER => {
                    let mut old: Vec<S2sHub> = serde_json::from_str(labels.get(STATE_LABEL).ok_or_else(|| anyhow!("Missing legacy gateway state"))?)?;
                    for h in &mut old {
                        h.container = name.into();
                    }
                    saved.hubs.extend(old);
                }
                Some("gateway") => {
                    let opts = qp::DownloadFromContainerOptionsBuilder::default().path("/data/summary.json").build();
                    let mut archive = Box::pin(self.docker().download_from_container(name, Some(opts)));
                    let mut bytes = Vec::new();
                    while let Some(chunk) = archive.next().await {
                        match chunk {
                            Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => break,
                            other => bytes.extend_from_slice(&other?),
                        }
                        ensure!(bytes.len() < 1024 * 1024, "Gateway summary too large");
                    }
                    if bytes.is_empty() {
                        continue;
                    } // Enrollment still in progress.
                    let mut tar = tar::Archive::new(bytes.as_slice());
                    let mut json = String::new();
                    tar.entries()?.next().ok_or_else(|| anyhow!("Missing gateway summary"))??.read_to_string(&mut json)?;
                    let mut hub: S2sHub = serde_json::from_str(&json)?;
                    ensure!(labels.get(STATE_LABEL) == Some(&hub.vnet_id), "Mismatched VNet identity for {name}");
                    hub.container = name.to_owned();
                    saved.hubs.push(hub);
                }
                _ => continue,
            }
            if running {
                saved.running.push(name.into());
            }
        }
        Ok(saved)
    }

    /// The security associations and the supervisor state, in one call into the container.
    async fn s2s_tunnel(&self, hub: &S2sHub) -> (SaInfo, Option<Supervisor>, bool) {
        let script = if hub.relay.is_some() {
            "test ! -e /run/dns-ready || echo dns; wg show \"$CD_DEVICE\" latest-handshakes; wg show \"$CD_DEVICE\" transfer".to_string()
        } else {
            format!("test ! -e /run/dns-ready || echo dns; cat {STATE_FILE} 2>/dev/null; swanctl --list-sas --raw 2>/dev/null")
        };
        match self.exec_capture(&hub.container, &["sh", "-c", &script], None).await {
            Ok(out) => {
                let text = out.stdout_text();
                let dns = text.starts_with("dns\n");
                if let Some(relay) = &hub.relay {
                    let mut sa = SaInfo::default();
                    for line in text.lines() {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        match fields.as_slice() {
                            [key, ts] if *key == relay.public_key => {
                                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                                if let Ok(t) = ts.parse::<u64>() {
                                    sa.up = t > 0 && now.abs_diff(t) < 180;
                                    sa.established = sa.up.then(|| now.saturating_sub(t));
                                }
                            }
                            [key, rx, tx] if *key == relay.public_key => {
                                sa.bytes_in = rx.parse().unwrap_or_default();
                                sa.bytes_out = tx.parse().unwrap_or_default();
                            }
                            _ => (),
                        }
                    }
                    return (sa, None, dns);
                }
                (parse_sas(&text).remove(&conn_key(&hub.gateway_id)).unwrap_or_default(), parse_supervisor(&text), dns)
            }
            Err(_) => (SaInfo::default(), None, false),
        }
    }

    pub async fn s2s_status(&self) -> S2sStatus {
        let (progress, error) = {
            let rt = runtime().lock().unwrap();
            (rt.progress.clone(), rt.error.clone())
        };
        let saved = match self.s2s_saved().await {
            Ok(s) => s,
            Err(e) => return S2sStatus { progress, error: Some(e.to_string()), ..Default::default() },
        };
        let networks = match self.networks().await {
            Ok(n) => n,
            Err(e) => return S2sStatus { progress, error: Some(e.to_string()), ..Default::default() },
        };
        self.publish_dns(&saved.hubs, &networks);
        let mut hubs = saved.hubs;
        for hub in &mut hubs {
            for n in &mut hub.networks {
                n.missing = !networks.iter().any(|d| d.name == n.name && d.subnet == n.subnet && (n.network_id.is_empty() || n.network_id == d.id));
            }
            let running = saved.running.contains(&hub.container);
            let (sa, supervisor, dns) = if running { self.s2s_tunnel(hub).await } else { (SaInfo::default(), None, false) };
            hub.dns_ready = dns;
            hub.state = match (running, sa.up) {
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
        S2sStatus { hubs, running: !saved.running.is_empty(), progress, error }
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
        let hubs = self.s2s_saved().await?.hubs;
        let networks = self.networks().await?;
        let network = networks.iter().find(|n| n.name == req.network).ok_or_else(|| anyhow!("the network {} does not exist", req.network))?;
        s2s_applicable(network).map_err(|e| anyhow!("{}: {e}", network.name))?;
        if let Some(other) = hubs.iter().find(|h| !h.gateway_id.eq_ignore_ascii_case(&req.gateway_id) && h.networks.iter().any(|n| n.name == req.network)) {
            return Err(anyhow!("{} is already connected to {}; disconnect it there first", req.network, other.hub_name));
        }

        self.s2s_step("Signing in to Azure", on_progress);
        let arm = Arm::new(&req.context).await?;
        self.s2s_step("Reading the gateway", on_progress);
        let gw = if let Some(enroll) = &req.wireguard {
            let gw = arm.relay(&req.gateway_id, &req.subscription_id).await?.ok_or_else(|| anyhow!("Relay has no public IPv4 address"))?;
            ensure!(
                gw.relay.as_ref().is_some_and(|r| r.vm_id == enroll.vm_id && r.public_key == enroll.public_key) && gw.public_ip == enroll.public_ip,
                "Relay changed. Refresh before enrolling."
            );
            gw
        } else {
            arm.hub(&req.gateway_id).await?.ok_or_else(|| anyhow!("That is not a VPN gateway"))?
        };
        if let Some(why) = gw.unusable {
            return Err(anyhow!("{}: {why}", gw.name));
        }
        ensure!(!gw.vnet_id.is_empty() && !gw.vnet_name.is_empty(), "Cannot determine the gateway VNet. Check Azure network read permissions.");
        ensure!(
            !hubs.iter().any(|h| h.vnet_id.eq_ignore_ascii_case(&gw.vnet_id) && !h.gateway_id.eq_ignore_ascii_case(&gw.gateway_id)),
            "This VNet already has a gateway. Disconnect it before switching transports."
        );
        let existing = hubs.iter().find(|h| h.gateway_id.eq_ignore_ascii_case(&req.gateway_id));
        let mut hub = if let Some(h) = existing {
            ensure!(h.container != CONTAINER, "Disconnect the legacy cd-s2s tunnel first");
            ensure!(h.relay == gw.relay && h.vnet_id.eq_ignore_ascii_case(&gw.vnet_id), "Gateway identity changed; verify it before reconnecting.");
            ensure!(h.networks.iter().all(|n| n.name != req.network || n.network_id == network.id), "Network was recreated. Disconnect it before rebinding.");
            h.clone()
        } else {
            let (local_gateway_name, connection_name) = if gw.relay.is_some() { Default::default() } else { azure::join_names(&gw.name) };
            S2sHub {
                gateway_id: gw.gateway_id,
                hub_name: gw.name,
                container: gateway_name(&gw.vnet_name),
                vnet_id: gw.vnet_id,
                vnet_name: gw.vnet_name,
                relay: gw.relay,
                resource_group: gw.resource_group,
                location: gw.location,
                local_gateway_name,
                connection_name,
                ..Default::default()
            }
        };
        hub.gateway_ip = gw.public_ip;
        hub.context = req.context.clone();
        hub.subscription_id = req.subscription_id.clone();
        hub.subscription_name = req.subscription_name.clone();
        hub.public_ip = if hub.relay.is_some() { String::new() } else { req.public_ip.trim().to_string() };
        hub.remote_prefixes = clean_list(&req.remote_prefixes);
        hub.networks.retain(|n| n.name != req.network);
        hub.networks.push(S2sNetwork {
            network_id: network.id.clone(),
            gateway: network.gateway.clone(),
            name: network.name.clone(),
            subnet: network.subnet.clone(),
            dns_servers: clean_list(&req.dns_servers),
            missing: false,
        });
        validate(&hub, &hubs)?;
        for n in &hub.networks {
            ensure!(
                networks.iter().any(|d| d.id == n.network_id && d.subnet == n.subnet && d.gateway == n.gateway),
                "Bridge {} has changed. Reattach it before adding another bridge.",
                n.name
            );
        }
        let local: Vec<_> = networks.iter().map(|d| d.subnet.clone()).collect();
        if let Some((remote, local)) = overlapping(&hub.traffic_selectors(), &local).first() {
            return Err(anyhow!("Route {remote} overlaps Docker subnet {local}"));
        }
        let created = self.prepare_gateway(&mut hub, on_progress).await?;
        let result = self.enroll_gateway(&hub, &arm, req, &network.subnet, on_progress).await;
        if result.is_err() && created {
            // Preserve the key for idempotent retries, even if the Azure response was lost.
            self.docker().remove_container(&hub.container, Some(qp::RemoveContainerOptionsBuilder::default().force(true).build())).await?;
        }
        self.s2s_deploy(&hub, result?, on_progress).await
    }

    async fn enroll_gateway(&self, hub: &S2sHub, arm: &Arm, req: &S2sRequest, subnet: &str, on_progress: &impl Fn()) -> Result<Option<String>> {
        let psk = if hub.relay.is_some() {
            self.s2s_step("Enrolling this Docker subnet on the relay", on_progress);
            let key = self.peer_key(hub).await?;
            azure::change_peer(hub, subnet, &key, req.wireguard.as_ref(), false).await?;
            None
        } else {
            self.s2s_step(&format!("Updating the local network gateway {}", hub.local_gateway_name), on_progress);
            let subnets: Vec<_> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
            arm.put_local_gateway(hub, &subnets).await?;
            self.s2s_step("Setting up the VPN connection", on_progress);
            Some(arm.ensure_connection(hub).await?)
        };
        Ok(psk)
    }

    /// DNS-only updates within the existing traffic selectors require no cloud access.
    pub async fn s2s_update(&self, update: &S2sUpdate, on_progress: impl Fn()) -> Result<()> {
        self.s2s_run(&on_progress, self.s2s_update_inner(update, &on_progress)).await
    }

    async fn s2s_update_inner(&self, update: &S2sUpdate, on_progress: &impl Fn()) -> Result<()> {
        let hubs = self.s2s_saved().await?.hubs;
        let i = hubs
            .iter()
            .position(|h| h.networks.iter().any(|n| n.name == update.network))
            .ok_or_else(|| anyhow!("{} is not connected to Azure", update.network))?;
        let mut hub = hubs[i].clone();
        let networks = self.networks().await?;
        ensure!(hub.container != CONTAINER, "Disconnect the legacy cd-s2s tunnel before editing this VNet.");
        for n in &mut hub.networks {
            ensure!(networks.iter().any(|d| d.id == n.network_id && d.subnet == n.subnet), "Network {} changed. Disconnect and reattach it.", n.name);
            if n.name == update.network {
                n.dns_servers = clean_list(&update.dns_servers);
            }
        }
        let subnets: Vec<String> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
        let address_changed = hub.relay.is_none() && hub.public_ip != update.public_ip.trim();
        if address_changed {
            hub.public_ip = update.public_ip.trim().to_string();
        }
        hub.remote_prefixes = clean_list(&update.remote_prefixes);
        validate(&hub, &hubs)?;

        let mut psk = None;
        if hub.relay.is_none() && (address_changed || hubs[i].traffic_selectors() != hub.traffic_selectors()) {
            self.s2s_step("Signing in to Azure", on_progress);
            let arm = Arm::new(&hub.context).await?;
            self.s2s_step(&format!("Updating the local network gateway {}", hub.local_gateway_name), on_progress);
            if address_changed {
                arm.put_local_gateway(&hub, &subnets).await?;
            }
            // Also brings back a connection that was deleted in Azure meanwhile (with a new key).
            self.s2s_step(&format!("Checking the connection {}", hub.connection_name), on_progress);
            psk = Some(arm.ensure_connection(&hub).await?);
        }
        self.s2s_deploy(&hub, psk, on_progress).await
    }

    /// Takes a network off its connection. With `update_azure`, the local network gateway drops
    /// its subnet, or, for the last network of a gateway, this machine's connection and local
    /// network gateway are deleted. WireGuard revokes only the selected subnet.
    pub async fn s2s_disconnect(&self, network: &str, update_azure: bool, on_progress: impl Fn()) -> Result<()> {
        self.s2s_run(&on_progress, self.s2s_disconnect_inner(network, update_azure, &on_progress)).await
    }

    async fn s2s_disconnect_inner(&self, network: &str, update_azure: bool, on_progress: &impl Fn()) -> Result<()> {
        let hubs = self.s2s_saved().await?.hubs;
        let i = hubs.iter().position(|h| h.networks.iter().any(|n| n.name == network)).ok_or_else(|| anyhow!("{network} is not connected to Azure"))?;
        let mut hub = hubs[i].clone();
        let subnet = hub.networks.iter().find(|n| n.name == network).unwrap().subnet.clone();
        hub.networks.retain(|n| n.name != network);
        ensure!(
            hub.container != CONTAINER || (hub.networks.is_empty() && hubs.iter().filter(|h| h.container == CONTAINER).count() == 1),
            "Shared legacy cd-s2s connection: migrate before removing individual networks."
        );
        let mut psk = None;
        if update_azure {
            self.s2s_step("Signing in to Azure", on_progress);
            let arm = Arm::new(&hub.context).await?;
            if let Some(relay) = &hub.relay {
                let gw = arm.relay(&hub.gateway_id, &hub.subscription_id).await?.ok_or_else(|| anyhow!("Relay is missing"))?;
                ensure!(gw.relay.as_ref() == Some(relay), "Relay identity changed");
                azure::change_peer(&hub, &subnet, &self.peer_key(&hub).await?, None, true).await?;
            } else if hub.networks.is_empty() {
                self.s2s_step(&format!("Removing {} and {} from Azure", hub.connection_name, hub.local_gateway_name), on_progress);
                arm.remove_connection(&hub).await?;
            } else {
                self.s2s_step(&format!("Updating the local network gateway {}", hub.local_gateway_name), on_progress);
                let subnets: Vec<String> = hub.networks.iter().map(|n| n.subnet.clone()).collect();
                arm.put_local_gateway(&hub, &subnets).await?;
                psk = Some(arm.ensure_connection(&hub).await?);
            }
        }
        if hub.networks.is_empty() {
            self.s2s_step("Removing the tunnel", on_progress);
            let docker = self.docker();
            if !update_azure && hub.container != CONTAINER {
                self.exec_capture(&hub.container, &["rm", "-f", "/data/summary.json", "/data/hub.json", "/data/swanctl.conf"], None).await?.ok()?;
            }
            docker.stop_container(&hub.container, Some(qp::StopContainerOptionsBuilder::default().t(20).build())).await?;
            docker.remove_container(&hub.container, None::<qp::RemoveContainerOptions>).await?;
            if hub.container != CONTAINER && update_azure {
                docker.remove_volume(&format!("cd-s2s-{}", device(&hub.vnet_id)), None::<qp::RemoveVolumeOptions>).await?;
            }
            Ok(())
        } else {
            self.s2s_deploy(&hub, psk, on_progress).await
        }
    }

    async fn peer_key(&self, hub: &S2sHub) -> Result<String> {
        let out = self.exec_capture(&hub.container, &["sh", "-c", "for i in $(seq 50); do if [ -s /data/client.pub ]; then cat /data/client.pub; exit; fi; sleep .1; done; echo 'Gateway key not ready' >&2; exit 1"], None).await?.ok()?;
        Ok(out.stdout_text().trim().into())
    }

    async fn s2s_build_image(&self, tag: &str) -> Result<()> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, text, mode) in [
            ("Dockerfile", DOCKERFILE, 0o644),
            ("entrypoint.sh", ENTRYPOINT, 0o755),
            ("strongswan.conf", STRONGSWAN_CONF, 0o644),
            ("gateway.py", GATEWAY, 0o755),
        ] {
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
        self.docker().inspect_image(tag).await.map(|_| ()).map_err(|_| anyhow!("the tunnel image was not built ({last})"))
    }

    async fn prepare_gateway(&self, hub: &mut S2sHub, on_progress: &impl Fn()) -> Result<bool> {
        let docker = self.docker();
        let image = image_ref();
        let dev = device(&hub.vnet_id);
        for suffix in ["", &format!("-{dev}")] {
            let name = format!("{}{suffix}", hub.container);
            match docker.inspect_container(&name, None::<qp::InspectContainerOptions>).await {
                Ok(info) => {
                    let labels = info.config.unwrap_or_default().labels.unwrap_or_default();
                    if labels.get(LABEL).is_some_and(|s| s == "gateway") && labels.get(STATE_LABEL) == Some(&hub.vnet_id) {
                        hub.container = name;
                        if info.state.unwrap_or_default().running != Some(true) {
                            docker.start_container(&hub.container, None::<qp::StartContainerOptions>).await?;
                        }
                        return Ok(false);
                    }
                    ensure!(suffix.is_empty(), "Container name {name} is already in use");
                }
                Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => {
                    hub.container = name;
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        if docker.inspect_image(&image).await.is_err() {
            self.s2s_step("Building the tunnel image (first time only, about a minute)", on_progress);
            self.s2s_build_image(&image).await?;
        }
        self.s2s_step("Starting the tunnel", on_progress);
        let labels = HashMap::from([(LABEL.to_owned(), "gateway".into()), (STATE_LABEL.to_owned(), hub.vnet_id.clone())]);
        let body = bm::ContainerCreateBody {
            image: Some(image.clone()),
            labels: Some(labels),
            env: Some(vec![format!("CD_DEVICE={dev}")]),
            host_config: Some(bm::HostConfig {
                cap_add: Some(vec!["NET_ADMIN".into()]),
                devices: Some(vec![bm::DeviceMapping {
                    path_on_host: Some("/dev/net/tun".into()),
                    path_in_container: Some("/dev/net/tun".into()),
                    cgroup_permissions: Some("rwm".into()),
                }]),
                network_mode: Some("host".to_string()),
                binds: Some(vec![format!("cd-s2s-{dev}:/data")]),
                restart_policy: Some(bm::RestartPolicy { name: Some(bm::RestartPolicyNameEnum::UNLESS_STOPPED), maximum_retry_count: None }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let opts = qp::CreateContainerOptionsBuilder::default().name(&hub.container).build();
        docker.create_container(Some(opts), body).await?;
        docker.start_container(&hub.container, None::<qp::StartContainerOptions>).await?;
        Ok(true)
    }

    async fn s2s_deploy(&self, hub: &S2sHub, psk: Option<String>, on_progress: &impl Fn()) -> Result<()> {
        self.s2s_step("Applying routing and DNS", on_progress);
        let swan = if let Some(psk) = psk {
            Some(render_swanctl(std::slice::from_ref(hub), &BTreeMap::from([(hub.gateway_id.clone(), psk)]))?)
        } else {
            hub.relay.as_ref().map(|_| String::new())
        };
        let data = serde_json::to_vec(&serde_json::json!({"hub":hub, "routes":hub.traffic_selectors(), "swan":swan}))?;
        self.exec_capture(&hub.container, &["python3", "/usr/local/bin/gateway.py", "apply"], Some(data)).await?.ok()?;
        self.s2s_wait_up(hub, on_progress).await
    }

    /// Restarts the tunnel. It starts over with a fresh set of retries, which is what to do after
    /// it gave up on Azure not answering.
    pub async fn s2s_restart(&self, network: &str, on_progress: impl Fn()) -> Result<()> {
        self.s2s_run(&on_progress, self.s2s_restart_inner(network, &on_progress)).await
    }

    async fn s2s_restart_inner(&self, network: &str, on_progress: &impl Fn()) -> Result<()> {
        let saved = self.s2s_saved().await?;
        let hub = saved.hubs.iter().find(|h| h.networks.iter().any(|n| n.name == network)).ok_or_else(|| anyhow!("Not connected to Azure"))?;
        self.s2s_step("Restarting the tunnel", on_progress);
        let opts = qp::RestartContainerOptionsBuilder::default().t(10).build();
        self.docker().restart_container(&hub.container, Some(opts)).await?;
        self.s2s_wait_up(hub, on_progress).await
    }

    async fn s2s_wait_up(&self, hub: &S2sHub, on_progress: &impl Fn()) -> Result<()> {
        let started = Instant::now();
        let mut shown = String::new();
        while started.elapsed() < WAIT_UP {
            let (sa, supervisor, _) = self.s2s_tunnel(hub).await;
            if sa.up {
                return Ok(());
            }
            if supervisor.is_some_and(|s| matches!(s.phase, Phase::Failed | Phase::Stuck)) {
                return Err(anyhow!("{} could not establish IPsec. Check the gateway logs and public egress IP.", hub.container));
            }
            let text = if hub.relay.is_some() {
                "Waiting for the WireGuard handshake".into()
            } else {
                supervisor.map_or_else(|| "Waiting for Azure to answer".to_string(), |s| s.waiting_text())
            };
            if text != shown {
                self.s2s_step(&text, on_progress);
                shown = text;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Err(anyhow!("{} is configured but did not establish a tunnel within {} seconds", hub.container, WAIT_UP.as_secs()))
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
    fn reject_unroutable_bridges_and_dns_loops_before_enrollment() {
        let mut hub = S2sHub {
            gateway_ip: "203.0.113.1".into(),
            relay: Some(WireGuardRelay { pool: "172.29.0.0/16".into(), ..Default::default() }),
            remote_prefixes: vec!["10.10.0.0/16".into()],
            networks: vec![S2sNetwork { gateway: "172.29.1.1".into(), subnet: "172.29.1.0/24".into(), ..Default::default() }],
            ..Default::default()
        };
        assert!(validate(&hub, &[]).is_ok());
        hub.networks[0].dns_servers = vec!["172.29.1.1".into()];
        assert!(validate(&hub, &[]).is_err());
        hub.networks[0].dns_servers = vec!["10.10.0.4".into()];
        hub.networks[0].subnet = "172.28.0.0/15".into();
        assert!(validate(&hub, &[]).is_err());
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
                S2sNetwork { name: "a".into(), subnet: "172.29.10.0/24".into(), dns_servers: vec!["10.200.0.4".into()], ..Default::default() },
                S2sNetwork { name: "b".into(), subnet: "172.29.11.0/24".into(), ..Default::default() },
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
