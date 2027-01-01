//! TCP connections of running containers. A container's main process shows the sockets of its network namespace in
//! `/proc/<pid>/net/tcp` and `tcp6`; a hidden helper that shares the engine's PID namespace reads them for every
//! running container at once. It runs as `nobody` without capabilities, network or a writable file system: those
//! files are world-readable, everything else about the engine's processes stays closed to it.
//!
//! Sockets are merged by direction, peer and service and kept until they have not shown up for
//! [`CONNECTION_RETENTION_HOURS`]. The history survives restarts in a JSON file.

use crate::client::Engine;
use crate::fs::HELPER_LABEL;
use crate::stats::now_ms;
use anyhow::{anyhow, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models::{
    ConnDirection, ConnectionCounts, ConnectionRecord, ConnectionsSnapshot, ContainerConnections, ListenPort, PeerKind,
    CONNECTION_RETENTION_HOURS,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How often the connections are read while live statistics run.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(2);
const RETENTION_MS: i64 = CONNECTION_RETENTION_HOURS * 3600 * 1000;
/// A port that was listened on still makes the connections to it incoming for a while, such as those in `TIME_WAIT`
/// after the server stopped listening.
const LISTENER_MEMORY_MS: i64 = 120_000;
const MAX_RECORDS: usize = 1000;
const SAVE_EVERY: Duration = Duration::from_secs(60);
/// After the helper could not be started, the next attempt waits this long.
const HELPER_RETRY: Duration = Duration::from_secs(60);
/// Main processes are looked up again every this many samples, in case a container restarted in between.
const PID_REFRESH: u32 = 15;
const HELPER_NAME: &str = "cd-connections";
const HELPER_KIND: &str = "connections";
const SCRIPT: &str = r#"for p in "$@"; do echo "== $p"; cat "/proc/$p/net/tcp" "/proc/$p/net/tcp6" 2>/dev/null; done"#;

const ESTABLISHED: u8 = 0x01;
const TIME_WAIT: u8 = 0x06;
const CLOSE: u8 = 0x07;
const LISTEN: u8 = 0x0A;

fn state_name(state: u8) -> &'static str {
    match state {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        0x0C => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

/// Lower is more telling: an established socket says more about a connection than one that is closing.
fn state_rank(state: u8) -> u8 {
    match state {
        ESTABLISHED => 0,
        0x02 | 0x03 | 0x0C => 1,
        TIME_WAIT => 3,
        CLOSE => 4,
        _ => 2,
    }
}

// ----- /proc/net/tcp -----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Socket {
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    state: u8,
}

/// The kernel prints each 32-bit word of an address as a number in the engine's byte order.
fn parse_ip(hex: &str, little_endian: bool) -> Option<IpAddr> {
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(|v| if little_endian { v.to_le_bytes() } else { v.to_be_bytes() });
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(word(hex)?))),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(&hex[i * 8..i * 8 + 8])?);
            }
            let v6 = Ipv6Addr::from(bytes);
            Some(v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)))
        }
        _ => None,
    }
}

fn parse_endpoint(text: &str, little_endian: bool) -> Option<(IpAddr, u16)> {
    let (ip, port) = text.split_once(':')?;
    Some((parse_ip(ip, little_endian)?, u16::from_str_radix(port, 16).ok()?))
}

/// The sockets of `/proc/net/tcp` and `tcp6` text; the header lines and anything unreadable are skipped.
fn parse_table(text: &str, little_endian: bool) -> Vec<Socket> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            fields.next().filter(|sl| sl.ends_with(':'))?;
            let local = parse_endpoint(fields.next()?, little_endian)?;
            let remote = parse_endpoint(fields.next()?, little_endian)?;
            let state = u8::from_str_radix(fields.next()?, 16).ok()?;
            Some(Socket { local, remote, state })
        })
        .collect()
}

/// The helper's output, by process: `None` for a process whose files could not be read (it is gone).
fn split_sections(output: &str) -> HashMap<i64, Option<String>> {
    let mut sections: HashMap<i64, Option<String>> = HashMap::new();
    let mut current = None;
    for line in output.lines() {
        if let Some(pid) = line.strip_prefix("== ").and_then(|p| p.trim().parse::<i64>().ok()) {
            sections.insert(pid, None);
            current = Some(pid);
        } else if let Some(pid) = current {
            let text = sections.entry(pid).or_default().get_or_insert_with(String::new);
            text.push_str(line);
            text.push('\n');
        }
    }
    sections
}

// ----- classification -----

type FlowKey = (ConnDirection, u16, IpAddr, u16);

#[derive(Debug, Default)]
struct Observation {
    listening: Vec<ListenPort>,
    /// The ephemeral port and state of every socket, by direction, the container's port (incoming), the peer and its
    /// port (outgoing).
    flows: HashMap<FlowKey, Vec<(u16, u8)>>,
}

/// A socket is incoming when the container listens on its local port (on that address or on all of them), or
/// listened there a moment ago; any other connected socket was opened by the container.
fn observe(sockets: &[Socket], remembered: &HashSet<u16>) -> Observation {
    let listeners: Vec<(IpAddr, u16)> = sockets.iter().filter(|s| s.state == LISTEN).map(|s| s.local).collect();
    let mut obs = Observation::default();
    for &(ip, port) in &listeners {
        let entry = ListenPort { ip: ip.to_string(), port };
        if !obs.listening.contains(&entry) {
            obs.listening.push(entry);
        }
    }
    obs.listening.sort_by(|a, b| (a.port, &a.ip).cmp(&(b.port, &b.ip)));
    for s in sockets.iter().filter(|s| s.state != LISTEN && s.remote.1 != 0) {
        let (local_ip, local_port) = s.local;
        let incoming = remembered.contains(&local_port)
            || listeners.iter().any(|&(ip, port)| port == local_port && (ip.is_unspecified() || ip == local_ip));
        let (key, ephemeral) = if incoming {
            ((ConnDirection::Incoming, local_port, s.remote.0, 0), s.remote.1)
        } else {
            ((ConnDirection::Outgoing, 0, s.remote.0, s.remote.1), local_port)
        };
        obs.flows.entry(key).or_default().push((ephemeral, s.state));
    }
    obs
}

/// What the engine knows about the addresses a connection can have.
#[derive(Debug, Default)]
struct Peers {
    by_ip: HashMap<IpAddr, (PeerKind, String)>,
}

impl Peers {
    fn resolve(&self, ip: IpAddr, own: &[IpAddr]) -> (PeerKind, String) {
        if ip.is_loopback() || ip.is_unspecified() || own.contains(&ip) {
            return (PeerKind::Local, String::new());
        }
        self.by_ip.get(&ip).cloned().unwrap_or((PeerKind::External, String::new()))
    }
}

// ----- the history -----

#[derive(Debug, Default, Serialize, Deserialize)]
struct Book {
    #[serde(default)]
    host_network: bool,
    #[serde(default)]
    sampled_ms: i64,
    #[serde(default)]
    listening: Vec<ListenPort>,
    #[serde(default)]
    records: Vec<ConnectionRecord>,
    /// Listened-on ports and when they were last seen.
    #[serde(skip)]
    listeners: HashMap<u16, i64>,
    /// The ephemeral ports each record had in the previous sample; new ones are new connections.
    #[serde(skip)]
    ephemeral: HashMap<FlowKey, HashSet<u16>>,
    #[serde(skip)]
    idle: bool,
}

fn record_key(r: &ConnectionRecord) -> Option<FlowKey> {
    Some((r.direction, r.local_port, r.remote_ip.parse().ok()?, r.remote_port))
}

impl Book {
    fn remembered_listeners(&mut self, now: i64) -> HashSet<u16> {
        self.listeners.retain(|_, seen| now - *seen <= LISTENER_MEMORY_MS);
        self.listeners.keys().copied().collect()
    }

    fn apply(&mut self, obs: Observation, peers: &Peers, own: &[IpAddr], now: i64) {
        self.idle = false;
        self.sampled_ms = now;
        for l in &obs.listening {
            self.listeners.insert(l.port, now);
        }
        self.listening = obs.listening;
        for r in &mut self.records {
            r.open = 0;
            r.state.clear();
        }
        let mut index: HashMap<FlowKey, usize> =
            self.records.iter().enumerate().filter_map(|(i, r)| Some((record_key(r)?, i))).collect();
        let mut ephemeral = HashMap::new();
        for (key, sockets) in obs.flows {
            let i = *index.entry(key).or_insert_with(|| {
                let (direction, local_port, remote_ip, remote_port) = key;
                self.records.push(ConnectionRecord {
                    direction,
                    local_port,
                    remote_ip: remote_ip.to_string(),
                    remote_port,
                    first_seen_ms: now,
                    ..Default::default()
                });
                self.records.len() - 1
            });
            let record = &mut self.records[i];
            (record.peer_kind, record.peer) = peers.resolve(key.2, own);
            record.last_seen_ms = now;
            record.open = sockets.iter().filter(|(_, st)| *st != TIME_WAIT && *st != CLOSE).count() as u32;
            record.state = sockets.iter().map(|(_, st)| *st).min_by_key(|st| state_rank(*st)).map(state_name).unwrap_or_default().to_string();
            let ports: HashSet<u16> = sockets.iter().map(|(port, _)| *port).collect();
            let before = self.ephemeral.get(&key);
            record.count += ports.iter().filter(|p| !before.is_some_and(|b| b.contains(p))).count() as u64;
            ephemeral.insert(key, ports);
        }
        self.ephemeral = ephemeral;
    }

    /// The container is not running: nothing of it is open any more.
    fn go_idle(&mut self) -> bool {
        if self.idle {
            return false;
        }
        self.idle = true;
        self.listening.clear();
        self.ephemeral.clear();
        for r in &mut self.records {
            r.open = 0;
            r.state.clear();
        }
        true
    }

    fn prune(&mut self, now: i64) {
        self.records.retain(|r| now - r.last_seen_ms <= RETENTION_MS);
        if self.records.len() > MAX_RECORDS {
            self.records.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms));
            self.records.truncate(MAX_RECORDS);
        }
    }

    fn counts(&self, id: &str) -> ConnectionCounts {
        let mut counts = ConnectionCounts { id: id.to_string(), ..Default::default() };
        for r in &self.records {
            match r.direction {
                ConnDirection::Incoming => {
                    counts.incoming += 1;
                    counts.incoming_open += r.open;
                }
                ConnDirection::Outgoing => {
                    counts.outgoing += 1;
                    counts.outgoing_open += r.open;
                }
            }
        }
        counts
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Saved {
    containers: HashMap<String, Book>,
}

#[derive(Default)]
struct State {
    books: HashMap<String, Book>,
    error: Option<String>,
    file: Option<PathBuf>,
    dirty: bool,
    saved: Option<Instant>,
}

/// The connections seen per container, kept for [`CONNECTION_RETENTION_HOURS`].
#[derive(Default)]
pub struct Tracker {
    state: Mutex<State>,
}

impl Tracker {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Keeps the history in `file`, starting with what it holds. Nothing is open until the next sample.
    pub fn load(&self, file: PathBuf) {
        let saved: Saved = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let now = now_ms();
        let mut state = self.state.lock().unwrap();
        for (id, mut book) in saved.containers {
            book.go_idle();
            book.prune(now);
            if !book.records.is_empty() {
                state.books.insert(id, book);
            }
        }
        state.file = Some(file);
    }

    /// Writes the history to its file if it changed.
    pub fn save(&self) {
        let mut state = self.state.lock().unwrap();
        let Some(file) = state.file.clone().filter(|_| state.dirty) else { return };
        let saved = Saved { containers: std::mem::take(&mut state.books) };
        let written = write_atomically(&file, &serde_json::to_vec(&saved).unwrap_or_default());
        state.books = saved.containers;
        state.dirty = written.is_err();
        state.saved = Some(Instant::now());
    }

    fn save_if_due(&self) {
        let due = self.state.lock().unwrap().saved.is_none_or(|at| at.elapsed() >= SAVE_EVERY);
        if due {
            self.save();
        }
    }

    pub fn container(&self, id: &str) -> ContainerConnections {
        let state = self.state.lock().unwrap();
        let mut out = ContainerConnections { id: id.to_string(), error: state.error.clone(), ..Default::default() };
        if let Some(book) = state.books.get(id) {
            out.host_network = book.host_network;
            out.listening = book.listening.clone();
            out.sampled_ms = book.sampled_ms;
            out.connections = book.records.clone();
            out.connections.sort_by(|a, b| (b.open > 0).cmp(&(a.open > 0)).then(b.last_seen_ms.cmp(&a.last_seen_ms)));
        }
        out
    }

    pub fn snapshot(&self) -> ConnectionsSnapshot {
        let state = self.state.lock().unwrap();
        let mut containers: Vec<ConnectionCounts> = state.books.iter().map(|(id, book)| book.counts(id)).collect();
        containers.sort_by(|a, b| a.id.cmp(&b.id));
        ConnectionsSnapshot { ts_ms: now_ms(), containers, error: state.error.clone() }
    }

    fn fail(&self, error: String) {
        self.state.lock().unwrap().error = Some(error);
    }

    /// Takes in one sample: the readings of the containers that could be read, then which containers run at all.
    fn round(&self, readings: Vec<(&Running, Vec<Socket>)>, running: &[Running], peers: &Peers, now: i64) {
        let mut state = self.state.lock().unwrap();
        state.error = None;
        for (c, sockets) in readings {
            let book = state.books.entry(c.id.clone()).or_default();
            let remembered = book.remembered_listeners(now);
            book.apply(observe(&sockets, &remembered), peers, &c.own, now);
        }
        for c in running.iter().filter(|c| c.host_network) {
            let book = state.books.entry(c.id.clone()).or_default();
            book.host_network = true;
            book.sampled_ms = now;
        }
        let live: HashSet<&str> = running.iter().map(|c| c.id.as_str()).collect();
        let mut changed = false;
        for (id, book) in state.books.iter_mut() {
            if !live.contains(id.as_str()) {
                changed |= book.go_idle();
            }
            book.prune(now);
        }
        state.books.retain(|_, b| !b.records.is_empty() || (b.host_network && now - b.sampled_ms <= RETENTION_MS) || !b.idle);
        state.dirty |= changed || !live.is_empty();
    }
}

pub(crate) fn write_atomically(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = file.with_extension("json.tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, file)
}

// ----- sampling -----

/// A running container as far as sampling is concerned.
#[derive(Debug, Clone, Default)]
struct Running {
    id: String,
    host_network: bool,
    /// Its own addresses, or those of the container whose network it shares.
    own: Vec<IpAddr>,
}

fn endpoint_ips(c: &bm::ContainerSummary) -> Vec<(IpAddr, String, String)> {
    let mut out = Vec::new();
    for (network, ep) in c.network_settings.as_ref().and_then(|n| n.networks.as_ref()).into_iter().flatten() {
        for ip in [&ep.ip_address, &ep.global_ipv6_address].into_iter().flatten() {
            if let Ok(ip) = ip.parse() {
                out.push((ip, network.clone(), "ip".to_string()));
            }
        }
        if let Some(Ok(gw)) = ep.gateway.as_deref().map(str::parse) {
            out.push((gw, network.clone(), "gateway".to_string()));
        }
    }
    out
}

fn summarize(list: &[bm::ContainerSummary]) -> (Vec<Running>, Peers) {
    let mut peers = Peers::default();
    let mut own: HashMap<String, Vec<IpAddr>> = HashMap::new();
    let mut names: HashMap<String, String> = HashMap::new();
    for c in list {
        let id = c.id.clone().unwrap_or_default();
        let name = c.names.as_ref().and_then(|n| n.first()).map(|n| n.trim_start_matches('/').to_string()).unwrap_or_default();
        names.insert(name.clone(), id.clone());
        for (ip, network, what) in endpoint_ips(c) {
            if what == "ip" {
                own.entry(id.clone()).or_default().push(ip);
                peers.by_ip.insert(ip, (PeerKind::Container, name.clone()));
            } else {
                peers.by_ip.entry(ip).or_insert((PeerKind::Host, network));
            }
        }
    }
    let running = list
        .iter()
        .map(|c| {
            let id = c.id.clone().unwrap_or_default();
            let mode = c.host_config.as_ref().and_then(|h| h.network_mode.clone()).unwrap_or_default();
            let shared = mode.strip_prefix("container:").map(|other| {
                let other = names.get(other).cloned().unwrap_or_else(|| other.to_string());
                own.iter().find(|(id, _)| id.starts_with(&other)).map(|(_, ips)| ips.clone()).unwrap_or_default()
            });
            Running { own: shared.unwrap_or_else(|| own.get(&id).cloned().unwrap_or_default()), host_network: mode == "host", id }
        })
        .collect();
    (running, peers)
}

struct Sampler {
    engine: Engine,
    helper: Option<String>,
    retry_at: Option<Instant>,
    pids: HashMap<String, i64>,
    rounds: u32,
    little_endian: Option<bool>,
}

impl Sampler {
    fn new(engine: Engine) -> Self {
        Self { engine, helper: None, retry_at: None, pids: HashMap::new(), rounds: 0, little_endian: None }
    }

    async fn running(&self) -> Result<Vec<bm::ContainerSummary>> {
        let mut filters: HashMap<String, Vec<String>> = HashMap::new();
        filters.insert("status".to_string(), vec!["running".to_string()]);
        let opts = qp::ListContainersOptionsBuilder::default().filters(&filters).build();
        let list = self.engine.docker().list_containers(Some(opts)).await?;
        Ok(list.into_iter().filter(|c| !c.labels.as_ref().is_some_and(|l| l.contains_key(HELPER_LABEL))).collect())
    }

    async fn pid(&self, id: &str) -> Option<i64> {
        let info = self.engine.docker().inspect_container(id, None::<qp::InspectContainerOptions>).await.ok()?;
        info.state.and_then(|s| s.pid).filter(|pid| *pid > 0)
    }

    /// Big-endian engines (s390x) print addresses the other way round.
    async fn little_endian(&mut self) -> bool {
        if self.little_endian.is_none() {
            let arch = self.engine.docker().info().await.ok().and_then(|i| i.architecture).unwrap_or_default();
            self.little_endian = Some(!matches!(arch.as_str(), "s390x" | "ppc64" | "mips" | "mips64"));
        }
        self.little_endian.unwrap_or(true)
    }

    async fn helper(&mut self) -> Result<String> {
        if let Some(id) = &self.helper {
            return Ok(id.clone());
        }
        if self.retry_at.is_some_and(|at| Instant::now() < at) {
            return Err(anyhow!("waiting before the next attempt"));
        }
        match ensure_helper(&self.engine).await {
            Ok(id) => {
                self.retry_at = None;
                self.helper = Some(id.clone());
                Ok(id)
            }
            Err(e) => {
                self.retry_at = Some(Instant::now() + HELPER_RETRY);
                Err(e)
            }
        }
    }

    async fn sample(&mut self, tracker: &Tracker) {
        let now = now_ms();
        let list = match self.running().await {
            Ok(list) => list,
            Err(e) => return tracker.fail(format!("The containers could not be listed: {e}")),
        };
        let (running, peers) = summarize(&list);
        self.rounds = self.rounds.wrapping_add(1);
        if self.rounds % PID_REFRESH == 0 {
            self.pids.clear();
        }
        self.pids.retain(|id, _| running.iter().any(|c| &c.id == id));
        for c in running.iter().filter(|c| !c.host_network) {
            if !self.pids.contains_key(&c.id) {
                if let Some(pid) = self.pid(&c.id).await {
                    self.pids.insert(c.id.clone(), pid);
                }
            }
        }
        let targets: Vec<(&Running, i64)> = running.iter().filter_map(|c| Some((c, *self.pids.get(&c.id)?))).collect();
        let mut readings = Vec::new();
        if !targets.is_empty() {
            let helper = match self.helper().await {
                Ok(id) => id,
                Err(e) => return tracker.fail(format!("The connections cannot be read: {e}")),
            };
            let pids: Vec<String> = targets.iter().map(|(_, pid)| pid.to_string()).collect();
            let mut cmd = vec!["sh", "-c", SCRIPT, "sh"];
            cmd.extend(pids.iter().map(String::as_str));
            let output = match self.engine.exec_capture(&helper, &cmd, None).await {
                Ok(out) => out.stdout_text(),
                Err(e) => {
                    self.helper = None;
                    return tracker.fail(format!("The connections cannot be read: {e}"));
                }
            };
            let little_endian = self.little_endian().await;
            let mut sections = split_sections(&output);
            for (c, pid) in targets {
                match sections.remove(&pid).flatten() {
                    Some(text) => readings.push((c, parse_table(&text, little_endian))),
                    None => {
                        self.pids.remove(&c.id);
                    }
                }
            }
        }
        tracker.round(readings, &running, &peers, now);
    }
}

/// The running helper, started if need be.
async fn ensure_helper(engine: &Engine) -> Result<String> {
    let docker = engine.docker();
    if let Ok(info) = docker.inspect_container(HELPER_NAME, None::<qp::InspectContainerOptions>).await {
        let id = info.id.clone().unwrap_or_else(|| HELPER_NAME.to_string());
        if info.state.as_ref().and_then(|s| s.running).unwrap_or(false) {
            return Ok(id);
        }
        let opts = qp::RemoveContainerOptionsBuilder::default().force(true).build();
        let _ = docker.remove_container(&id, Some(opts)).await;
    }
    crate::fs::ensure_busybox(engine).await?;
    let labels = HashMap::from([(HELPER_LABEL.to_string(), HELPER_KIND.to_string())]);
    let body = bm::ContainerCreateBody {
        image: Some(crate::fs::BUSYBOX.to_string()),
        cmd: Some(vec!["sleep".to_string(), "86400".to_string()]),
        user: Some("65534:65534".to_string()),
        labels: Some(labels),
        host_config: Some(bm::HostConfig {
            pid_mode: Some("host".to_string()),
            network_mode: Some("none".to_string()),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec!["no-new-privileges".to_string()]),
            readonly_rootfs: Some(true),
            auto_remove: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    };
    let opts = qp::CreateContainerOptionsBuilder::default().name(HELPER_NAME).build();
    let created = docker.create_container(Some(opts), body).await.map_err(|e| anyhow!("{e}"))?;
    docker.start_container(&created.id, None::<qp::StartContainerOptions>).await.map_err(|e| anyhow!("{e}"))?;
    Ok(created.id)
}

/// Samples every [`SAMPLE_EVERY`] while `active` is true and emits the counts after each sample. While it is false
/// (the window is in the tray and live statistics pause there) nothing is read.
pub fn spawn(
    engine: Engine,
    mut active: watch::Receiver<bool>,
    tracker: Arc<Tracker>,
    emit: Arc<dyn Fn(ConnectionsSnapshot) + Send + Sync>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut sampler = Sampler::new(engine);
        let mut tick = tokio::time::interval(SAMPLE_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if !*active.borrow_and_update() {
                tracker.save();
                if active.wait_for(|on| *on).await.is_err() {
                    return;
                }
                tick.reset_immediately();
            }
            tokio::select! {
                changed = active.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                _ = tick.tick() => {
                    sampler.sample(&tracker).await;
                    tracker.save_if_due();
                    emit(tracker.snapshot());
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEB: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10848108 1 0000000000000000 100 0 0 10 0
   1: 020011AC:0050 030011AC:8B90 06 00000000:00000000 03:000015D2 00000000     0        0 0 3 0000000000000000
   2: 020011AC:0050 010011AC:C350 01 00000000:00000000 00:00000000 00000000     0        0 4711 1 0000000000000000
   3: 020011AC:A8DA 040011AC:1538 01 00000000:00000000 00:00000000 00000000     0        0 4712 1 0000000000000000
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10848109 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF0000020011AC:A8E0 0000000000000000FFFF0000050011AC:01BB 01 00000000:00000000 00:00000000 00000000     0        0 4713 1 0000000000000000
   2: B80D0120000000000000000001000000:A8E2 B80D0120000000000000000002000000:0016 01 00000000:00000000 00:00000000 00000000     0        0 4714 1 0000000000000000
";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn reads_both_tables_in_the_engines_byte_order() {
        let sockets = parse_table(WEB, true);
        assert_eq!(sockets.len(), 7);
        assert_eq!(sockets[0], Socket { local: (ip("0.0.0.0"), 80), remote: (ip("0.0.0.0"), 0), state: LISTEN });
        assert_eq!(sockets[1].local, (ip("172.17.0.2"), 80));
        assert_eq!(sockets[1].remote, (ip("172.17.0.3"), 0x8B90));
        assert_eq!(sockets[4].local.0, ip("::"));
        // IPv4-mapped addresses of the IPv6 table read as IPv4.
        assert_eq!(sockets[5].remote, (ip("172.17.0.5"), 443));
        assert_eq!(sockets[6].remote, (ip("2001:db8::2"), 22));
        assert_eq!(parse_ip("AC110002", false), Some(ip("172.17.0.2")));
    }

    #[test]
    fn listening_ports_make_connections_incoming_and_the_rest_outgoing() {
        let obs = observe(&parse_table(WEB, true), &HashSet::new());
        assert_eq!(obs.listening, [ListenPort { ip: "0.0.0.0".into(), port: 80 }, ListenPort { ip: "::".into(), port: 80 }]);
        let from_client = &obs.flows[&(ConnDirection::Incoming, 80, ip("172.17.0.3"), 0)];
        assert_eq!(from_client, &[(0x8B90, TIME_WAIT)]);
        assert!(obs.flows.contains_key(&(ConnDirection::Incoming, 80, ip("172.17.0.1"), 0)));
        assert_eq!(obs.flows[&(ConnDirection::Outgoing, 0, ip("172.17.0.4"), 5432)], [(0xA8DA, ESTABLISHED)]);
        assert!(obs.flows.contains_key(&(ConnDirection::Outgoing, 0, ip("172.17.0.5"), 443)));
        assert!(obs.flows.contains_key(&(ConnDirection::Outgoing, 0, ip("2001:db8::2"), 22)));

        // Without the listener, a port listened on a moment ago still makes connections to it incoming.
        let late: Vec<Socket> = parse_table(WEB, true).into_iter().filter(|s| s.state != LISTEN).collect();
        assert!(observe(&late, &HashSet::new()).flows.contains_key(&(ConnDirection::Outgoing, 0, ip("172.17.0.3"), 0x8B90)));
        assert!(observe(&late, &HashSet::from([80])).flows.contains_key(&(ConnDirection::Incoming, 80, ip("172.17.0.3"), 0)));
    }

    #[test]
    fn the_helper_output_splits_by_process_and_marks_unreadable_ones() {
        let out = format!("== 12\n{WEB}== 13\n== 14\n  sl  local_address\n");
        let sections = split_sections(&out);
        assert_eq!(parse_table(sections[&12].as_deref().unwrap(), true).len(), 7);
        assert_eq!(sections[&13], None);
        assert!(sections[&14].is_some());
    }

    fn running(id: &str) -> Running {
        Running { id: id.into(), own: vec![ip("172.17.0.2")], ..Default::default() }
    }

    fn peers() -> Peers {
        let mut peers = Peers::default();
        peers.by_ip.insert(ip("172.17.0.4"), (PeerKind::Container, "db".into()));
        peers.by_ip.insert(ip("172.17.0.1"), (PeerKind::Host, "bridge".into()));
        peers
    }

    #[test]
    fn records_merge_ephemeral_ports_count_new_connections_and_name_peers() {
        let tracker = Tracker::default();
        let web = running("web");
        tracker.round(vec![(&web, parse_table(WEB, true))], std::slice::from_ref(&web), &peers(), 1_000);
        let first = tracker.container("web");
        assert_eq!(first.listening.len(), 2);
        let db = first.connections.iter().find(|r| r.remote_port == 5432).unwrap();
        assert_eq!((db.direction, db.peer_kind, db.peer.as_str(), db.open, db.count), (ConnDirection::Outgoing, PeerKind::Container, "db", 1, 1));
        assert_eq!(db.state, "ESTABLISHED");
        let host = first.connections.iter().find(|r| r.remote_ip == "172.17.0.1").unwrap();
        assert_eq!((host.direction, host.local_port, host.peer_kind), (ConnDirection::Incoming, 80, PeerKind::Host));
        let closed = first.connections.iter().find(|r| r.remote_ip == "172.17.0.3").unwrap();
        assert_eq!((closed.open, closed.state.as_str(), closed.peer_kind), (0, "TIME_WAIT", PeerKind::External));

        // The same sockets again are no new connections; a new ephemeral port is one.
        let again = WEB.replace("020011AC:A8DA 040011AC:1538", "020011AC:A8DB 040011AC:1538");
        tracker.round(vec![(&web, parse_table(WEB, true))], std::slice::from_ref(&web), &peers(), 3_000);
        tracker.round(vec![(&web, parse_table(&again, true))], std::slice::from_ref(&web), &peers(), 5_000);
        let db = tracker.container("web").connections.into_iter().find(|r| r.remote_port == 5432).unwrap();
        assert_eq!((db.count, db.first_seen_ms, db.last_seen_ms), (2, 1_000, 5_000));

        let counts = tracker.snapshot().containers;
        assert_eq!((counts[0].incoming, counts[0].outgoing, counts[0].incoming_open, counts[0].outgoing_open), (2, 3, 1, 3));
    }

    #[test]
    fn stopped_containers_close_everything_and_old_records_are_dropped_after_48_hours() {
        let tracker = Tracker::default();
        let web = running("web");
        tracker.round(vec![(&web, parse_table(WEB, true))], std::slice::from_ref(&web), &peers(), 1_000);
        tracker.round(Vec::new(), &[], &peers(), 2_000);
        let idle = tracker.container("web");
        assert!(idle.listening.is_empty() && idle.connections.iter().all(|r| r.open == 0 && r.state.is_empty()));
        assert_eq!(idle.connections.len(), 5);

        tracker.round(Vec::new(), &[], &peers(), 1_000 + RETENTION_MS);
        assert_eq!(tracker.container("web").connections.len(), 5);
        tracker.round(Vec::new(), &[], &peers(), 1_001 + RETENTION_MS);
        assert!(tracker.container("web").connections.is_empty());
        assert!(tracker.snapshot().containers.is_empty());
    }

    #[test]
    fn the_history_survives_a_restart_with_nothing_open() {
        let dir = std::env::temp_dir().join(format!("cd-connections-{}", std::process::id()));
        let file = dir.join("connections.json");
        let tracker = Tracker::default();
        tracker.load(file.clone());
        let web = running("web");
        tracker.round(vec![(&web, parse_table(WEB, true))], std::slice::from_ref(&web), &peers(), now_ms());
        tracker.save();

        let restarted = Tracker::default();
        restarted.load(file);
        let kept = restarted.container("web");
        assert_eq!(kept.connections.len(), 5);
        assert!(kept.connections.iter().all(|r| r.open == 0));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn containers_sharing_a_network_use_its_addresses_and_gateways_are_the_host() {
        let summary = |id: &str, name: &str, mode: &str, ip: Option<&str>| bm::ContainerSummary {
            id: Some(id.into()),
            names: Some(vec![format!("/{name}")]),
            host_config: Some(bm::ContainerSummaryHostConfig { network_mode: Some(mode.into()), ..Default::default() }),
            network_settings: Some(bm::ContainerSummaryNetworkSettings {
                networks: ip.map(|ip| {
                    HashMap::from([("app".to_string(), bm::EndpointSettings { ip_address: Some(ip.into()), gateway: Some("172.20.0.1".into()), ..Default::default() })])
                }),
            }),
            ..Default::default()
        };
        let list = [summary("aaa111", "api", "app", Some("172.20.0.2")), summary("bbb222", "sidecar", "container:aaa111", None), summary("ccc333", "proxy", "host", None)];
        let (running, peers) = summarize(&list);
        assert_eq!(running[1].own, [ip("172.20.0.2")]);
        assert!(running[2].host_network && !running[0].host_network);
        assert_eq!(peers.resolve(ip("172.20.0.2"), &[]), (PeerKind::Container, "api".to_string()));
        assert_eq!(peers.resolve(ip("172.20.0.1"), &[]), (PeerKind::Host, "app".to_string()));
        assert_eq!(peers.resolve(ip("127.0.0.1"), &[]).0, PeerKind::Local);
        assert_eq!(peers.resolve(ip("8.8.8.8"), &[]).0, PeerKind::External);
    }
}
