//! Demo TCP connections between the demo containers, for the Connections column and the drawer's Connections tab.

use crate::demo::{emit, with};
use cd_models::*;
use std::cell::RefCell;

/// `client` connects to `server` on `port`. Ends are container names, `host` (the gateway of the container's network)
/// or an external address. `open` sockets are open now; with none, the flow was last seen `last_min` minutes ago.
struct Flow {
    client: &'static str,
    server: &'static str,
    port: u16,
    open: u32,
    count: u64,
    first_min: i64,
    last_min: i64,
}

const fn flow(client: &'static str, server: &'static str, port: u16, open: u32, count: u64, first_min: i64, last_min: i64) -> Flow {
    Flow { client, server, port, open, count, first_min, last_min }
}

const FLOWS: &[Flow] = &[
    flow("host", "shop-web-1", 3000, 2, 1840, 42, 0),
    flow("host", "shop-api-1", 8080, 0, 12, 40, 18),
    flow("shop-web-1", "shop-api-1", 8080, 3, 5210, 42, 0),
    flow("shop-web-1", "shop-api-1", 8443, 0, 4, 41, 33),
    // Many protocols between two containers: ftp and ftp-data share an edge, http and https too.
    flow("shop-api-1", "shop-db-1", 5432, 5, 96, 42, 0),
    flow("shop-api-1", "shop-db-1", 22, 1, 3, 38, 0),
    flow("shop-api-1", "shop-db-1", 21, 0, 2, 30, 26),
    flow("shop-api-1", "shop-db-1", 20, 0, 6, 30, 26),
    flow("shop-api-1", "shop-db-1", 80, 0, 14, 35, 9),
    flow("shop-api-1", "shop-db-1", 443, 1, 22, 35, 0),
    flow("shop-api-1", "shop-redis-1", 6379, 2, 41, 42, 0),
    flow("shop-api-1", "140.82.112.21", 443, 0, 7, 41, 12),
    flow("shop-api-1", "8.8.8.8", 53, 0, 31, 42, 4),
    flow("host", "prometheus", 9090, 1, 77, 190, 0),
    flow("grafana", "prometheus", 9090, 1, 220, 190, 0),
    flow("prometheus", "host", 9100, 0, 640, 190, 0),
    flow("host", "grafana", 3000, 1, 36, 190, 0),
    flow("grafana", "185.199.108.133", 443, 0, 2, 188, 120),
    flow("vsc-ledger-service-7c1e92", "140.82.121.3", 22, 1, 5, 9, 0),
    flow("vsc-ledger-service-7c1e92", "140.82.121.3", 443, 0, 9, 9, 3),
    flow("vsc-ledger-service-7c1e92", "104.16.24.35", 443, 0, 64, 9, 6),
];

/// Container addresses as the demo networks hand them out: name, address, network.
const ADDRESSES: &[(&str, &str, &str)] = &[
    ("shop-web-1", "172.18.0.2", "shop_default"),
    ("shop-api-1", "172.18.0.3", "shop_default"),
    ("shop-db-1", "172.18.0.4", "shop_default"),
    ("shop-redis-1", "172.18.0.5", "shop_default"),
    ("prometheus", "172.19.0.2", "monitoring_default"),
    ("grafana", "172.19.0.3", "monitoring_default"),
    ("vsc-ledger-service-7c1e92", "172.17.0.2", "bridge"),
];

thread_local! {
    /// Connections counted since the demo started, per flow.
    static EXTRA: RefCell<Vec<u64>> = RefCell::new(vec![0; FLOWS.len()]);
}

fn now_ms() -> i64 {
    js_sys::Date::now() as i64
}

fn address(name: &str) -> Option<(&'static str, &'static str)> {
    ADDRESSES.iter().find(|a| a.0 == name).map(|a| (a.1, a.2))
}

/// The other end of a flow as seen from the container `me`.
fn peer(end: &str, me: &str) -> (String, PeerKind, String) {
    if end == "host" {
        let (ip, network) = address(me).map(|(ip, net)| (ip.rsplit_once('.').map(|(p, _)| format!("{p}.1")).unwrap_or_default(), net)).unwrap_or_default();
        return (ip, PeerKind::Host, network.to_string());
    }
    match address(end) {
        Some((ip, _)) => (ip.to_string(), PeerKind::Container, end.to_string()),
        None => (end.to_string(), PeerKind::External, String::new()),
    }
}

fn running(containers: &[ContainerSummary], name: &str) -> bool {
    name == "host" || address(name).is_none() || containers.iter().any(|c| c.name == name && c.is_running())
}

fn records(containers: &[ContainerSummary], name: &str) -> Vec<ConnectionRecord> {
    let now = now_ms();
    let extra = EXTRA.with(|e| e.borrow().clone());
    FLOWS
        .iter()
        .enumerate()
        .filter(|(_, f)| f.client == name || f.server == name)
        .map(|(i, f)| {
            let incoming = f.server == name;
            let other = if incoming { f.client } else { f.server };
            let open = if running(containers, f.client) && running(containers, f.server) { f.open } else { 0 };
            let (remote_ip, peer_kind, peer) = peer(other, name);
            let last_min = if open > 0 { 0 } else { f.last_min.max(1) };
            ConnectionRecord {
                direction: if incoming { ConnDirection::Incoming } else { ConnDirection::Outgoing },
                local_port: if incoming { f.port } else { 0 },
                remote_ip,
                remote_port: if incoming { 0 } else { f.port },
                peer_kind,
                peer,
                state: if open > 0 { "ESTABLISHED".into() } else { String::new() },
                open,
                count: f.count + extra[i],
                first_seen_ms: now - f.first_min * 60_000,
                last_seen_ms: now - last_min * 60_000,
            }
        })
        .collect()
}

fn listening(name: &str) -> Vec<ListenPort> {
    let mut ports: Vec<u16> = FLOWS.iter().filter(|f| f.server == name).map(|f| f.port).filter(|p| *p != 20).collect();
    ports.sort_unstable();
    ports.dedup();
    ports.into_iter().map(|port| ListenPort { ip: "0.0.0.0".into(), port }).collect()
}

/// What `container_connections` returns for the demo container `id`.
pub fn container(id: &str) -> ContainerConnections {
    let containers = with(|d| d.containers.clone());
    let Some(c) = containers.iter().find(|c| c.id == id) else {
        return ContainerConnections { id: id.into(), ..Default::default() };
    };
    let running = c.is_running();
    ContainerConnections {
        id: id.into(),
        host_network: false,
        listening: if running { listening(&c.name) } else { Vec::new() },
        connections: records(&containers, &c.name),
        sampled_ms: if running { now_ms() } else { 0 },
        error: None,
    }
}

/// Counts new connections on the open flows and sends a snapshot, like a sample of the real engine.
pub fn tick() {
    EXTRA.with(|e| {
        for (i, f) in FLOWS.iter().enumerate() {
            if f.open > 0 && crate::demo::rnd() < 0.5 {
                e.borrow_mut()[i] += 1 + (crate::demo::rnd() * f.open as f64) as u64;
            }
        }
    });
    let containers = with(|d| d.containers.clone());
    let counts = containers
        .iter()
        .filter(|c| c.is_running() || FLOWS.iter().any(|f| f.client == c.name || f.server == c.name))
        .map(|c| {
            let records = records(&containers, &c.name);
            let (incoming, outgoing): (Vec<_>, Vec<_>) = records.iter().partition(|r| r.direction == ConnDirection::Incoming);
            ConnectionCounts {
                id: c.id.clone(),
                incoming_open: incoming.iter().map(|r| r.open).sum(),
                outgoing_open: outgoing.iter().map(|r| r.open).sum(),
                incoming: incoming.len() as u32,
                outgoing: outgoing.len() as u32,
            }
        })
        .collect();
    emit(events::CONNECTIONS, &ConnectionsSnapshot { ts_ms: now_ms(), containers: counts, error: None });
}
