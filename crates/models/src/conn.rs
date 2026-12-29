//! TCP connections seen in the network namespaces of running containers, and the protocols their ports stand for.

use serde::{Deserialize, Serialize};

/// Connections that have not shown up again for this long are forgotten.
pub const CONNECTION_RETENTION_HOURS: i64 = 48;

/// Most protocols one edge of a connection graph names, such as `{http, https}`.
pub const SERVICES_PER_GROUP: usize = 3;

/// Whether the peer connected to the container or the container to the peer.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ConnDirection {
    #[default]
    Incoming,
    Outgoing,
}

/// Who is on the other end of a connection.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum PeerKind {
    /// An address the engine does not know, such as a server on the internet.
    #[default]
    External,
    /// Another container.
    Container,
    /// The engine's host, reached through a network's gateway; published ports arrive this way.
    Host,
    /// The container itself: loopback or one of its own addresses.
    Local,
}

/// A port the container listens on.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct ListenPort {
    pub ip: String,
    pub port: u16,
}

/// The connections between a container and one peer for one service. Ephemeral ports are merged: an incoming record
/// keeps the container's port, an outgoing one the peer's.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ConnectionRecord {
    pub direction: ConnDirection,
    /// The container's port that was connected to; 0 for outgoing connections.
    pub local_port: u16,
    pub remote_ip: String,
    /// The peer's port that was connected to; 0 for incoming connections.
    pub remote_port: u16,
    pub peer_kind: PeerKind,
    /// The peer container's name, or for the host the network whose gateway the connection used.
    pub peer: String,
    /// The most telling TCP state of the sockets in the latest sample, such as `ESTABLISHED`; empty when there were none.
    pub state: String,
    /// Sockets of the latest sample that are not closed yet (not `TIME_WAIT` or `CLOSE`).
    pub open: u32,
    /// Connections seen: every new ephemeral port counts once.
    pub count: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

impl ConnectionRecord {
    /// The port that names the service: the container's for incoming connections, the peer's for outgoing ones.
    pub fn service_port(&self) -> u16 {
        match self.direction {
            ConnDirection::Incoming => self.local_port,
            ConnDirection::Outgoing => self.remote_port,
        }
    }
}

/// What is known about one container's connections.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ContainerConnections {
    pub id: String,
    /// The container uses the engine's own network (network mode `host`); its connections cannot be told apart from
    /// the engine's, so it is not sampled.
    pub host_network: bool,
    /// Ports the container listened on in the latest sample.
    pub listening: Vec<ListenPort>,
    pub connections: Vec<ConnectionRecord>,
    /// When the container was sampled last; 0 when it never was.
    pub sampled_ms: i64,
    /// Why connections cannot be read right now.
    pub error: Option<String>,
}

/// One container's line in [`ConnectionsSnapshot`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ConnectionCounts {
    pub id: String,
    /// Incoming connections open in the latest sample.
    pub incoming_open: u32,
    /// Outgoing connections open in the latest sample.
    pub outgoing_open: u32,
    /// Incoming records (peer and service) kept for the retention period.
    pub incoming: u32,
    /// Outgoing records (peer and service) kept for the retention period.
    pub outgoing: u32,
}

/// Sent after every sample.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ConnectionsSnapshot {
    pub ts_ms: i64,
    pub containers: Vec<ConnectionCounts>,
    /// Why connections cannot be read, such as a helper container that does not start.
    pub error: Option<String>,
}

/// Well-known TCP ports: the protocol and the family of protocols it belongs with.
const SERVICES: &[(u16, &str, &str)] = &[
    (20, "ftp-data", "ftp"),
    (21, "ftp", "ftp"),
    (22, "ssh", "ssh"),
    (23, "telnet", "telnet"),
    (25, "smtp", "smtp"),
    (53, "dns", "dns"),
    (80, "http", "web"),
    (88, "kerberos", "kerberos"),
    (110, "pop3", "pop3"),
    (111, "rpcbind", "rpc"),
    (135, "msrpc", "rpc"),
    (139, "netbios", "smb"),
    (143, "imap", "imap"),
    (389, "ldap", "ldap"),
    (443, "https", "web"),
    (445, "smb", "smb"),
    (465, "smtps", "smtp"),
    (554, "rtsp", "rtsp"),
    (587, "submission", "smtp"),
    (631, "ipp", "ipp"),
    (636, "ldaps", "ldap"),
    (853, "dns-tls", "dns"),
    (873, "rsync", "rsync"),
    (989, "ftps-data", "ftp"),
    (990, "ftps", "ftp"),
    (993, "imaps", "imap"),
    (995, "pop3s", "pop3"),
    (1080, "socks", "proxy"),
    (1194, "openvpn", "openvpn"),
    (1433, "mssql", "mssql"),
    (1521, "oracle", "oracle"),
    (1883, "mqtt", "mqtt"),
    (2049, "nfs", "nfs"),
    (2181, "zookeeper", "zookeeper"),
    (2375, "docker", "docker"),
    (2376, "docker-tls", "docker"),
    (2379, "etcd", "etcd"),
    (2380, "etcd-peer", "etcd"),
    (3100, "loki", "loki"),
    (3128, "http-proxy", "proxy"),
    (3306, "mysql", "mysql"),
    (3389, "rdp", "rdp"),
    (4222, "nats", "nats"),
    (4317, "otlp-grpc", "otlp"),
    (4318, "otlp-http", "otlp"),
    (5060, "sip", "sip"),
    (5061, "sips", "sip"),
    (5222, "xmpp", "xmpp"),
    (5269, "xmpp-server", "xmpp"),
    (5432, "pgsql", "pgsql"),
    (5671, "amqps", "amqp"),
    (5672, "amqp", "amqp"),
    (5900, "vnc", "vnc"),
    (5984, "couchdb", "couchdb"),
    (6379, "redis", "redis"),
    (6443, "kube-api", "kubernetes"),
    (6667, "irc", "irc"),
    (6697, "ircs", "irc"),
    (8000, "http-alt", "web"),
    (8008, "http-alt", "web"),
    (8080, "http-alt", "web"),
    (8086, "influxdb", "influxdb"),
    (8200, "vault", "vault"),
    (8443, "https-alt", "web"),
    (8500, "consul", "consul"),
    (8883, "mqtts", "mqtt"),
    (9042, "cassandra", "cassandra"),
    (9090, "prometheus", "prometheus"),
    (9092, "kafka", "kafka"),
    (9200, "elasticsearch", "elasticsearch"),
    (9300, "es-transport", "elasticsearch"),
    (9418, "git", "git"),
    (10250, "kubelet", "kubernetes"),
    (11211, "memcached", "memcached"),
    (15672, "rabbitmq-ui", "amqp"),
    (27017, "mongodb", "mongodb"),
];

fn service(port: u16) -> Option<&'static (u16, &'static str, &'static str)> {
    SERVICES.binary_search_by_key(&port, |s| s.0).ok().map(|i| &SERVICES[i])
}

/// The protocol a TCP port usually carries, if it is a well-known one.
pub fn service_name(port: u16) -> Option<&'static str> {
    service(port).map(|s| s.1)
}

/// The protocol of `port`, or the port number when it has no well-known one.
pub fn service_label(port: u16) -> String {
    service_name(port).map(str::to_string).unwrap_or_else(|| port.to_string())
}

/// Related protocols on one edge of a connection graph, such as `{http, https}`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceGroup {
    pub label: String,
    pub ports: Vec<u16>,
}

/// The services of `ports`, one group per edge of a connection graph. Protocols of one family, such as http and
/// https, share a group labelled like `{http, https}`, at most [`SERVICES_PER_GROUP`] to a group; other ports stay
/// alone, labelled by protocol or by number.
pub fn group_services(ports: &[u16]) -> Vec<ServiceGroup> {
    enum Group {
        Family(&'static str, Vec<(&'static str, Vec<u16>)>),
        Port(u16),
    }
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut groups: Vec<Group> = Vec::new();
    for port in sorted {
        let Some(&(_, name, family)) = service(port) else {
            groups.push(Group::Port(port));
            continue;
        };
        let known = groups.iter_mut().find_map(|g| match g {
            Group::Family(f, names) if *f == family => Some(names),
            _ => None,
        });
        match known {
            Some(names) => match names.iter_mut().find(|(n, _)| *n == name) {
                Some((_, ports)) => ports.push(port),
                None => names.push((name, vec![port])),
            },
            None => groups.push(Group::Family(family, vec![(name, vec![port])])),
        }
    }
    let mut out = Vec::new();
    for group in groups {
        match group {
            Group::Port(port) => out.push(ServiceGroup { label: port.to_string(), ports: vec![port] }),
            Group::Family(_, names) => {
                for chunk in names.chunks(SERVICES_PER_GROUP) {
                    let label = match chunk {
                        [(name, _)] => name.to_string(),
                        _ => format!("{{{}}}", chunk.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")),
                    };
                    out.push(ServiceGroup { label, ports: chunk.iter().flat_map(|(_, p)| p.iter().copied()).collect() });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_table_is_sorted_for_lookups() {
        assert!(SERVICES.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn ports_name_their_protocol_or_stay_numbers() {
        assert_eq!(service_label(443), "https");
        assert_eq!(service_label(5432), "pgsql");
        assert_eq!(service_label(3000), "3000");
        assert_eq!(service_name(0), None);
    }

    #[test]
    fn related_protocols_share_a_group_of_at_most_three() {
        let labels = |ports: &[u16]| group_services(ports).into_iter().map(|g| g.label).collect::<Vec<_>>();
        assert_eq!(labels(&[443, 22, 80, 5432, 21]), ["ftp", "ssh", "{http, https}", "pgsql"]);
        assert_eq!(labels(&[25, 465, 587, 993, 143]), ["{smtp, smtps, submission}", "{imap, imaps}"]);
        assert_eq!(labels(&[3000, 3000, 9999]), ["3000", "9999"]);
        assert!(group_services(&[]).is_empty());
        // Ports of one protocol stay together, so each group knows all of its ports.
        let web = group_services(&[80, 443, 8000, 8080, 8443]);
        assert_eq!(web[0], ServiceGroup { label: "{http, https, http-alt}".into(), ports: vec![80, 443, 8000, 8080] });
        assert_eq!(web[1], ServiceGroup { label: "https-alt".into(), ports: vec![8443] });
    }
}
