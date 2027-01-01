use crate::{credentials, machine, store, Config, Host, Info, State};
use anyhow::{ensure, Context, Result};
use cdsbx_protocol::{Forward, Message, Packet, MAX_CONNECTIONS};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    str::FromStr,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const AUTH_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HANDSHAKES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedPort {
    pub host: u16,
    pub guest: u16,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) enum PortChange {
    Publish(PublishedPort),
    Unpublish(u16),
}

fn parse_port(s: &str) -> Result<u16> {
    ensure!(
        s.bytes().all(|b| b.is_ascii_digit()),
        "expected a decimal TCP port"
    );
    let port = s.parse().context("expected TCP port 1-65535")?;
    ensure!(port != 0, "port zero is not allowed");
    Ok(port)
}

impl FromStr for PublishedPort {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (host, guest) = value.split_once(':').context("expected HOST:GUEST")?;
        Ok(Self {
            host: parse_port(host)?,
            guest: parse_port(guest)?,
        })
    }
}

impl fmt::Display for PublishedPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.guest)
    }
}

// BTreeMap's default deserializer silently replaces earlier credential choices.
// YAML text gives the port as text, a parsed YAML value as a number; both mean the same port.
pub(crate) fn auth_map<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<u16, String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Port {
        Number(u64),
        Text(String),
    }
    struct Aliases;
    impl<'de> serde::de::Visitor<'de> for Aliases {
        type Value = BTreeMap<u16, String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map of published host ports to credential aliases")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut aliases = BTreeMap::new();
            while let Some((host, alias)) = map.next_entry::<Port, String>()? {
                let host = match host {
                    Port::Number(n) => n.to_string(),
                    Port::Text(text) => text,
                };
                let host = parse_port(&host).map_err(serde::de::Error::custom)?;
                if aliases.insert(host, alias).is_some() {
                    return Err(serde::de::Error::custom("duplicate publish authentication"));
                }
            }
            Ok(aliases)
        }
    }
    input.deserialize_map(Aliases)
}

impl Config {
    /// Require a Windows credential on a published host port (`HOST:ALIAS`).
    pub fn set_publish_auth(&mut self, value: &str) -> Result<()> {
        let (host, alias) = value.split_once(':').context("expected HOST:ALIAS")?;
        self.add_publish_auth(parse_port(host)?, alias.into())
    }

    pub(crate) fn add_publish_auth(&mut self, host: u16, alias: String) -> Result<()> {
        store::valid(&alias).context("invalid publish credential alias")?;
        ensure!(
            !self.publish_auth.contains_key(&host),
            "duplicate publish authentication for {host}"
        );
        self.publish_auth.insert(host, alias);
        Ok(())
    }

    pub(crate) fn validate_ports(&self) -> Result<()> {
        ensure!(
            !self.lockdown || self.publish.is_empty(),
            "lockdown forbids port publishing"
        );
        ensure!(self.publish.len() <= 32, "at most 32 published ports");
        let mut hosts = BTreeSet::new();
        for port in &self.publish {
            ensure!(
                port.host != 0 && port.guest != 0,
                "port zero is not allowed"
            );
            ensure!(hosts.insert(port.host), "duplicate host port {}", port.host);
        }
        for (host, alias) in &self.publish_auth {
            ensure!(
                hosts.contains(host),
                "publish authentication requires a mapping for host port {host}"
            );
            store::valid(alias).context("invalid publish credential alias")?;
        }
        for port in &self.publish {
            if self.publish_auth.contains_key(&port.host) {
                ensure!(
                    self.publish
                        .iter()
                        .all(|p| p.guest != port.guest || self.publish_auth.contains_key(&p.host)),
                    "cannot publish protected guest port {} without authentication",
                    port.guest
                );
            }
        }
        ensure!(
            self.idle_pause_secs != Some(0) && self.idle_stop_secs != Some(0),
            "idle timeouts must be positive"
        );
        if let (Some(pause), Some(stop)) = (self.idle_pause_secs, self.idle_stop_secs) {
            ensure!(pause < stop, "idle pause must precede idle stop");
        }
        Ok(())
    }
}

struct PublishKey(Zeroizing<[u8; 32]>);

impl PublishKey {
    fn load(port: PublishedPort, alias: &str) -> Result<Self> {
        let target = format!("cdsbx:publish:{alias}");
        let token = credentials::os::read(&target)?
            .with_context(|| format!("no publish token is stored as {target}"))?;
        ensure!(
            token.len() >= 32,
            "publish authentication requires a random token of at least 32 characters"
        );
        Ok(Self::derive(port, alias, token.as_bytes()))
    }

    fn derive(port: PublishedPort, alias: &str, token: &[u8]) -> Self {
        let mut mac = Hmac::<Sha256>::new_from_slice(token).expect("HMAC accepts any key length");
        mac.update(b"cdsbx:publish:v1\0");
        mac.update(alias.as_bytes());
        mac.update(&[0]);
        mac.update(&port.host.to_be_bytes());
        mac.update(&port.guest.to_be_bytes());
        Self(Zeroizing::new(mac.finalize().into_bytes().into()))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Publisher,
    Client,
}

#[derive(Clone, Copy)]
enum Phase {
    Nonce,
    Challenge,
    Proof,
}

struct Handshake {
    socket: TcpStream,
    expires: Instant,
    role: Role,
    phase: Phase,
    offset: usize,
    client_port: u16,
    nonce: [u8; 16],
    challenge: [u8; 48],
    proof: [u8; 32],
}

impl Handshake {
    fn new(socket: TcpStream, role: Role) -> Result<Self> {
        socket.set_nonblocking(true)?;
        let mut nonce = [0; 16];
        let mut challenge = [0; 48];
        let client_port = match role {
            Role::Publisher => {
                challenge[..16].copy_from_slice(&machine::random()?);
                socket.peer_addr()?.port()
            }
            Role::Client => {
                nonce = machine::random()?;
                socket.local_addr()?.port()
            }
        };
        Ok(Self {
            socket,
            role,
            expires: Instant::now() + AUTH_TIMEOUT,
            phase: Phase::Nonce,
            offset: 0,
            client_port,
            nonce,
            challenge,
            proof: [0; 32],
        })
    }

    // Bind both proofs to this exact sandbox and socket, with distinct directions.
    fn mac(&self, key: &PublishKey, name: &str, role: Role) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&*key.0).expect("HMAC accepts any key length");
        mac.update(match role {
            Role::Publisher => b"server\0",
            Role::Client => b"client\0",
        });
        mac.update(name.as_bytes());
        mac.update(&[0]);
        mac.update(&self.client_port.to_be_bytes());
        mac.update(&self.nonce);
        mac.update(&self.challenge[..16]);
        mac
    }

    // Exactly one nonblocking operation per turn. Never read past a preface
    // boundary: the final proof may be coalesced with application bytes.
    fn poll(&mut self, key: &PublishKey, name: &str) -> Result<bool> {
        ensure!(
            Instant::now() < self.expires,
            "publish authentication timed out"
        );
        let publisher = self.role == Role::Publisher;
        let (send, bytes): (_, &mut [u8]) = match self.phase {
            Phase::Nonce => (!publisher, &mut self.nonce),
            Phase::Challenge => (publisher, &mut self.challenge),
            Phase::Proof => (!publisher, &mut self.proof),
        };
        let result = if send {
            self.socket.write(&bytes[self.offset..])
        } else {
            self.socket.read(&mut bytes[self.offset..])
        };
        let n = match result {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            other => other?,
        };
        ensure!(n != 0, "publish authentication closed");
        self.offset += n;
        if self.offset < bytes.len() {
            return Ok(false);
        }
        self.offset = 0;
        match self.phase {
            Phase::Nonce => {
                if publisher {
                    let proof = self.mac(key, name, Role::Publisher).finalize().into_bytes();
                    self.challenge[16..].copy_from_slice(&proof);
                }
                self.phase = Phase::Challenge;
            }
            Phase::Challenge => {
                if !publisher {
                    ensure!(
                        self.mac(key, name, Role::Publisher)
                            .verify_slice(&self.challenge[16..])
                            .is_ok(),
                        "publisher authentication failed"
                    );
                    self.proof = self
                        .mac(key, name, Role::Client)
                        .finalize()
                        .into_bytes()
                        .into();
                }
                self.phase = Phase::Proof;
            }
            Phase::Proof => {
                if publisher {
                    ensure!(
                        self.mac(key, name, Role::Client)
                            .verify_slice(&self.proof)
                            .is_ok(),
                        "client authentication failed"
                    );
                }
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn peer_binding<'a>(info: &'a Info, name: &str, port: u16) -> Result<(PublishedPort, &'a str)> {
    ensure!(
        info.name == name && info.state == State::Running && info.pid.is_some(),
        "peer sandbox is not running"
    );
    info.config.validate_ports()?;
    let mapping = info
        .config
        .publish
        .iter()
        .find(|p| p.host == port)
        .context("peer port not published")?;
    let alias = info
        .config
        .publish_auth
        .get(&port)
        .context("peer publish requires authentication")?;
    Ok((*mapping, alias))
}

pub(crate) fn connect_peer(host: &Host, name: &str, port: u16) -> Result<TcpStream> {
    let info = host.inspect(name)?;
    let (mapping, alias) = peer_binding(&info, name, port)?;
    let key = PublishKey::load(mapping, alias)?;
    let socket = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), AUTH_TIMEOUT)?;
    let mut auth = Handshake::new(socket, Role::Client)?;
    while !auth.poll(&key, name)? {
        std::thread::sleep(Duration::from_millis(2));
    }
    let current = host.inspect(name)?;
    ensure!(
        current.pid == info.pid && peer_binding(&current, name, port)? == (mapping, alias),
        "peer changed during authentication"
    );
    auth.socket.set_nonblocking(false)?;
    Ok(auth.socket)
}

struct Listener {
    guest: u16,
    socket: TcpListener,
    key: Option<PublishKey>,
}

#[derive(Default)]
pub(crate) struct Ports {
    listeners: BTreeMap<u16, Listener>,
    pending: Vec<(u16, Handshake)>,
    streams: BTreeMap<u64, (u16, Forward)>,
    next: u64,
}

impl Ports {
    pub fn bind(config: &Config) -> Result<Self> {
        config.validate_ports()?;
        let mut ports = Self::default();
        for &port in &config.publish {
            let key = config
                .publish_auth
                .get(&port.host)
                .map(|alias| PublishKey::load(port, alias))
                .transpose()?;
            ports.listen(port, key)?;
        }
        Ok(ports)
    }

    pub fn add(&mut self, port: PublishedPort) -> Result<()> {
        self.listen(port, None)
    }

    fn listen(&mut self, port: PublishedPort, key: Option<PublishKey>) -> Result<()> {
        ensure!(
            !self.listeners.contains_key(&port.host),
            "duplicate host port {}",
            port.host
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port.host))
            .with_context(|| format!("cannot publish 127.0.0.1:{}", port.host))?;
        listener.set_nonblocking(true)?;
        self.listeners.insert(
            port.host,
            Listener {
                guest: port.guest,
                socket: listener,
                key,
            },
        );
        Ok(())
    }

    pub fn remove(&mut self, host: u16) -> Vec<Message> {
        self.listeners.remove(&host);
        self.pending.retain(|(port, _)| *port != host);
        let mut closed = Vec::new();
        self.streams.retain(|&id, (port, _)| {
            if *port == host {
                closed.push(Message::Port(id, Packet::Close));
            }
            *port != host
        });
        closed
    }

    pub fn active(&self) -> bool {
        !self.streams.is_empty()
    }

    pub fn receive(&mut self, id: u64, packet: Packet) -> Option<Message> {
        let (_, stream) = self.streams.get_mut(&id)?;
        let closed = matches!(packet, Packet::Close);
        if !stream.receive(packet) {
            self.streams.remove(&id);
            if !closed {
                return Some(Message::Port(id, Packet::Close));
            }
        }
        None
    }

    pub fn pump(&mut self) -> Result<Vec<Message>> {
        self.pump_named("")
    }

    pub fn pump_named(&mut self, name: &str) -> Result<Vec<Message>> {
        let mut messages = Vec::new();
        let mut ready = Vec::new();
        for (&host, listener) in &self.listeners {
            match listener.socket.accept() {
                Ok((socket, peer))
                    if peer.ip().is_loopback() && self.streams.len() < MAX_CONNECTIONS =>
                {
                    if listener.key.is_none() {
                        ready.push((host, socket));
                    } else if self.pending.len() < MAX_HANDSHAKES {
                        if let Ok(auth) = Handshake::new(socket, Role::Publisher) {
                            self.pending.push((host, auth));
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut i = 0;
        while let Some((host, auth)) = self.pending.get_mut(i) {
            let key = self.listeners[host]
                .key
                .as_ref()
                .context("missing publish key")?;
            match auth.poll(key, name) {
                Ok(false) => i += 1,
                Ok(true) => {
                    let (host, auth) = self.pending.swap_remove(i);
                    ready.push((host, auth.socket));
                }
                Err(_) => {
                    self.pending.swap_remove(i);
                }
            }
        }
        for (host, socket) in ready {
            if self.streams.len() == MAX_CONNECTIONS {
                break;
            }
            if let Ok(stream) = Forward::new(socket) {
                self.next = self
                    .next
                    .checked_add(1)
                    .context("port stream ID exhausted")?;
                self.streams.insert(self.next, (host, stream));
                messages.push(Message::Port(
                    self.next,
                    Packet::Open(self.listeners[&host].guest),
                ));
            }
        }
        self.streams.retain(|&id, (_, stream)| {
            match stream.pump() {
                Ok(packets) => messages.extend(packets.into_iter().map(|p| Message::Port(id, p))),
                Err(_) => {
                    messages.push(Message::Port(id, Packet::Close));
                    return false;
                }
            }
            !stream.finished()
        });
        Ok(messages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_nonzero_port_pairs_are_accepted() {
        for value in [
            "80",
            "+80:80",
            "0:80",
            "80:0",
            "80:65536",
            "0.0.0.0:80:80",
            "80:80/udp",
        ] {
            assert!(value.parse::<PublishedPort>().is_err(), "{value}");
        }
        let mut config = Config {
            publish: vec!["8080:3000".parse().unwrap(), "8081:3000".parse().unwrap()],
            ..Default::default()
        };
        config.validate_ports().unwrap();
        config.publish[1].host = 8080;
        assert!(config.validate_ports().is_err());
    }

    #[test]
    fn aliases_require_explicit_mappings_and_cannot_be_downgraded() -> Result<()> {
        let mut config = Config::default();
        assert!(serde_json::to_value(&config)?.get("publish_auth").is_none());
        for bad in ["web", "+80:web", "0:web", "80:", "80:A", "80:web:other"] {
            assert!(config.set_publish_auth(bad).is_err(), "{bad}");
        }
        config.set_publish_auth("8080:web-key")?;
        assert!(config.set_publish_auth("8080:other").is_err());
        assert!(config.validate_ports().is_err());
        config.publish.push("8080:3000".parse()?);
        config.validate_ports()?;
        let json = serde_json::to_string(&config)?;
        assert_eq!(
            serde_json::from_str::<Config>(&json)?.publish_auth[&8080],
            "web-key"
        );
        assert_eq!(
            serde_yaml::from_str::<Config>("publish_auth: {8080: web-key}")?.publish_auth,
            config.publish_auth
        );
        assert!(serde_yaml::from_str::<Config>("publish_auth: {8080: a, 8080: b}").is_err());
        config.publish.push("8081:3000".parse()?);
        assert!(config.validate_ports().is_err());
        config.set_publish_auth("8081:another-key")?;
        config.validate_ports()
    }

    #[test]
    fn peers_require_an_exact_running_authenticated_host_port() -> Result<()> {
        let mut info = Info {
            name: "web".into(),
            state: State::Running,
            pid: Some(1234),
            memory_mib: 512,
            launch: None,
            config: Config {
                publish: vec!["8080:3000".parse()?],
                ..Default::default()
            },
        };
        assert!(peer_binding(&info, "web", 8080).is_err());
        info.config.set_publish_auth("8080:web-key")?;
        assert_eq!(peer_binding(&info, "web", 8080)?.1, "web-key");
        assert!(peer_binding(&info, "other", 8080).is_err());
        assert!(peer_binding(&info, "web", 3000).is_err());
        info.state = State::Paused;
        assert!(peer_binding(&info, "web", 8080).is_err());
        Ok(())
    }

    fn protected() -> Result<(Ports, u16, PublishKey)> {
        let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        let port = PublishedPort { host, guest: 3000 };
        let key = || PublishKey::derive(port, "web-key", &[7; 32]);
        let mut ports = Ports::default();
        ports.listen(port, Some(key()))?;
        Ok((ports, host, key()))
    }

    fn challenge(ports: &mut Ports, host: u16, key: &PublishKey, name: &str) -> Result<Handshake> {
        let socket = TcpStream::connect((Ipv4Addr::LOCALHOST, host))?;
        let mut client = Handshake::new(socket, Role::Client)?;
        while !matches!(client.phase, Phase::Proof) {
            assert!(ports.pump_named("web")?.is_empty());
            assert!(!ports.active());
            assert!(!client.poll(key, name)?);
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(client)
    }

    #[test]
    fn only_a_complete_proof_opens_the_port_and_preface_bytes_stay_on_host() -> Result<()> {
        let (mut ports, host, key) = protected()?;
        let mut client = challenge(&mut ports, host, &key, "web")?;
        client.socket.set_nonblocking(false)?;
        client.socket.write_all(&client.proof[..31])?;
        assert!(ports.pump_named("web")?.is_empty());
        assert!(!ports.active());
        client.socket.write_all(&[client.proof[31], b'!'])?;
        let mut messages = Vec::new();
        while messages.len() < 2 {
            assert!(Instant::now() < client.expires);
            messages.extend(ports.pump_named("web")?);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(matches!(messages.as_slice(), [
            Message::Port(1, Packet::Open(3000)),
            Message::Port(1, Packet::Data(data))
        ] if data == b"!"));
        Ok(())
    }

    #[test]
    fn rejects_wrong_publisher_and_replayed_or_reflected_proofs() -> Result<()> {
        let (mut ports, host, key) = protected()?;
        let error = challenge(&mut ports, host, &key, "other").err().unwrap();
        assert_eq!(error.to_string(), "publisher authentication failed");
        let first = challenge(&mut ports, host, &key, "web")?;
        let old = first.proof;
        drop(first);
        for replay in [false, true] {
            let mut client = challenge(&mut ports, host, &key, "web")?;
            client.proof = if replay {
                old
            } else {
                client.challenge[16..].try_into()?
            };
            while !client.poll(&key, "web")? {}
            while !ports.pending.is_empty() {
                assert!(Instant::now() < client.expires);
                assert!(ports.pump_named("web")?.is_empty());
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(!ports.active());
        }
        Ok(())
    }

    #[test]
    fn stalled_handshakes_are_bounded_expire_and_are_revoked() -> Result<()> {
        let (mut ports, host, _) = protected()?;
        let mut stalled = Vec::new();
        for _ in 0..=MAX_HANDSHAKES {
            stalled.push(TcpStream::connect((Ipv4Addr::LOCALHOST, host))?);
            assert!(ports.pump_named("web")?.is_empty());
        }
        assert_eq!(ports.pending.len(), MAX_HANDSHAKES);
        assert!(!ports.active());
        ports.pending[0].1.expires = Instant::now();
        assert!(ports.pump_named("web")?.is_empty());
        assert_eq!(ports.pending.len(), MAX_HANDSHAKES - 1);
        assert!(ports.remove(host).is_empty());
        assert!(ports.pending.is_empty());
        Ok(())
    }

    #[test]
    fn inbound_open_requires_a_local_accept_and_revoke_closes_the_stream() {
        let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut ports = Ports::bind(&Config {
            publish: vec![PublishedPort { host, guest: 3000 }],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            ports.listeners[&host].socket.local_addr().unwrap().ip(),
            Ipv4Addr::LOCALHOST
        );
        assert!(ports.receive(123, Packet::Open(80)).is_none());
        assert!(!ports.active());
        let _socket = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, host)).unwrap();
        assert!(matches!(
            ports.pump().unwrap().as_slice(),
            [Message::Port(1, Packet::Open(3000))]
        ));
        assert!(matches!(
            ports.remove(host).as_slice(),
            [Message::Port(1, Packet::Close)]
        ));
        assert!(!ports.active());
        assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, host)).is_ok());
    }
}
