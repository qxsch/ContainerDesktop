use crate::Config;
use anyhow::{ensure, Context, Result};
use cdsbx_protocol::{Forward, Message, Packet, MAX_CONNECTIONS};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    net::{Ipv4Addr, TcpListener},
    str::FromStr,
};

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

impl FromStr for PublishedPort {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (host, guest) = value.split_once(':').context("expected HOST:GUEST")?;
        let parse = |s: &str| -> Result<u16> {
            ensure!(s.bytes().all(|b| b.is_ascii_digit()), "expected HOST:GUEST");
            let port = s.parse().context("expected TCP port 1-65535")?;
            ensure!(port != 0, "port zero is not allowed");
            Ok(port)
        };
        Ok(Self {
            host: parse(host)?,
            guest: parse(guest)?,
        })
    }
}

impl fmt::Display for PublishedPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.guest)
    }
}

impl Config {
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

#[derive(Default)]
pub(crate) struct Ports {
    listeners: BTreeMap<u16, (u16, TcpListener)>,
    streams: BTreeMap<u64, (u16, Forward)>,
    next: u64,
}

impl Ports {
    pub fn bind(config: &Config) -> Result<Self> {
        config.validate_ports()?;
        let mut ports = Self::default();
        for &port in &config.publish {
            ports.add(port)?;
        }
        Ok(ports)
    }

    pub fn add(&mut self, port: PublishedPort) -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port.host))
            .with_context(|| format!("cannot publish 127.0.0.1:{}", port.host))?;
        listener.set_nonblocking(true)?;
        self.listeners.insert(port.host, (port.guest, listener));
        Ok(())
    }

    pub fn remove(&mut self, host: u16) -> Vec<Message> {
        self.listeners.remove(&host);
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
        let mut messages = Vec::new();
        for (&host, &(guest, ref listener)) in &self.listeners {
            match listener.accept() {
                Ok((socket, peer))
                    if peer.ip().is_loopback() && self.streams.len() < MAX_CONNECTIONS =>
                {
                    match Forward::new(socket) {
                        Ok(stream) => {
                            self.next = self
                                .next
                                .checked_add(1)
                                .context("port stream ID exhausted")?;
                            self.streams.insert(self.next, (host, stream));
                            messages.push(Message::Port(self.next, Packet::Open(guest)));
                        }
                        Err(e) => eprintln!("cdsbx: dropped connection to {host}: {e}"),
                    }
                }
                Ok(_) => eprintln!("cdsbx: refused connection to {host}"),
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
            ports.listeners[&host].1.local_addr().unwrap().ip(),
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
