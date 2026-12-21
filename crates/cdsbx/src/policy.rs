use anyhow::{bail, ensure, Context, Result};
use rustls::server::Acceptor;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    #[default]
    None,
    Allowlist(Vec<String>),
    Denylist(Vec<String>),
}

fn domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name
            .rsplit('.')
            .next()
            .is_some_and(|t| t.bytes().all(|b| b.is_ascii_alphabetic()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        let rules = match self {
            Self::None => return Ok(()),
            Self::Allowlist(v) | Self::Denylist(v) => v,
        };
        ensure!(
            !rules.is_empty(),
            "supply at least one --domain for this network policy"
        );
        for rule in rules {
            ensure!(
                domain(rule.strip_prefix("*.").unwrap_or(rule)),
                "invalid DNS rule {rule:?}; use example.org or *.example.org"
            );
        }
        Ok(())
    }
    pub fn online(&self) -> bool {
        !matches!(self, Self::None)
    }
    pub fn permits(&self, host: &str) -> bool {
        if !domain(host) {
            return false;
        }
        let host = host.to_ascii_lowercase();
        let matches = |rule: &String| {
            if let Some(suffix) = rule.strip_prefix('*') {
                host.ends_with(&suffix.to_ascii_lowercase())
            } else {
                host.eq_ignore_ascii_case(rule)
            }
        };
        match self {
            Self::None => false,
            Self::Allowlist(v) => v.iter().any(matches),
            Self::Denylist(v) => !v.iter().any(matches),
        }
    }
}

// Use IPv4 only, and pin the exact vetted address when connecting. Never resolve twice.
fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && a != 0
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
        && !(a == 198 && (18..=19).contains(&b))
        && ip != Ipv4Addr::new(168, 63, 129, 16)
}

fn destination(header: &[u8], policy: &Policy) -> Result<String> {
    let text = std::str::from_utf8(header)?;
    let mut lines = text.split("\r\n");
    let mut request = lines.next().context("missing request")?.split(' ');
    ensure!(
        request.next() == Some("CONNECT"),
        "only CONNECT is supported"
    );
    let authority = request.next().context("missing host")?;
    ensure!(
        matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1")) && request.next().is_none(),
        "invalid request line"
    );
    let host = authority
        .strip_suffix(":443")
        .context("only HTTPS on port 443 is permitted")?;
    ensure!(policy.permits(host), "domain not permitted");
    let mut seen_host = false;
    for line in lines.filter(|s| !s.is_empty()) {
        let (key, value) = line.split_once(':').context("malformed header")?;
        ensure!(
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid header name"
        );
        if key.eq_ignore_ascii_case("host") {
            ensure!(
                !seen_host && value.trim().eq_ignore_ascii_case(authority),
                "ambiguous host"
            );
            seen_host = true;
        }
    }
    Ok(host.to_owned())
}

fn timeout(stream: &TcpStream, seconds: u64) -> io::Result<()> {
    let t = Some(Duration::from_secs(seconds));
    stream.set_read_timeout(t)?;
    stream.set_write_timeout(t)
}

fn proxy(client: TcpStream, policy: &Policy) -> Result<()> {
    timeout(&client, 8)?;
    let mut client = BufReader::new(client);
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        ensure!(header.len() < 8192, "header too long");
        let n = client
            .by_ref()
            .take((8192 - header.len()) as u64)
            .read_until(b'\n', &mut header)?;
        ensure!(n > 0, "closed request");
    }
    let host = match destination(&header, policy) {
        Ok(host) => host,
        Err(e) => {
            client
                .get_mut()
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")?;
            return Err(e);
        }
    };
    // Do not let a Windows DNS search suffix change the authorized destination.
    let absolute = format!("{host}.");
    let addresses = (absolute.as_str(), 443)
        .to_socket_addrs()?
        .filter(|a| a.is_ipv4())
        .collect::<Vec<_>>();
    ensure!(
        !addresses.is_empty()
            && addresses
                .iter()
                .all(|a| matches!(a.ip(),std::net::IpAddr::V4(ip) if public(ip))),
        "destination is not public IPv4"
    );
    client
        .get_mut()
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    // A CONNECT authority alone would permit a different TLS site on the same address.
    let mut acceptor = Acceptor::default();
    let mut hello = Vec::new();
    loop {
        let mut buf = [0; 4096];
        let n = client.read(&mut buf)?;
        ensure!(n > 0 && hello.len() + n <= 65536, "invalid TLS hello");
        hello.extend_from_slice(&buf[..n]);
        let mut chunk = &buf[..n];
        while !chunk.is_empty() {
            ensure!(acceptor.read_tls(&mut chunk)? > 0, "incomplete TLS record");
        }
        if let Some(accepted) = acceptor.accept().map_err(|(e, _)| e)? {
            ensure!(
                accepted
                    .client_hello()
                    .server_name()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&host)),
                "TLS name differs from CONNECT"
            );
            break;
        }
    }
    let mut remote = TcpStream::connect_timeout(&addresses[0], Duration::from_secs(8))?;
    ensure!(
        remote.local_addr()?.ip() != remote.peer_addr()?.ip(),
        "host destination denied"
    );
    timeout(&remote, 60)?;
    timeout(client.get_ref(), 60)?;
    remote.write_all(&hello)?;
    let mut downstream = client.get_ref().try_clone()?;
    let mut upstream = remote.try_clone()?;
    thread::scope(|s| -> Result<()> {
        let copy = s.spawn(move || {
            let result = io::copy(&mut client, &mut upstream);
            let _ = upstream.shutdown(Shutdown::Write);
            result
        });
        let result = io::copy(&mut remote, &mut downstream);
        let _ = downstream.shutdown(Shutdown::Both);
        result?;
        copy.join()
            .map_err(|_| anyhow::anyhow!("proxy thread failed"))??;
        Ok(())
    })
}

pub(crate) struct Gateway {
    pub port: u16,
    stopping: Arc<AtomicBool>,
    listener: Option<thread::JoinHandle<()>>,
}

impl Gateway {
    pub fn bind(policy: &Policy) -> Result<Option<Self>> {
        policy.validate()?;
        if !policy.online() {
            return Ok(None);
        }
        let policy = Arc::new(policy.clone());
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();
        if port == 53 {
            bail!("reserved DNS port");
        }
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        let listener = thread::Builder::new()
            .name("cdsbx-gateway".into())
            .spawn(move || {
                for connection in socket.incoming() {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    match connection {
                        Ok(client) if Arc::strong_count(&policy) <= 32 => {
                            let rules = policy.clone();
                            thread::spawn(move || {
                                if let Err(err) = proxy(client, &rules) {
                                    eprintln!("cdsbx proxy: {err}");
                                }
                            });
                        }
                        Ok(_) => eprintln!("cdsbx proxy: connection limit reached"),
                        Err(err) => eprintln!("cdsbx proxy: accept: {err}"),
                    }
                }
            })?;
        Ok(Some(Self {
            port,
            stopping,
            listener: Some(listener),
        }))
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_are_label_bounded_and_case_insensitive() {
        let p = Policy::Allowlist(vec!["*.Example.org".into(), "github.com".into()]);
        assert!(p.permits("api.example.org") && p.permits("GitHub.com"));
        for host in [
            "example.org",
            "notexample.org",
            "example.org.other.net",
            "github.com.",
            "github.com@other.net",
            "127.0.0.1",
            "[::1]",
        ] {
            assert!(!p.permits(host));
        }
        let p = Policy::Denylist(vec!["*.example.org".into()]);
        assert!(!p.permits("bad.Example.org"));
        assert!(p.permits("other.org"));
        assert!(!p.permits("0x7f000001"));
    }
    #[test]
    fn blocks_special_addresses_and_mismatched_authorities() {
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "10.0.0.1",
            "100.64.0.2",
            "168.63.129.16",
            "224.1.1.1",
        ] {
            assert!(!public(ip.parse().unwrap()));
        }
        let p = Policy::Allowlist(vec!["example.org".into()]);
        assert!(destination(
            b"CONNECT example.org:443 HTTP/1.1\r\nHost: other.org:443\r\n\r\n",
            &p
        )
        .is_err());
        assert!(destination(b"CONNECT example.org:80 HTTP/1.1\r\n\r\n", &p).is_err());
        assert!(destination(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nHost: example.org:443\r\n\r\n",&p).is_err());
        assert!(destination(b"GET http://example.org HTTP/1.1\r\n\r\n", &p).is_err());
        assert!(destination(
            b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n",
            &p
        )
        .is_ok());
    }
    #[test]
    fn invalid_rules_cannot_open_a_listener() {
        assert!(Gateway::bind(&Policy::None).unwrap().is_none());
        assert!(Gateway::bind(&Policy::Denylist(Vec::new())).is_err());
        for rule in [
            "*",
            "*.org",
            "127.0.0.1",
            "localhost",
            "a.*.org",
            "example.org:443",
            "example.org.",
            "https://example.org",
        ] {
            assert!(
                Gateway::bind(&Policy::Allowlist(vec![rule.into()])).is_err(),
                "{rule}"
            );
        }
    }
}
