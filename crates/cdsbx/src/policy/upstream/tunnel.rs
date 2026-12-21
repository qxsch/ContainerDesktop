use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_HEAD: usize = 64 * 1024;

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .context("upstream proxy timed out")
}

/// WinHTTP, DNS and SSPI are synchronous and do not all honor socket timeouts. Limit the
/// number of outstanding calls even if Windows doesn't return before the broker gives up.
#[cfg(windows)]
pub(super) fn bounded<T: Send + 'static>(
    operation: impl FnOnce(Instant) -> Result<T> + Send + 'static,
) -> Result<T> {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };
    static BUSY: AtomicUsize = AtomicUsize::new(0);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            BUSY.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let previous = BUSY.fetch_add(1, Ordering::Relaxed);
    let slot = Slot;
    ensure!(previous < 64, "upstream proxy busy");
    let deadline = Instant::now() + Duration::from_secs(8);
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        let _ = tx.send(operation(deadline));
    })?;
    rx.recv_timeout(remaining(deadline)?)
        .context("upstream proxy timed out")?
}

#[cfg(windows)]
pub(super) fn dial(
    proxy: &str,
    port: u16,
    destination: SocketAddr,
    deadline: Instant,
) -> Result<TcpStream> {
    use crate::policy::net::{classify, Class};
    use std::net::{Ipv4Addr, ToSocketAddrs};
    remaining(deadline)?;
    let addresses = match proxy.parse::<Ipv4Addr>() {
        Ok(ip) => vec![SocketAddr::from((ip, port))],
        Err(_) => (format!("{proxy}."), port)
            .to_socket_addrs()?
            .filter(SocketAddr::is_ipv4)
            .collect(),
    };
    ensure!(
        addresses
            .iter()
            .all(|a| classify(a.ip()) != Class::Reserved && a.ip() != destination.ip()),
        "reserved or recursive upstream proxy address"
    );
    crate::policy::gateway::reject_host_addresses(&addresses)?;
    for address in addresses {
        if let Ok(stream) = TcpStream::connect_timeout(&address, remaining(deadline)?) {
            let local = stream.local_addr()?.ip();
            ensure!(
                local != address.ip() && local != destination.ip(),
                "host destination denied"
            );
            return Ok(stream);
        }
    }
    bail!("cannot connect to upstream proxy")
}

pub(super) trait Authenticate {
    fn scheme(&self) -> &'static str {
        "Negotiate"
    }
    fn step(&mut self, input: &mut [u8], last: bool) -> Result<Zeroizing<Vec<u8>>>;
}

// Don't buffer past the header. A server-first protocol can send its greeting in the
// same packet as the CONNECT response, and our caller needs the raw socket.
fn read_head(stream: &mut TcpStream, deadline: Instant) -> Result<Zeroizing<Vec<u8>>> {
    let mut head = Zeroizing::new(Vec::new());
    let mut peek = Zeroizing::new([0; 4096]);
    loop {
        let old = head.len();
        ensure!(old < MAX_HEAD, "upstream response headers too large");
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let n = stream.peek(&mut peek[..])?;
        ensure!(n > 0, "upstream proxy closed the connection");
        head.extend_from_slice(&peek[..n.min(MAX_HEAD - old)]);
        let start = old.saturating_sub(3);
        let end = head[start..].windows(4).position(|w| w == b"\r\n\r\n");
        if let Some(i) = end {
            head.truncate(start + i + 4);
        }
        stream.read_exact(&mut head[old..])?;
        if end.is_some() {
            return Ok(head);
        }
    }
}

fn challenge(headers: &[httparse::Header<'_>], scheme: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut value = None;
    for h in headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("proxy-authenticate"))
    {
        let mut parts = std::str::from_utf8(h.value)?.split_ascii_whitespace();
        if parts.next().is_some_and(|s| s.eq_ignore_ascii_case(scheme)) {
            ensure!(value.is_none(), "ambiguous proxy challenge");
            value = Some(parts.next().unwrap_or_default());
            ensure!(parts.next().is_none(), "invalid proxy challenge");
        }
    }
    STANDARD
        .decode(value.context("proxy did not offer the requested authentication scheme")?)
        .map(Zeroizing::new)
        .map_err(|_| anyhow::anyhow!("invalid proxy authentication token"))
}

fn body_length(headers: &[httparse::Header<'_>]) -> Result<usize> {
    let mut length = None;
    for h in headers {
        if h.name.eq_ignore_ascii_case("content-length") {
            ensure!(
                length.is_none() && h.value.iter().all(u8::is_ascii_digit),
                "invalid 407 length"
            );
            length = Some(std::str::from_utf8(h.value)?.parse::<usize>()?);
        }
        ensure!(
            !h.name.eq_ignore_ascii_case("transfer-encoding"),
            "unsupported 407 encoding"
        );
        if h.name.eq_ignore_ascii_case("connection")
            || h.name.eq_ignore_ascii_case("proxy-connection")
        {
            ensure!(
                !std::str::from_utf8(h.value)?
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("close")),
                "authentication needs a persistent proxy connection"
            );
        }
    }
    length
        .filter(|n| *n <= MAX_HEAD)
        .context("407 requires a bounded Content-Length")
}

pub(super) fn open(
    stream: &mut TcpStream,
    destination: SocketAddr,
    mut auth: Option<&mut dyn Authenticate>,
    deadline: Instant,
) -> Result<()> {
    let mut token = Zeroizing::new(Vec::new());
    let scheme = auth.as_ref().map_or("", |a| a.scheme());
    for round in 0..4 {
        let mut request = Zeroizing::new(format!(
            "CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n"
        ));
        if !token.is_empty() {
            request.push_str("Proxy-Authorization: ");
            request.push_str(scheme);
            request.push(' ');
            STANDARD.encode_string(&token, &mut request);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        stream.write_all(request.as_bytes())?;
        let head = read_head(stream, deadline)?;
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut response = httparse::Response::new(&mut headers);
        ensure!(
            response.parse(&head)? == httparse::Status::Complete(head.len()),
            "invalid CONNECT response"
        );
        match response.code {
            Some(200) => {
                if let Some(auth) = auth {
                    ensure!(round > 0, "proxy did not negotiate authentication");
                    if scheme == "NTLM" {
                        ensure!(round == 2, "incomplete NTLM exchange");
                        return Ok(());
                    }
                    let mut proof = challenge(response.headers, scheme)?;
                    ensure!(!proof.is_empty(), "missing Negotiate server proof");
                    ensure!(
                        auth.step(&mut proof, true)?.is_empty(),
                        "incomplete Negotiate exchange"
                    );
                }
                return Ok(());
            }
            Some(407) => {
                let auth = auth
                    .as_deref_mut()
                    .context("upstream proxy requires authentication")?;
                ensure!(scheme != "NTLM" || round < 2, "NTLM authentication refused");
                let mut input = challenge(response.headers, scheme)?;
                ensure!(
                    input.is_empty() == (round == 0),
                    "unexpected proxy challenge"
                );
                let mut body = vec![0; body_length(response.headers)?];
                stream.set_read_timeout(Some(remaining(deadline)?))?;
                stream.read_exact(&mut body)?;
                remaining(deadline)?;
                token = auth.step(&mut input, false)?;
                ensure!(!token.is_empty(), "empty authentication response");
            }
            _ => bail!("upstream proxy refused CONNECT"),
        }
    }
    bail!("too many proxy challenges")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::BufReader, net::TcpListener};

    const CONNECT: &[u8] = b"CONNECT 192.0.2.3:443 HTTP/1.1\r\nHost: 192.0.2.3:443\r\n\r\n";
    const CHALLENGE: &[u8] =
        b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 3\r\n\r\nabc";

    fn fixture(
        server: impl FnOnce(&mut TcpStream) + Send + 'static,
        auth: Option<&mut dyn Authenticate>,
    ) -> Result<TcpStream> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        let timeout = Duration::from_secs(3);
        let handle = std::thread::spawn(move || {
            let (mut proxy, _) = listener.accept().unwrap();
            proxy.set_read_timeout(Some(timeout)).unwrap();
            assert_eq!(request(&proxy), CONNECT);
            server(&mut proxy);
        });
        let result = open(
            &mut client,
            "192.0.2.3:443".parse()?,
            auth,
            Instant::now() + timeout,
        );
        let stream = result.map(|()| client);
        handle.join().unwrap();
        stream
    }

    fn request(proxy: &TcpStream) -> Vec<u8> {
        crate::policy::http::read_head(&mut BufReader::new(proxy), MAX_HEAD).unwrap()
    }

    #[test]
    fn numeric_tunnel_preserves_the_first_application_bytes() {
        let mut stream = fixture(
            |proxy| {
                proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\nSSH-2.0").unwrap();
            },
            None,
        )
        .unwrap();
        let mut hello = [0; 7];
        stream.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"SSH-2.0");
    }

    #[test]
    fn no_auth_by_default_and_no_proxy_text_in_errors() {
        for response in [
            CHALLENGE,
            b"HTTP/1.1 403 secret\r\n\r\n",
            b"HTTP/1.1 302 Redirect\r\nLocation: http://secret\r\n\r\n",
        ] {
            let err = fixture(move |proxy| proxy.write_all(response).unwrap(), None).unwrap_err();
            assert!(!format!("{err:#}").contains("secret"));
        }
    }

    struct Fake;
    impl Authenticate for Fake {
        fn step(&mut self, input: &mut [u8], last: bool) -> Result<Zeroizing<Vec<u8>>> {
            if last {
                assert_eq!(input, b"proof");
                Ok(Zeroizing::new(Vec::new()))
            } else {
                assert!(input.is_empty());
                Ok(Zeroizing::new(b"response".to_vec()))
            }
        }
    }

    #[test]
    fn explicit_ntlm_requires_both_challenges_and_never_falls_back() {
        struct FixtureAuth;
        impl Authenticate for FixtureAuth {
            fn scheme(&self) -> &'static str {
                "NTLM"
            }
            fn step(&mut self, input: &mut [u8], last: bool) -> Result<Zeroizing<Vec<u8>>> {
                assert!(!last);
                assert!(input.is_empty() || input == b"test");
                Ok(Zeroizing::new(b"mock".to_vec()))
            }
        }
        let _stream = fixture(|socket| {
            for suffix in ["", " dGVzdA=="] {
                write!(socket, "HTTP/1.1 407 Auth\r\nProxy-Authenticate: NTLM{suffix}\r\nContent-Length: 0\r\n\r\n").unwrap();
                assert!(request(socket).ends_with(b"Proxy-Authorization: NTLM bW9jaw==\r\n\r\n"));
            }
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        }, Some(&mut FixtureAuth)).unwrap();
        assert!(fixture(
            |socket| socket.write_all(CHALLENGE).unwrap(),
            Some(&mut FixtureAuth)
        )
        .is_err());
    }

    #[test]
    fn negotiate_stays_on_one_hop_and_checks_final_proof() {
        let _stream = fixture(
            |proxy| {
                proxy.write_all(CHALLENGE).unwrap();
                assert_eq!(request(proxy), b"CONNECT 192.0.2.3:443 HTTP/1.1\r\nHost: 192.0.2.3:443\r\nProxy-Authorization: Negotiate cmVzcG9uc2U=\r\n\r\n");
                proxy.write_all(b"HTTP/1.1 200 OK\r\nProxy-Authenticate: Negotiate cHJvb2Y=\r\n\r\n").unwrap();
            },
            Some(&mut Fake),
        ).unwrap();
        let no_proof = fixture(
            |proxy| {
                proxy.write_all(CHALLENGE).unwrap();
                request(proxy);
                proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            },
            Some(&mut Fake),
        );
        assert!(no_proof.is_err());
        for response in [
            b"HTTP/1.1 200 OK\r\n\r\n".as_slice(),
            b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert!(fixture(move |proxy| proxy.write_all(response).unwrap(), Some(&mut Fake)).is_err());
        }
    }
}
