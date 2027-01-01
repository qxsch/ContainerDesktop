//! The per-sandbox network gateway: the broker's listener for broker policies or the compiled
//! native rules for a firewall, with event logging and live policy changes for the broker.
use super::{
    broker::{check_method, BrokerProtocol, Kind, Request, Rules, Verdict},
    http, hybrid,
    inspect::Authority,
    log::{self, EventAction, NetworkEvent, Sink},
    net::GATEWAY,
    upstream, Hybrid, HybridDns, Limits, Policy,
};
use crate::{
    credentials::Book,
    services::{status_of, Seen, Services},
    Config, Host, State,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use nvx::host::network::{Access, NetworkPolicy, NetworkProxy, ProxyScheme};
use rustls::server::Acceptor;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, TryLockError},
    io::{self, BufReader, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, OnceLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const LOCK: &str = "network.lock";
const STATE: &str = "network-gateway.json";
const LIVE: &str = "network-live.json";
const ACK: &str = "network-live.ack";
const MAX_CONNECTIONS: usize = 64;
const HANDSHAKE: u64 = 8;
const IDLE: u64 = 60;
const TCP_IDLE: u64 = 600;

/// What the VM launch needs: the NIC posture, the broker port the guest uses as its proxy, and
/// the DNS server for the guest's resolver.
#[derive(Clone, Debug)]
pub(crate) struct Attachment {
    pub policy: NetworkPolicy,
    pub proxy: Option<u16>,
    pub dns: Option<Ipv4Addr>,
    pub policy_dns: bool,
    pub transparent: bool,
    pub trust_pem: String,
    pub native_expiry: Option<time::OffsetDateTime>,
    pub worker_pid: Arc<OnceLock<u32>>,
    /// Guest variables, such as the capability URLs of a `services` policy.
    pub env: BTreeMap<String, String>,
}

impl Attachment {
    /// A template capture attaches its NIC under the complete deny-all policy.
    pub fn capture() -> Self {
        Self {
            policy: NetworkPolicy::new(Access::Deny),
            proxy: None,
            dns: None,
            policy_dns: false,
            transparent: false,
            trust_pem: String::new(),
            native_expiry: None,
            worker_pid: Arc::default(),
            env: BTreeMap::new(),
        }
    }
}

/// The outcome of [`Host::network_live`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveApply {
    /// The running sandbox enforces the policy now.
    Applied,
    /// The sandbox is stopped; its next start uses its persisted policy.
    NotRunning,
    /// The change needs another backend or NIC posture; restart the sandbox to apply it.
    RestartRequired,
}

#[derive(Serialize, Deserialize)]
struct GatewayState {
    broker: bool,
}

#[derive(Serialize, Deserialize)]
struct Ack {
    digest: String,
    error: Option<String>,
    revoked: usize,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("missing directory")?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(bytes)?;
    // A reader can hold the target open for a moment; Windows then refuses the replacement.
    for attempt in 0.. {
        match file.persist(path) {
            Ok(_) => return Ok(()),
            Err(e) if attempt < 20 => {
                file = e.file;
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e.error.into()),
        }
    }
    unreachable!()
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

struct Live {
    request: Request,
    protocol: BrokerProtocol,
    rule: String,
    address: IpAddr,
    streams: Vec<TcpStream>,
    started: Instant,
    /// The credential the connection's rule adds to its requests.
    credential: Option<String>,
}

struct Table {
    rules: Arc<Rules>,
    generation: u64,
    next: u64,
    active: HashMap<u64, Live>,
}

struct Shared {
    table: Mutex<Table>,
    sink: Sink,
    stopping: AtomicBool,
    connections: AtomicUsize,
    services: Option<Services>,
    credentials: Book,
    hybrid: Option<Hybrid>,
    authority: Option<Authority>,
    host: Option<Host>,
    budgets: Mutex<HashMap<usize, Budget>>,
    worker_pid: Arc<OnceLock<u32>>,
}

#[derive(Default)]
struct Budget {
    requests: u64,
    uploaded: u64,
    transferred: u64,
    minute: Option<Instant>,
    second: Option<Instant>,
}

impl Budget {
    fn request(&mut self, limits: &Limits) -> Result<()> {
        if self.minute.is_none_or(|t| t.elapsed().as_secs() >= 60) {
            self.minute = Some(Instant::now());
            self.requests = 0;
        }
        ensure!(
            limits
                .requests_per_minute
                .is_none_or(|max| self.requests < max),
            "request limit reached"
        );
        self.requests += 1;
        Ok(())
    }
    fn bytes(&mut self, limits: &Limits, bytes: u64, upload: bool) -> io::Result<()> {
        if self.second.is_none_or(|t| t.elapsed().as_secs() >= 1) {
            self.second = Some(Instant::now());
            self.transferred = 0;
        }
        if limits
            .bytes_per_second
            .is_some_and(|max| bytes > max.saturating_sub(self.transferred))
            || (upload
                && limits
                    .upload_bytes
                    .is_some_and(|max| bytes > max.saturating_sub(self.uploaded)))
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "rule byte quota reached",
            ));
        }
        self.transferred += bytes;
        if upload {
            self.uploaded += bytes;
        }
        Ok(())
    }
}

/// An established connection stays only while the current rules still permit it in the same
/// form. A TLS-checked stream may continue as raw TCP, never the reverse.
fn permitted(rules: &Rules, verdict: &Verdict, original: BrokerProtocol, address: IpAddr) -> bool {
    verdict.allow
        && rules.admits(verdict, address).is_ok()
        && (verdict.protocol == original
            || (original == BrokerProtocol::Https && verdict.protocol == BrokerProtocol::Tcp))
}

fn event(
    action: EventAction,
    request: &Request,
    protocol: BrokerProtocol,
    rule: &str,
) -> NetworkEvent {
    let mut e = NetworkEvent::new(action);
    e.protocol = Some(protocol);
    e.host = Some(request.host.clone());
    e.port = Some(request.port);
    if let Kind::Http { method, path } = &request.kind {
        e.method = Some(method.clone());
        e.path = path.clone();
    }
    e.rule = Some(rule.to_owned());
    e
}

impl Shared {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn snapshot(&self) -> (Arc<Rules>, u64) {
        let table = self.table();
        (table.rules.clone(), table.generation)
    }

    fn record(&self, rules: &Rules, event: NetworkEvent) {
        let keep = match event.action {
            EventAction::Allow | EventAction::Close => rules.logging.allowed,
            EventAction::Deny => rules.logging.denied,
            _ => true,
        };
        if keep {
            self.sink.record(&event);
        }
    }

    fn register(
        &self,
        generation: u64,
        request: &Request,
        verdict: &Verdict,
        address: IpAddr,
        streams: Vec<TcpStream>,
    ) -> Result<u64> {
        let mut table = self.table();
        ensure!(!self.stopping.load(Ordering::Acquire), "gateway stopping");
        if table.generation != generation || table.rules.hybrid {
            let current = table.rules.decide(request);
            let local = table
                .rules
                .rule(&current)
                .is_some_and(|r| hybrid::local_target(r, request));
            ensure!(
                (local && current.allow && address.is_loopback())
                    || permitted(&table.rules, &current, verdict.protocol, address),
                "the policy changed while connecting"
            );
        }
        let id = table.next;
        table.next += 1;
        table.active.insert(
            id,
            Live {
                request: request.clone(),
                protocol: verdict.protocol,
                rule: verdict.rule.clone(),
                address,
                streams,
                started: Instant::now(),
                credential: None,
            },
        );
        Ok(id)
    }

    /// Record which credential a connection's requests carry, so that its closing event names it.
    fn note_credential(&self, id: u64, credential: &str) {
        if let Some(live) = self.table().active.get_mut(&id) {
            live.credential = Some(credential.to_owned());
        }
    }

    fn finish(&self, id: u64, result: Result<(u64, u64)>) -> Result<()> {
        let live = self.table().active.remove(&id);
        if let Some(live) = live {
            let action = match &result {
                Ok(_) => EventAction::Close,
                Err(e)
                    if e.downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() != ErrorKind::PermissionDenied) =>
                {
                    EventAction::Error
                }
                Err(_) => EventAction::Deny,
            };
            let mut e = event(action, &live.request, live.protocol, &live.rule);
            e.address = Some(live.address);
            e.credential = live.credential;
            e.duration_ms = live.started.elapsed().as_millis() as u64;
            if live.protocol == BrokerProtocol::Https {
                e.sni = Some(live.request.host);
            }
            match &result {
                Ok((up, down)) => {
                    e.bytes_out = *up;
                    e.bytes_in = *down;
                }
                Err(err) => e.reason = Some(err.to_string()),
            }
            self.record(&self.snapshot().0, e);
        }
        result.map(drop)
    }

    fn expire(&self) {
        let mut table = self.table();
        let rules = table.rules.clone();
        table.active.retain(|_, live| {
            let verdict = rules.decide(&live.request);
            if verdict.allow {
                return true;
            }
            for stream in &live.streams {
                let _ = stream.shutdown(Shutdown::Both);
            }
            self.record(
                &rules,
                event(
                    EventAction::Revoke,
                    &live.request,
                    live.protocol,
                    &live.rule,
                )
                .reason("grant expired"),
            );
            false
        });
    }

    fn apply(&self, rules: Rules, mode: &str) -> usize {
        let rules = Arc::new(rules);
        let mut table = self.table();
        table.rules = rules.clone();
        table.generation += 1;
        let revoked: Vec<u64> = table
            .active
            .iter()
            .filter(|(_, live)| {
                let verdict = rules.decide(&live.request);
                !permitted(&rules, &verdict, live.protocol, live.address)
            })
            .map(|(id, _)| *id)
            .collect();
        let mut events = Vec::new();
        for id in &revoked {
            if let Some(live) = table.active.remove(id) {
                for stream in &live.streams {
                    let _ = stream.shutdown(Shutdown::Both);
                }
                let mut e = event(
                    EventAction::Revoke,
                    &live.request,
                    live.protocol,
                    &live.rule,
                );
                e.address = Some(live.address);
                events.push(e.reason("no longer permitted by the applied policy"));
            }
        }
        drop(table);
        for e in events {
            self.record(&rules, e);
        }
        self.record(
            &rules,
            NetworkEvent::new(EventAction::Apply).reason(format!(
                "{mode} policy applied by the broker; {} connection(s) revoked",
                revoked.len()
            )),
        );
        revoked.len()
    }

    fn close_all(&self) {
        for (_, live) in self.table().active.drain() {
            for stream in &live.streams {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

fn timeout(stream: &TcpStream, seconds: u64) -> io::Result<()> {
    let t = Some(Duration::from_secs(seconds));
    stream.set_read_timeout(t)?;
    stream.set_write_timeout(t)
}

fn send(stream: &TcpStream, bytes: &[u8]) -> io::Result<()> {
    let mut stream = stream;
    stream.write_all(bytes)
}

fn reply(stream: &TcpStream, status: &str) {
    let _ = send(
        stream,
        format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").as_bytes(),
    );
}

// A proxy may use a different route from the broker. Checking just the local end
// of the connected socket would miss the host's other interface addresses.
#[cfg(windows)]
pub(super) fn reject_host_addresses(addresses: &[SocketAddr]) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::ERROR_INSUFFICIENT_BUFFER,
        NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRROW_XP},
    };
    let mut data = vec![0u32; 256];
    for _ in 0..3 {
        let mut size = (data.len() * size_of::<u32>()) as u32;
        // The table is a DWORD count followed by DWORD-aligned IPv4 rows.
        let result = unsafe { GetIpAddrTable(data.as_mut_ptr().cast(), &mut size, 0) };
        if result == ERROR_INSUFFICIENT_BUFFER && size <= 16 * 1024 * 1024 {
            data.resize((size as usize).div_ceil(size_of::<u32>()), 0);
            continue;
        }
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result as i32).into());
        }
        const WORDS: usize = size_of::<MIB_IPADDRROW_XP>() / size_of::<u32>();
        let count = data[0] as usize;
        let rows = data[1..].as_chunks::<WORDS>().0;
        ensure!(count <= rows.len(), "invalid Windows address table");
        for row in &rows[..count] {
            let local = Ipv4Addr::from(row[0].to_ne_bytes());
            ensure!(
                !addresses.iter().any(|addr| addr.ip() == local),
                "host destination denied"
            );
        }
        return Ok(());
    }
    bail!("cannot confirm Windows host addresses")
}

/// Resolves once, without the Windows search suffix, and pins the vetted IPv4 addresses.
fn resolve(rules: &Rules, verdict: &Verdict, request: &Request) -> Result<Vec<SocketAddr>, String> {
    let absolute = format!("{}.", request.host);
    let addresses: Vec<SocketAddr> = (absolute.as_str(), request.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve: {e}"))?
        .filter(SocketAddr::is_ipv4)
        .collect();
    if addresses.is_empty() {
        return Err("no IPv4 address".into());
    }
    for a in &addresses {
        rules
            .admits(verdict, a.ip())
            .map_err(|reason| format!("{reason} {}", a.ip()))?;
    }
    #[cfg(windows)]
    if rules.hybrid {
        reject_host_addresses(&addresses).map_err(|e| e.to_string())?;
    }
    Ok(addresses)
}

fn dial(addresses: &[SocketAddr]) -> Result<(TcpStream, IpAddr)> {
    let mut last = None;
    for address in addresses {
        match TcpStream::connect_timeout(address, Duration::from_secs(HANDSHAKE)) {
            Ok(stream) => {
                ensure!(
                    stream.local_addr()?.ip() != stream.peer_addr()?.ip(),
                    "host destination denied"
                );
                return Ok((stream, address.ip()));
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(|| anyhow!("no address"), Into::into))
}

/// rustls validates the complete ClientHello and exposes the outer SNI, but not the
/// ECH extension. Reject it (including GREASE) before forwarding a hybrid tunnel.
fn reject_ech(mut records: &[u8]) -> Result<()> {
    fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        let (value, rest) = input.split_at_checked(n).context("truncated ClientHello")?;
        *input = rest;
        Ok(value)
    }
    fn vector<'a>(input: &mut &'a [u8], width: usize) -> Result<&'a [u8]> {
        let n = take(input, width)?
            .iter()
            .fold(0usize, |v, b| v * 256 + usize::from(*b));
        take(input, n)
    }
    let mut handshake = Vec::new();
    loop {
        ensure!(take(&mut records, 3)?[0] == 22, "expected handshake record");
        handshake.extend_from_slice(vector(&mut records, 2)?);
        if handshake.len() >= 4 {
            let size = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if handshake.len() >= size + 4 {
                handshake.truncate(size + 4);
                break;
            }
        }
    }
    let mut body = handshake.as_slice();
    take(&mut body, 4 + 2 + 32)?;
    vector(&mut body, 1)?; // session ID
    vector(&mut body, 2)?; // cipher suites
    vector(&mut body, 1)?; // compression methods
    let mut extensions = vector(&mut body, 2)?;
    while !extensions.is_empty() {
        ensure!(
            take(&mut extensions, 2)? != [0xfe, 0x0d],
            "encrypted ClientHello not permitted"
        );
        vector(&mut extensions, 2)?;
    }
    Ok(())
}

/// A CONNECT authority alone would permit a different TLS site on the same address.
fn client_hello(client: &mut BufReader<TcpStream>, host: &str, hybrid: bool) -> Result<Vec<u8>> {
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
                    .is_some_and(|s| s.eq_ignore_ascii_case(host)),
                "TLS name differs from CONNECT"
            );
            if hybrid {
                reject_ech(&hello)?;
            }
            return Ok(hello);
        }
    }
}

struct Meter<'a> {
    shared: &'a Shared,
    rule: Option<(usize, &'a Limits)>,
}

impl Meter<'_> {
    fn charge(&self, bytes: usize, upload: bool) -> io::Result<()> {
        if let Some((i, limits)) = self.rule {
            self.shared
                .budgets
                .lock()
                .map_err(|_| io::Error::other("quota state unavailable"))?
                .entry(i)
                .or_default()
                .bytes(limits, bytes as u64, upload)?;
        }
        Ok(())
    }
    fn copy(&self, mut source: impl Read, mut target: &TcpStream, upload: bool) -> io::Result<u64> {
        let mut total = 0;
        let mut buffer = [0; 16384];
        loop {
            let n = source.read(&mut buffer)?;
            if n == 0 {
                return Ok(total);
            }
            self.charge(n, upload)?;
            target.write_all(&buffer[..n])?;
            total += n as u64;
        }
    }
}

fn relay(
    client: BufReader<TcpStream>,
    remote: TcpStream,
    idle: u64,
    meter: &Meter<'_>,
) -> Result<(u64, u64)> {
    timeout(&remote, idle)?;
    timeout(client.get_ref(), idle)?;
    let downstream = client.get_ref().try_clone()?;
    let upstream = remote.try_clone()?;
    thread::scope(|s| -> Result<(u64, u64)> {
        let copy = s.spawn(move || {
            let result = meter.copy(client, &upstream, true);
            let _ = upstream.shutdown(if result.is_err() {
                Shutdown::Both
            } else {
                Shutdown::Write
            });
            result
        });
        let result = meter.copy(remote, &downstream, false);
        let _ = downstream.shutdown(Shutdown::Both);
        let up = copy.join().map_err(|_| anyhow!("proxy thread failed"))??;
        Ok((up, result?))
    })
}

struct Ctx<'a> {
    shared: &'a Shared,
    rules: Arc<Rules>,
    generation: u64,
}

impl Ctx<'_> {
    fn dns(&self, client: &TcpStream, name: &str) -> Result<()> {
        let host = name.to_ascii_lowercase();
        let mut e = NetworkEvent::new(EventAction::Dns);
        if super::domain(&host) {
            e.host = Some(host.clone());
        }
        let result = (|| {
            ensure!(e.host.is_some(), "invalid DNS name");
            ensure!(
                !host.ends_with(".cdsbx.internal")
                    || self.shared.hybrid.as_ref().is_some_and(|h| h.transparent),
                "local aliases require transparent DNS or explicit CONNECT"
            );
            let (request, verdict) = self
                .rules
                .dns_request(&host)
                .context("no matching DNS grant")?;
            e.rule = Some(verdict.rule.clone());
            let addresses = self.addresses(&request, &verdict)?;
            e.resolved = addresses.iter().map(SocketAddr::ip).collect();
            Ok::<_, anyhow::Error>(
                e.resolved
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        })();
        match result {
            Ok(body) => {
                self.shared.record(&self.rules, e.reason("allowed"));
                send(
                    client,
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )?;
            }
            Err(reason) => self.deny(
                client,
                "403 Forbidden",
                e.reason(format!("NXDOMAIN: {reason}")),
            ),
        }
        Ok(())
    }

    fn addresses(&self, request: &Request, verdict: &Verdict) -> Result<Vec<SocketAddr>> {
        if self
            .rules
            .rule(verdict)
            .is_some_and(|r| hybrid::local_target(r, request))
        {
            ensure!(
                !self
                    .rules
                    .denied_tcp(Ipv4Addr::LOCALHOST.into(), request.port),
                "local target denied"
            );
            return Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, request.port))]);
        }
        resolve(&self.rules, verdict, request).map_err(anyhow::Error::msg)
    }

    fn dial(
        &self,
        request: &Request,
        verdict: &Verdict,
        addresses: &[SocketAddr],
    ) -> Result<(TcpStream, IpAddr)> {
        if let Some(rule) = self
            .rules
            .rule(verdict)
            .filter(|r| hybrid::local_target(r, request))
        {
            let stream = if rule.host {
                TcpStream::connect_timeout(&addresses[0], Duration::from_secs(HANDSHAKE))?
            } else {
                let name = request
                    .host
                    .strip_suffix(".peer.cdsbx.internal")
                    .context("invalid peer")?;
                crate::ports::connect_peer(
                    self.shared.host.as_ref().context("missing peer store")?,
                    name,
                    request.port,
                )?
            };
            return Ok((stream, Ipv4Addr::LOCALHOST.into()));
        }
        if let Some(h) = self
            .shared
            .hybrid
            .as_ref()
            .filter(|h| h.upstream != "direct")
        {
            return upstream::connect(
                &h.upstream,
                h.auth.as_deref(),
                &request.host,
                request.port,
                verdict.protocol == BrokerProtocol::Https,
                addresses,
            );
        }
        dial(addresses)
    }

    fn meter(&self, v: &Verdict) -> Result<Meter<'_>> {
        let rule = v
            .index
            .zip(self.rules.rule(v).and_then(|r| r.limits.as_ref()));
        if let Some((i, limits)) = rule {
            self.shared
                .budgets
                .lock()
                .map_err(|_| anyhow!("quota state unavailable"))?
                .entry(i)
                .or_default()
                .request(limits)?;
        }
        Ok(Meter {
            shared: self.shared,
            rule,
        })
    }

    fn deny(&self, client: &TcpStream, status: &str, e: NetworkEvent) {
        reply(client, status);
        self.shared.record(&self.rules, e);
    }

    fn malformed(&self, client: &TcpStream, e: &anyhow::Error) {
        self.deny(
            client,
            "400 Bad Request",
            NetworkEvent::new(EventAction::Deny).reason(format!("malformed request: {e:#}")),
        );
    }

    fn register(
        &self,
        request: &Request,
        verdict: &Verdict,
        address: IpAddr,
        addresses: &[SocketAddr],
        streams: [&TcpStream; 2],
    ) -> Result<u64> {
        let streams = streams
            .iter()
            .map(|s| s.try_clone())
            .collect::<io::Result<Vec<_>>>()?;
        match self
            .shared
            .register(self.generation, request, verdict, address, streams)
        {
            Ok(id) => {
                let mut e = event(
                    if verdict.would_deny {
                        EventAction::WouldDeny
                    } else {
                        EventAction::Allow
                    },
                    request,
                    verdict.protocol,
                    &verdict.rule,
                );
                e.address = Some(address);
                e.resolved = addresses.iter().map(SocketAddr::ip).collect();
                if verdict.protocol == BrokerProtocol::Https {
                    e.sni = Some(request.host.clone());
                }
                self.shared.record(&self.rules, e);
                Ok(id)
            }
            Err(err) => {
                let e = event(EventAction::Deny, request, verdict.protocol, &verdict.rule);
                self.shared.record(&self.rules, e.reason(&err));
                Err(err)
            }
        }
    }

    fn connect(&self, mut reader: BufReader<TcpStream>, head: http::Head) -> Result<()> {
        let transparent = head.method == "CDSBX-STREAM";
        let parsed = http::authority(&head.target, None).and_then(|authority| {
            head.check_host(&head.target)?;
            Ok(authority)
        });
        let (host, port) = match parsed {
            Ok(authority) => authority,
            Err(e) => {
                self.malformed(reader.get_ref(), &e);
                return Ok(());
            }
        };
        let request = Request {
            kind: Kind::Connect,
            host,
            port,
        };
        let verdict = self.rules.decide(&request);
        if transparent && !verdict.allow {
            // An origin request must agree with the authority selected by policy DNS.
            let raw = http::read_head(&mut reader, http::MAX_HEAD)?;
            let mut origin = http::parse_request(&raw)?;
            ensure!(
                origin.target.starts_with('/') && !origin.target.starts_with("//"),
                "expected origin-form path"
            );
            let authority = if port == 80 {
                request.host.clone()
            } else {
                head.target
            };
            ensure!(
                origin
                    .headers
                    .iter()
                    .filter(|(key, _)| key.eq_ignore_ascii_case("host"))
                    .count()
                    == 1,
                "one HTTP Host is required"
            );
            origin.check_host(&authority)?;
            origin.target = format!("http://{authority}{}", origin.target);
            return self.forward(reader, origin);
        }
        let refusal = |reason: &dyn std::fmt::Display| {
            event(EventAction::Deny, &request, verdict.protocol, &verdict.rule).reason(reason)
        };
        if !verdict.allow {
            self.deny(reader.get_ref(), "403 Forbidden", refusal(&verdict.reason));
            return Ok(());
        }
        let meter = match self.meter(&verdict) {
            Ok(meter) => meter,
            Err(e) => {
                self.deny(reader.get_ref(), "429 Too Many Requests", refusal(&e));
                return Ok(());
            }
        };
        let addresses = match self.addresses(&request, &verdict) {
            Ok(addresses) => addresses,
            Err(reason) => {
                self.deny(reader.get_ref(), "403 Forbidden", refusal(&reason));
                return Ok(());
            }
        };
        match verdict.protocol {
            BrokerProtocol::Https => {
                if !transparent {
                    send(
                        reader.get_ref(),
                        b"HTTP/1.1 200 Connection Established\r\n\r\n",
                    )?;
                }
                let hello = match client_hello(&mut reader, &request.host, self.rules.hybrid) {
                    Ok(hello) => hello,
                    Err(e) => {
                        self.shared.record(&self.rules, refusal(&format!("{e:#}")));
                        return Ok(());
                    }
                };
                let (remote, address) = match self.dial(&request, &verdict, &addresses) {
                    Ok(dialed) => dialed,
                    Err(e) => {
                        self.shared.record(&self.rules, refusal(&format!("{e:#}")));
                        return Ok(());
                    }
                };
                let id = self.register(
                    &request,
                    &verdict,
                    address,
                    &addresses,
                    [reader.get_ref(), &remote],
                )?;
                let result = (|| {
                    if let Some(rule) = self.rules.rule(&verdict).filter(|r| r.inspection.is_some())
                    {
                        if let Some(inject) = rule.inspection.as_ref().and_then(|i| i.inject.as_ref()) {
                            self.shared.note_credential(id, &inject.credential);
                        }
                        return self
                            .shared
                            .authority
                            .as_ref()
                            .context("missing inspection authority")?
                            .serve(
                                rule,
                                (&request.host, port),
                                &hello,
                                reader,
                                remote,
                                &|n, up| meter.charge(n, up),
                                &self.shared.credentials,
                            );
                    }
                    meter.charge(hello.len(), true)?;
                    send(&remote, &hello)?;
                    let (up, down) = relay(reader, remote, IDLE, &meter)?;
                    Ok((up + hello.len() as u64, down))
                })();
                self.shared.finish(id, result)
            }
            BrokerProtocol::Tcp => {
                let (remote, address) = match self.dial(&request, &verdict, &addresses) {
                    Ok(dialed) => dialed,
                    Err(e) => {
                        self.deny(
                            reader.get_ref(),
                            "502 Bad Gateway",
                            refusal(&format!("{e:#}")),
                        );
                        return Ok(());
                    }
                };
                let id = self.register(
                    &request,
                    &verdict,
                    address,
                    &addresses,
                    [reader.get_ref(), &remote],
                )?;
                let result = (|| {
                    if !transparent {
                        send(
                            reader.get_ref(),
                            b"HTTP/1.1 200 Connection Established\r\n\r\n",
                        )?;
                    }
                    relay(reader, remote, TCP_IDLE, &meter)
                })();
                self.shared.finish(id, result)
            }
            BrokerProtocol::Http => bail!("CONNECT cannot be plain HTTP"),
        }
    }

    fn forward(&self, mut reader: BufReader<TcpStream>, head: http::Head) -> Result<()> {
        let target = match http::absolute(&head.target).and_then(|t| {
            check_method(&head.method)?;
            Ok(t)
        }) {
            Ok(target) => target,
            Err(e) => {
                self.malformed(reader.get_ref(), &e);
                return Ok(());
            }
        };
        let path = http::canonical_path(&target.path);
        let shown = path
            .clone()
            .unwrap_or_else(|| target.path.split('?').next().unwrap_or("/").to_owned());
        let request = Request {
            kind: Kind::Http {
                method: head.method.clone(),
                path,
            },
            host: target.host.clone(),
            port: target.port,
        };
        let verdict = self.rules.decide(&request);
        let refusal = |reason: &dyn std::fmt::Display| {
            let mut e = event(EventAction::Deny, &request, verdict.protocol, &verdict.rule);
            e.path = Some(shown.clone());
            e.reason(reason)
        };
        if !verdict.allow {
            let reason = if matches!(&request.kind, Kind::Http { path: None, .. }) {
                "path is ambiguous or not permitted"
            } else {
                verdict.reason
            };
            self.deny(reader.get_ref(), "403 Forbidden", refusal(&reason));
            return Ok(());
        }
        let framed = http::body(&head).and_then(|b| Ok((b, http::origin_request(&head, &target)?)));
        let (body, outgoing) = match framed {
            Ok(framed) => framed,
            Err(e) => {
                self.deny(
                    reader.get_ref(),
                    "400 Bad Request",
                    refusal(&format!("{e:#}")),
                );
                return Ok(());
            }
        };
        let meter = match self.meter(&verdict) {
            Ok(meter) => meter,
            Err(e) => {
                self.deny(reader.get_ref(), "429 Too Many Requests", refusal(&e));
                return Ok(());
            }
        };
        let addresses = match self.addresses(&request, &verdict) {
            Ok(addresses) => addresses,
            Err(reason) => {
                self.deny(reader.get_ref(), "403 Forbidden", refusal(&reason));
                return Ok(());
            }
        };
        let (remote, address) = match self.dial(&request, &verdict, &addresses) {
            Ok(dialed) => dialed,
            Err(e) => {
                self.deny(
                    reader.get_ref(),
                    "502 Bad Gateway",
                    refusal(&format!("{e:#}")),
                );
                return Ok(());
            }
        };
        let id = self.register(
            &request,
            &verdict,
            address,
            &addresses,
            [reader.get_ref(), &remote],
        )?;
        let result = (|| -> Result<(u64, u64)> {
            timeout(&remote, IDLE)?;
            timeout(reader.get_ref(), IDLE)?;
            let mut upstream = Counted {
                stream: &remote,
                written: 0,
                meter: &meter,
            };
            upstream.write_all(&outgoing)?;
            http::copy_body(&body, &mut reader, &mut upstream)?;
            let mut response = BufReader::new(remote.try_clone()?);
            let head = match http::response_head(&mut response) {
                Ok(head) => head,
                Err(e) => {
                    reply(reader.get_ref(), "502 Bad Gateway");
                    return Err(e);
                }
            };
            let client = reader.get_ref();
            meter.charge(head.len(), false)?;
            send(client, &head)?;
            let down = meter.copy(response, client, false)?;
            Ok((upstream.written, down + head.len() as u64))
        })();
        let _ = remote.shutdown(Shutdown::Both);
        let _ = reader.get_ref().shutdown(Shutdown::Both);
        self.shared.finish(id, result)
    }
}

struct Counted<'a> {
    stream: &'a TcpStream,
    written: u64,
    meter: &'a Meter<'a>,
}

impl Write for Counted<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = b.len();
        self.meter.charge(n, true)?;
        self.stream.write_all(b)?;
        self.written += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A `services` policy has no tunnel: only its operations, performed by the host.
fn serve_service(shared: &Shared, services: &Services, reader: BufReader<TcpStream>, raw: &[u8]) {
    let Ok(client) = reader.get_ref().try_clone() else {
        return;
    };
    let started = Instant::now();
    let mut seen = Seen::default();
    let result = services.serve(reader, raw, &shared.credentials, &mut seen);
    let mut event = match &result {
        Ok(()) => NetworkEvent::new(EventAction::Allow),
        Err(e) => {
            reply(&client, status_of(e));
            NetworkEvent::new(EventAction::Deny).reason(format!("call: {e:#}"))
        }
    };
    if let (Ok(()), Some(status)) = (&result, seen.status) {
        event = event.reason(format!("status {status}"));
    }
    event.protocol = Some(BrokerProtocol::Https);
    event.port = seen.host.as_ref().map(|_| 443);
    event.host = seen.host;
    event.method = seen.method;
    event.path = seen.path;
    event.rule = Some(seen.service.map_or_else(|| "call".into(), |name| format!("call {name}")));
    event.credential = seen.credential;
    event.bytes_in = seen.bytes;
    event.duration_ms = started.elapsed().as_millis() as u64;
    let _ = client.shutdown(Shutdown::Both);
    shared.sink.record(&event);
}

// The broker may exercise host credentials. A loopback address alone does not
// distinguish this VM's OpenVMM worker from other Windows users or VMs.
#[cfg(windows)]
fn check_owner(client: &TcpStream, worker: &OnceLock<u32>) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::ERROR_INSUFFICIENT_BUFFER,
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_CONNECTIONS,
        },
        Networking::WinSock::AF_INET,
    };
    let pid = *worker.get().context("VM worker not assigned")?;
    let local = client.local_addr()?;
    let peer = client.peer_addr()?;
    let mut data = vec![0u32; 4096];
    for _ in 0..3 {
        let mut size = (data.len() * size_of::<u32>()) as u32;
        // MIB_TCPTABLE_OWNER_PID is a DWORD count followed by DWORD-aligned rows.
        let status = unsafe {
            GetExtendedTcpTable(
                data.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER && size <= 16 * 1024 * 1024 {
            data.resize((size as usize).div_ceil(size_of::<u32>()), 0);
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32).into());
        }
        let count = data[0] as usize;
        ensure!(count <= (data.len() - 1) / 6, "invalid TCP owner table");
        for [state, src, sport, dst, dport, owner] in
            data[1..].as_chunks::<6>().0.iter().take(count)
        {
            if *owner == pid
                && *state == MIB_TCP_STATE_ESTAB as u32
                && peer.ip() == Ipv4Addr::from(src.to_ne_bytes())
                && local.ip() == Ipv4Addr::from(dst.to_ne_bytes())
                && peer.port() == u16::from_be(*sport as u16)
                && local.port() == u16::from_be(*dport as u16)
            {
                return Ok(());
            }
        }
        bail!("not this sandbox's VM worker");
    }
    bail!("cannot confirm TCP owner")
}

#[cfg(not(windows))]
fn check_owner(_: &TcpStream, _: &OnceLock<u32>) -> Result<()> {
    bail!("hybrid brokers require Windows TCP socket attribution")
}

fn serve(shared: &Shared, client: TcpStream) -> Result<()> {
    timeout(&client, HANDSHAKE)?;
    if shared.hybrid.is_some() {
        if let Err(e) = check_owner(&client, &shared.worker_pid) {
            shared.sink.record(
                &NetworkEvent::new(EventAction::Deny)
                    .reason(format!("broker client rejected: {e}")),
            );
            return Err(e);
        }
    }
    let mut reader = BufReader::new(client);
    let raw = http::read_head(&mut reader, http::MAX_HEAD)?;
    if let Some(services) = &shared.services {
        serve_service(shared, services, reader, &raw);
        return Ok(());
    }
    let (rules, generation) = shared.snapshot();
    let ctx = Ctx {
        shared,
        rules,
        generation,
    };
    match http::parse_request(&raw) {
        Ok(head)
            if head.method == "CDSBX-DNS"
                && shared
                    .hybrid
                    .as_ref()
                    .is_some_and(|h| h.dns == HybridDns::Policy) =>
        {
            ctx.dns(reader.get_ref(), &head.target)
        }
        Ok(head)
            if head.method == "CDSBX-STREAM"
                && shared.hybrid.as_ref().is_some_and(|h| h.transparent) =>
        {
            ctx.connect(reader, head)
        }
        Ok(head) if head.method == "CONNECT" => ctx.connect(reader, head),
        Ok(head) => ctx.forward(reader, head),
        Err(e) => {
            ctx.malformed(reader.get_ref(), &e);
            Ok(())
        }
    }
}

fn accept(shared: Arc<Shared>, socket: TcpListener) {
    for connection in socket.incoming() {
        if shared.stopping.load(Ordering::Acquire) {
            break;
        }
        match connection {
            Ok(client) => {
                if shared.connections.fetch_add(1, Ordering::AcqRel) >= MAX_CONNECTIONS {
                    shared.connections.fetch_sub(1, Ordering::AcqRel);
                    shared.sink.record(
                        &NetworkEvent::new(EventAction::Error).reason("connection limit reached"),
                    );
                    continue;
                }
                let worker = shared.clone();
                let spawned = thread::Builder::new()
                    .name("cdsbx-proxy".into())
                    .spawn(move || {
                        let _ = serve(&worker, client);
                        worker.connections.fetch_sub(1, Ordering::AcqRel);
                    });
                if spawned.is_err() {
                    shared.connections.fetch_sub(1, Ordering::AcqRel);
                }
            }
            Err(e) => shared
                .sink
                .record(&NetworkEvent::new(EventAction::Error).reason(format!("accept: {e}"))),
        }
    }
}

fn live_rules(bytes: &[u8]) -> Result<(Rules, &'static str)> {
    ensure!(bytes.len() <= 1 << 20, "policy too large");
    let policy: Policy = serde_json::from_slice(bytes)?;
    policy.validate_effective()?;
    ensure!(
        policy.live_broker() || !policy.online(),
        "native policy requires a restart"
    );
    let rules = Rules::compile(&policy)
        .context("a firewall policy needs a restart; it cannot replace a running broker")?;
    Ok((rules, policy.mode()))
}

fn watch(shared: Arc<Shared>, dir: PathBuf) {
    let mut last: Option<String> = None;
    while !shared.stopping.load(Ordering::Acquire) {
        thread::park_timeout(Duration::from_millis(200));
        let Ok(bytes) = fs::read(dir.join(LIVE)) else {
            continue;
        };
        let digest = digest(&bytes);
        if last.as_ref() == Some(&digest) {
            continue;
        }
        last = Some(digest.clone());
        let ack = match live_rules(&bytes) {
            Ok((rules, mode)) => Ack {
                digest,
                error: None,
                revoked: shared.apply(rules, mode),
            },
            Err(e) => {
                shared.sink.record(
                    &NetworkEvent::new(EventAction::Error)
                        .reason(format!("live policy refused: {e:#}")),
                );
                Ack {
                    digest,
                    error: Some(format!("{e:#}")),
                    revoked: 0,
                }
            }
        };
        let written = serde_json::to_vec(&ack)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| write_atomic(&dir.join(ACK), &bytes));
        if let Err(e) = written {
            shared.sink.record(
                &NetworkEvent::new(EventAction::Error)
                    .reason(format!("cannot acknowledge live policy: {e:#}")),
            );
        }
    }
}

/// Holds `network.lock` for the gateway's lifetime, which is how other processes find it.
fn claim(dir: &Path, broker: bool) -> Result<File> {
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(LOCK))?;
    file.try_lock()
        .map_err(|_| anyhow!("another network gateway is active for this sandbox"))?;
    remove(&dir.join(LIVE))?;
    remove(&dir.join(ACK))?;
    write_atomic(
        &dir.join(STATE),
        &serde_json::to_vec(&GatewayState { broker })?,
    )?;
    Ok(file)
}

fn running_gateway(dir: &Path) -> Result<Option<GatewayState>> {
    let lock = match File::options().read(true).write(true).open(dir.join(LOCK)) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    match lock.try_lock() {
        Ok(()) => Ok(None),
        Err(TryLockError::WouldBlock) => {
            Ok(Some(serde_json::from_slice(&fs::read(dir.join(STATE))?)?))
        }
        Err(TryLockError::Error(e)) => Err(e.into()),
    }
}

pub(crate) struct Gateway {
    attachment: Attachment,
    port: u16,
    shared: Option<Arc<Shared>>,
    listener: Option<JoinHandle<()>>,
    watcher: Option<JoinHandle<()>>,
    dir: Option<PathBuf>,
    _lock: Option<File>,
}

impl Gateway {
    /// A gateway for an ephemeral run: refusals go to stderr and the policy is fixed.
    #[cfg(test)]
    pub fn bind(policy: &Policy) -> Result<Option<Self>> {
        Self::open(policy, None)
    }

    /// With a sandbox directory, events go to its `network.log` and a broker accepts live
    /// policy changes through [`Host::network_live`].
    #[cfg(test)]
    pub fn open(policy: &Policy, dir: Option<&Path>) -> Result<Option<Self>> {
        Self::start(policy, dir, None)
    }

    pub fn for_config(host: &Host, config: &Config, dir: Option<&Path>) -> Result<Option<Self>> {
        Self::start(&config.network, dir, Some((host, config)))
    }

    fn start(
        policy: &Policy,
        dir: Option<&Path>,
        context: Option<(&Host, &Config)>,
    ) -> Result<Option<Self>> {
        policy.validate_effective()?;
        if !policy.online() {
            return Ok(None);
        }
        let hybrid = match policy {
            Policy::Hybrid(h) => Some(h),
            _ => None,
        };
        let lock = dir.map(|d| claim(d, policy.live_broker())).transpose()?;
        let sink = match (dir, hybrid.is_some_and(|h| h.audit_log)) {
            (Some(d), true) => {
                let name = d
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_prefix("vm-"))
                    .context("missing sandbox name")?;
                let (_, config) = context.context("missing audit configuration")?;
                Sink::audited(d, name, config.name(), &crate::plan_id(policy)?)?
            }
            (None, true) => bail!("auditLog requires a named sandbox"),
            (Some(d), false) => Sink::file(d)?,
            (None, false) => Sink::Stderr,
        };
        let mut gateway = Self {
            attachment: Attachment::capture(),
            port: 0,
            shared: None,
            listener: None,
            watcher: None,
            dir: dir.map(Path::to_owned),
            _lock: lock,
        };
        let services = match policy {
            Policy::Services(s) => {
                let mut s = s.clone();
                s.activate()?;
                Some(s)
            }
            _ => None,
        };
        // A service gateway denies every tunnel; only its exact operations pass.
        let compiled = if services.is_some() {
            Rules::compile(&Policy::None)
        } else {
            Rules::compile(policy)
        };
        let Some(rules) = compiled else {
            let Policy::Firewall(firewall) = policy else {
                bail!("unsupported network policy");
            };
            gateway.attachment = Attachment {
                policy: firewall.compile()?,
                proxy: None,
                dns: firewall.dns.then_some(GATEWAY),
                ..Attachment::capture()
            };
            sink.record(&NetworkEvent::new(EventAction::Apply).reason(
                "firewall policy applied natively by OpenVMM; per-connection logging is unavailable",
            ));
            return Ok(Some(gateway));
        };
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = socket.local_addr()?.port();
        ensure!(port != 53, "reserved DNS port");
        let mut attachment = Attachment::capture();
        attachment.proxy = services.is_none().then_some(port);
        let mut authority = None;
        if let Some(h) = hybrid {
            (attachment.policy, attachment.native_expiry) = h.compile(port)?;
            attachment.dns = (h.dns == HybridDns::Open).then_some(GATEWAY);
            attachment.policy_dns = h.dns == HybridDns::Policy;
            attachment.transparent = h.transparent;
            if h.enterprise_roots {
                attachment.trust_pem = upstream::enterprise_roots()?;
            }
            authority = Authority::new(&h.broker.rules)?;
            if let Some(ca) = &authority {
                attachment.trust_pem.push_str(ca.pem());
            }
            ensure!(
                attachment.trust_pem.len() < 180 * 1024,
                "guest trust bundle exceeds 180 KiB"
            );
            let native = attachment.policy.native_egress_rules()?;
            sink.record(&NetworkEvent::new(EventAction::Apply).reason(format!(
                "hybrid native default deny; allow {:?}; {} denies; no native per-connection telemetry",
                native.allow, native.deny.len())));
        } else {
            attachment.policy =
                NetworkPolicy::proxy_only(NetworkProxy::new(port).with_scheme(ProxyScheme::Http));
        }
        if let Some(services) = &services {
            services.variables(port, &mut attachment.env)?;
        }
        let shared = Arc::new(Shared {
            worker_pid: attachment.worker_pid.clone(),
            table: Mutex::new(Table {
                rules: Arc::new(rules),
                generation: 0,
                next: 0,
                active: HashMap::new(),
            }),
            sink,
            stopping: AtomicBool::new(false),
            connections: AtomicUsize::new(0),
            services: services.clone(),
            credentials: Book::new(context.map(|(host, _)| host.root.as_path())),
            hybrid: hybrid.cloned(),
            authority,
            host: context.map(|(host, _)| host.clone()),
            budgets: Mutex::new(HashMap::new()),
        });
        gateway.port = port;
        gateway.shared = Some(shared.clone());
        gateway.attachment = attachment;
        let worker = shared.clone();
        gateway.listener = Some(
            thread::Builder::new()
                .name("cdsbx-gateway".into())
                .spawn(move || accept(worker, socket))?,
        );
        if let Some(dir) = dir.filter(|_| policy.live_broker()) {
            let (worker, dir) = (shared.clone(), dir.to_owned());
            gateway.watcher = Some(
                thread::Builder::new()
                    .name("cdsbx-policy".into())
                    .spawn(move || watch(worker, dir))?,
            );
        } else if hybrid.is_some_and(|h| h.broker.rules.iter().any(|r| r.expires.is_some())) {
            let worker = shared.clone();
            gateway.watcher = Some(thread::Builder::new().name("cdsbx-expiry".into()).spawn(
                move || {
                    while !worker.stopping.load(Ordering::Acquire) {
                        thread::park_timeout(Duration::from_millis(100));
                        worker.expire();
                    }
                },
            )?);
        }
        let (rules, _) = shared.snapshot();
        shared.record(
            &rules,
            NetworkEvent::new(EventAction::Apply)
                .reason(format!("{} policy applied by the broker", policy.mode())),
        );
        Ok(Some(gateway))
    }

    pub fn attachment(&self) -> Attachment {
        self.attachment.clone()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        if let Some(shared) = &self.shared {
            shared.stopping.store(true, Ordering::Release);
            if let Some(listener) = self.listener.take() {
                let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
                let _ = listener.join();
            }
            if let Some(watcher) = self.watcher.take() {
                watcher.thread().unpark();
                let _ = watcher.join();
            }
            shared.close_all();
        }
        if let Some(dir) = &self.dir {
            for name in [STATE, LIVE, ACK] {
                let _ = fs::remove_file(dir.join(name));
            }
        }
    }
}

impl Host {
    /// Pushes `policy` to the broker of the running sandbox `name` without persisting it, so
    /// persist it first. The broker closes connections that the new policy no longer permits.
    /// Broker policies (`allowlist`, `denylist`, `brokered`) and `none`, which denies everything
    /// through the broker, change live; anything that needs another backend or NIC posture
    /// returns [`LiveApply::RestartRequired`] and changes nothing.
    pub fn network_live(&self, name: &str, policy: &Policy) -> Result<LiveApply> {
        policy.validate_effective()?;
        if self.inspect(name)?.state == State::Stopped {
            return Ok(LiveApply::NotRunning);
        }
        let dir = self.resolve(name)?;
        let Some(gateway) = running_gateway(&dir)? else {
            // An offline guest has no NIC to filter.
            return Ok(if policy.online() {
                LiveApply::RestartRequired
            } else {
                LiveApply::Applied
            });
        };
        if !gateway.broker || (policy.online() && !policy.live_broker()) {
            return Ok(LiveApply::RestartRequired);
        }
        let bytes = serde_json::to_vec(policy)?;
        let expected = digest(&bytes);
        write_atomic(&dir.join(LIVE), &bytes)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let ack = fs::read(dir.join(ACK))
                .ok()
                .and_then(|b| serde_json::from_slice::<Ack>(&b).ok());
            if let Some(ack) = ack.filter(|a| a.digest == expected) {
                if let Some(error) = ack.error {
                    bail!("the running broker refused the policy: {error}");
                }
                return Ok(LiveApply::Applied);
            }
            ensure!(
                Instant::now() < deadline,
                "the running broker did not acknowledge the policy"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Broker events of sandbox `name` after `cursor` (start with 0), and the next cursor. Poll
    /// with the returned cursor to follow the log.
    pub fn network_events(&self, name: &str, cursor: u64) -> Result<(Vec<NetworkEvent>, u64)> {
        let dir = self.resolve(name)?;
        ensure!(
            dir.join("state.json").try_exists()?,
            "cannot read sandbox {name}"
        );
        log::read(&dir, cursor)
    }

    /// Like [`Host::network_events`], but a cursor of 0 also returns the rotated log before the
    /// current one, and a log that rotated since `cursor` loses no events.
    pub fn network_history(&self, name: &str, cursor: u64) -> Result<(Vec<NetworkEvent>, u64)> {
        let dir = self.resolve(name)?;
        ensure!(
            dir.join("state.json").try_exists()?,
            "cannot read sandbox {name}"
        );
        log::history(&dir, cursor)
    }

    pub fn network_learn(&self, name: &str) -> Result<serde_yaml::Value> {
        log::learn(&self.resolve(name)?)
    }
    pub fn verify_network_audit(&self, name: &str) -> Result<u64> {
        log::verify(&self.resolve(name)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Action, BrokerRule, Brokered, Logging, Ports};
    use std::io::BufRead;

    fn brokered(rules: Vec<BrokerRule>) -> Policy {
        Policy::Brokered(Brokered {
            default: Action::Deny,
            rules,
            logging: Logging::default(),
        })
    }

    fn proxy(port: u16, request: &str) -> String {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        line
    }

    fn wait_for_proxy_workers(gateway: &Gateway) {
        // Both broker and service workers can send the response before recording the event.
        let shared = gateway.shared.as_ref().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while shared.connections.load(Ordering::Acquire) != 0 {
            assert!(Instant::now() < deadline, "proxy workers did not finish");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    #[cfg(windows)]
    fn windows_interface_check_refuses_a_mixed_local_answer() -> Result<()> {
        let remote = SocketAddr::from(([192, 0, 2, 1], 443));
        reject_host_addresses(&[remote])?;
        assert!(reject_host_addresses(&[remote, (Ipv4Addr::LOCALHOST, 443).into()]).is_err());
        Ok(())
    }

    #[test]
    fn hybrid_quota_is_shared_across_streams_and_directions() -> Result<()> {
        let mut budget = Budget::default();
        let limits = Limits {
            requests_per_minute: Some(1),
            bytes_per_second: Some(10),
            upload_bytes: Some(7),
        };
        budget.request(&limits)?;
        assert!(budget.request(&limits).is_err());
        budget.bytes(&limits, 7, true)?;
        budget.bytes(&limits, 3, false)?;
        assert!(budget.bytes(&limits, 1, false).is_err());
        budget.second = None;
        budget.bytes(&limits, 10, false)?;
        budget.second = None;
        assert!(budget.bytes(&limits, 1, true).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn hybrid_local_broker_rejects_unassigned_or_other_processes() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let _socket = TcpStream::connect(listener.local_addr()?)?;
        let (accepted, _) = listener.accept()?;
        assert!(check_owner(&accepted, &OnceLock::new()).is_err());
        assert!(check_owner(&accepted, &OnceLock::from(0)).is_err());
        check_owner(&accepted, &OnceLock::from(std::process::id()))
    }

    #[test]
    fn reject_encrypted_client_hello_across_record_boundaries() -> Result<()> {
        let mut hello = vec![1, 0, 0, 47];
        hello.extend_from_slice(&[0; 34]);
        hello.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0, 0, 4, 0xfe, 0x0d, 0, 0]);
        let fragment = |hello: &[u8]| {
            let mut wire = Vec::new();
            for part in hello.chunks(5) {
                wire.extend_from_slice(&[22, 3, 3, 0, part.len() as u8]);
                wire.extend_from_slice(part);
            }
            wire
        };
        assert!(reject_ech(&fragment(&hello))
            .unwrap_err()
            .to_string()
            .contains("encrypted ClientHello"));
        let n = hello.len();
        hello[n - 3] = 0x0e;
        let wire = fragment(&hello);
        reject_ech(&wire)?;
        assert!(reject_ech(&wire[..wire.len() - 1]).is_err());
        Ok(())
    }

    #[test]
    fn invalid_rules_cannot_open_a_listener() {
        assert!(Gateway::bind(&Policy::None).unwrap().is_none());
        assert!(Gateway::bind(&Policy::Denylist(Vec::new())).is_err());
        assert!(Gateway::bind(&Policy::Allowlist(vec!["*".into()])).is_err());
    }

    #[test]
    fn broker_refuses_and_logs_without_contacting_anything() {
        let dir = tempfile::tempdir().unwrap();
        let mut http = BrokerRule {
            action: Action::Allow,
            protocol: Some(BrokerProtocol::Http),
            domains: vec!["allowed.invalid-tld-cdsbx.example".into()],
            paths: vec!["/ok".into()],
            ..Default::default()
        };
        http.ports = vec![Ports::one(80)];
        let gateway = Gateway::open(&brokered(vec![http]), Some(dir.path()))
            .unwrap()
            .unwrap();
        let attachment = gateway.attachment();
        let port = attachment.proxy.unwrap();
        assert_eq!(attachment.policy.proxy.unwrap().port, port);
        assert!(attachment.dns.is_none());
        for (request, status) in [
            ("CONNECT example.org:443 HTTP/1.1\r\n\r\n", "403"),
            (
                "CONNECT example.org:443 HTTP/1.1\r\nHost: other.org:443\r\n\r\n",
                "400",
            ),
            ("GET http://example.org/ HTTP/1.1\r\n\r\n", "403"),
            (
                "GET http://allowed.invalid-tld-cdsbx.example/no HTTP/1.1\r\n\r\n",
                "403",
            ),
            (
                "GET http://allowed.invalid-tld-cdsbx.example/%2e%2e/ok HTTP/1.1\r\n\r\n",
                "403",
            ),
            ("GET /relative HTTP/1.1\r\n\r\n", "400"),
            ("GET https://example.org/ HTTP/1.1\r\n\r\n", "400"),
            ("CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n", "403"),
        ] {
            let line = proxy(port, request);
            assert!(
                line.starts_with(&format!("HTTP/1.1 {status}")),
                "{request:?}: {line}"
            );
        }
        wait_for_proxy_workers(&gateway);
        let (events, _) = log::read(dir.path(), 0).unwrap();
        assert_eq!(events[0].action, EventAction::Apply);
        let denied: Vec<_> = events
            .iter()
            .filter(|e| e.action == EventAction::Deny)
            .collect();
        assert_eq!(denied.len(), 8, "{events:#?}");
        assert!(denied
            .iter()
            .any(|e| e.path.as_deref() == Some("/no") && e.method.as_deref() == Some("GET")));
        drop(gateway);
        assert!(!dir.path().join(STATE).exists());
    }

    #[test]
    fn services_expose_only_capability_routes_without_a_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::from_yaml(
            serde_yaml::from_str(
                "{mode: services, services: [{name: MODEL, domain: api.example.org, operations: [{methods: [POST], path: /v1/run}]}]}",
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!policy.allows_https("api.example.org"));
        assert!(Policy::from_yaml(
            serde_yaml::from_str("{mode: services, domains: [a.org], services: []}").unwrap()
        )
        .is_err());
        let gateway = Gateway::open(&policy, Some(dir.path())).unwrap().unwrap();
        let attachment = gateway.attachment();
        assert!(attachment.proxy.is_none());
        let port = attachment.policy.proxy.unwrap().port;
        let url = &attachment.env["CDSBX_MODEL_URL"];
        let path = url
            .strip_prefix(&format!("http://10.0.0.1:{port}"))
            .unwrap();
        assert!(path.ends_with("/MODEL/v1/run") && path.len() > 40);
        assert!(!running_gateway(dir.path()).unwrap().unwrap().broker);
        for request in [
            "CONNECT api.example.org:443 HTTP/1.1\r\n\r\n".to_owned(),
            "POST /MODEL/v1/run HTTP/1.1\r\n\r\n".to_owned(),
            format!("GET {path} HTTP/1.1\r\n\r\n"),
            format!("POST {path}?x=1 HTTP/1.1\r\n\r\n"),
        ] {
            let line = proxy(port, &request);
            assert!(line.starts_with("HTTP/1.1 403"), "{request:?}: {line}");
        }
        wait_for_proxy_workers(&gateway);
        let (events, _) = log::read(dir.path(), 0).unwrap();
        assert!(events
            .iter()
            .all(|e| !format!("{e}").contains(&path[1..33])));
        assert_eq!(
            events
                .iter()
                .filter(|e| e.action == EventAction::Deny)
                .count(),
            4
        );
    }

    #[test]
    fn live_policy_changes_are_acknowledged_and_revoke_connections() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::Allowlist(vec!["example.org".into()]);
        let gateway = Gateway::open(&policy, Some(dir.path())).unwrap().unwrap();
        let shared = gateway.shared.clone().unwrap();
        assert!(running_gateway(dir.path()).unwrap().unwrap().broker);

        // Pretend a connection to example.org is established.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let request = Request::connect("example.org", 443);
        let (rules, generation) = shared.snapshot();
        let verdict = rules.decide(&request);
        assert!(verdict.allow);
        shared
            .register(
                generation,
                &request,
                &verdict,
                "93.184.215.14".parse().unwrap(),
                vec![client.try_clone().unwrap()],
            )
            .unwrap();

        let (rules, mode) =
            live_rules(&serde_json::to_vec(&Policy::Allowlist(vec!["github.com".into()])).unwrap())
                .unwrap();
        assert_eq!(shared.apply(rules, mode), 1);
        let mut buf = [0; 1];
        assert_eq!((&server).read(&mut buf).unwrap_or(0), 0);
        assert!(shared.table().active.is_empty());

        // A connection authorized under an older generation is re-checked when it registers.
        let stale = shared.register(
            generation,
            &request,
            &verdict,
            "93.184.215.14".parse().unwrap(),
            Vec::new(),
        );
        assert!(stale.is_err());

        assert!(live_rules(br#"{"firewall":{"default":"allow"}}"#).is_err());
        assert!(live_rules(br#"{"allowlist":["*"]}"#).is_err());
        let (events, _) = log::read(dir.path(), 0).unwrap();
        assert!(events
            .iter()
            .any(|e| e.action == EventAction::Revoke && e.host.as_deref() == Some("example.org")));
        drop(gateway);
        assert!(running_gateway(dir.path()).unwrap().is_none());
    }

    #[test]
    fn watcher_applies_live_file() {
        let dir = tempfile::tempdir().unwrap();
        let gateway = Gateway::open(
            &Policy::Allowlist(vec!["example.org".into()]),
            Some(dir.path()),
        )
        .unwrap()
        .unwrap();
        let next = serde_json::to_vec(&Policy::None).unwrap();
        write_atomic(&dir.path().join(LIVE), &next).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let ack = loop {
            if let Ok(b) = fs::read(dir.path().join(ACK)) {
                break serde_json::from_slice::<Ack>(&b).unwrap();
            }
            assert!(Instant::now() < deadline, "no ack");
            thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(ack.digest, digest(&next));
        assert!(ack.error.is_none());
        let (rules, _) = gateway.shared.as_ref().unwrap().snapshot();
        assert!(!rules.decide(&Request::connect("example.org", 443)).allow);
        // A second gateway for the same sandbox is refused while the first holds the lock.
        assert!(Gateway::open(&Policy::Allowlist(vec!["a.org".into()]), Some(dir.path())).is_err());
    }

    #[test]
    fn firewall_attaches_native_rules_without_a_listener() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Policy::Firewall(crate::policy::Firewall {
            default: Action::Deny,
            dns: true,
            rules: Vec::new(),
        });
        let gateway = Gateway::open(&policy, Some(dir.path())).unwrap().unwrap();
        let attachment = gateway.attachment();
        assert!(attachment.proxy.is_none() && attachment.policy.proxy.is_none());
        assert_eq!(attachment.dns, Some(GATEWAY));
        assert!(!running_gateway(dir.path()).unwrap().unwrap().broker);
        let (events, _) = log::read(dir.path(), 0).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, EventAction::Apply);
    }
}
