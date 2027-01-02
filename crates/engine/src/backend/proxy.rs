//! A transparent proxy for the Docker Engine API on the Windows named pipe and the Mac's Unix socket.
//!
//! Responses are copied back untouched. Requests are followed just far enough to find where each one
//! ends, so that `POST /containers/create` can be adjusted on the way in:
//!
//! - bind mounts of Windows paths (`C:\Users\me\app:/app`) become the paths the engine sees (`/mnt/c/...`);
//! - containers get `host.docker.internal`, pointing at the Windows host.
//! - containers on one managed bridge use its gateway for DNS unless explicitly overridden.
//! - containers get the engine's proxy variables and CA bundle when the engine's network settings ask for them.
//!
//! Everything else, including streaming bodies and upgraded connections (attach, exec, BuildKit
//! sessions), passes through byte for byte.

use super::paths;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io;
use std::sync::{LazyLock, RwLock};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const MAX_HEAD: usize = 64 * 1024;
const MAX_LINE: u64 = 16 * 1024;
/// Container configurations are small; anything bigger is forwarded without being looked at.
const MAX_CREATE_BODY: u64 = 4 * 1024 * 1024;
const HOST_GATEWAY_ENTRY: &str = "host.docker.internal:host-gateway";

// A proxy request must never recursively call back into its own Docker pipe.
pub(crate) static BRIDGE_DNS: LazyLock<RwLock<HashMap<String, String>>> = LazyLock::new(Default::default);

/// What every new container gets from the engine's network settings, unless it sets the same itself. Loaded from the
/// data disk when the engine starts ([`super::network`]).
#[derive(Clone, Default, PartialEq)]
pub struct ContainerDefaults {
    /// Proxy variables, by their upper-case names; containers get both spellings.
    pub env: Vec<(String, String)>,
    /// Bind the engine's CA bundle, which has the certificates of the engine's settings, over the container's.
    pub ca_bundle: bool,
}

const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Variables that point common runtimes (OpenSSL, Node.js, Python requests, curl) at the bundle.
const CA_VARIABLES: [&str; 4] = ["SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"];

fn mount_target(spec: &str) -> Option<&str> {
    // source:target[:options]; Windows sources were already rewritten to Linux paths.
    let mut parts = spec.split(':');
    parts.next()?;
    parts.next()
}

/// Adds the engine's proxy variables and CA bundle to a container's configuration where it has none of its own.
fn apply_defaults(doc: &mut Value, defaults: &ContainerDefaults) -> bool {
    if defaults.env.is_empty() && !defaults.ca_bundle {
        return false;
    }
    let Some(object) = doc.as_object_mut() else { return false };
    let mut add: Vec<String> = Vec::new();
    let mut bind = false;
    {
        let names: Vec<String> = object
            .get("Env")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|e| e.split('=').next().unwrap_or_default().to_ascii_uppercase())
            .collect();
        let set = |name: &str| names.iter().any(|n| n == name);
        for (name, value) in &defaults.env {
            if !set(name) {
                add.push(format!("{name}={value}"));
                add.push(format!("{}={value}", name.to_ascii_lowercase()));
            }
        }
        if defaults.ca_bundle {
            let host = object.get("HostConfig");
            let binds = host.and_then(|h| h["Binds"].as_array()).into_iter().flatten().filter_map(Value::as_str).filter_map(mount_target);
            let mounts = host.and_then(|h| h["Mounts"].as_array()).into_iter().flatten().filter_map(|m| m["Target"].as_str());
            let taken = binds.chain(mounts).any(|t| {
                let t = t.trim_end_matches('/');
                t == CA_BUNDLE || t == "/etc/ssl/certs" || t == "/etc/ssl" || t == "/etc"
            });
            if !taken {
                bind = true;
                for name in CA_VARIABLES {
                    if !set(name) {
                        add.push(format!("{name}={CA_BUNDLE}"));
                    }
                }
            }
        }
    }
    if add.is_empty() && !bind {
        return false;
    }
    if !add.is_empty() {
        let env = object.entry("Env").or_insert(Value::Null);
        if !env.is_array() {
            *env = json!([]);
        }
        env.as_array_mut().unwrap().extend(add.into_iter().map(Value::String));
    }
    if bind {
        let host = object.entry("HostConfig").or_insert(Value::Null);
        if !host.is_object() {
            *host = json!({});
        }
        let binds = host.as_object_mut().unwrap().entry("Binds").or_insert(Value::Null);
        if !binds.is_array() {
            *binds = json!([]);
        }
        binds.as_array_mut().unwrap().push(json!(format!("{CA_BUNDLE}:{CA_BUNDLE}:ro")));
    }
    true
}

fn gateway_dns<'a>(doc: &Value, bridges: &'a HashMap<String, String>) -> Option<&'a str> {
    let host = &doc["HostConfig"];
    if ["Dns", "DNS", "dns"].iter().any(|key| {
        let v = &host[*key];
        !v.is_null() && !v.as_array().is_some_and(Vec::is_empty)
    }) {
        return None;
    }
    let mode = host["NetworkMode"].as_str().unwrap_or_default();
    if matches!(mode, "none" | "host" | "bridge") || mode.starts_with("container:") {
        return None;
    }
    let endpoints = doc["NetworkingConfig"]["EndpointsConfig"].as_object();
    if endpoints.is_some_and(|m| m.len() > 1) { return None; }
    let endpoint = endpoints.and_then(|m| m.keys().next());
    let key = match mode {
        "" | "default" => endpoint?.as_str(),
        _ if endpoint.is_some_and(|s| s != mode) => return None,
        _ => mode,
    };
    bridges.get(key).map(String::as_str)
}

#[derive(Clone, Default)]
pub struct Rewrite {
    /// None on macOS, where Lima already supplies host DNS and native bind paths.
    pub distro: Option<String>,
    /// Add `host.docker.internal:host-gateway` to new containers.
    pub host_gateway: bool,
    pub defaults: ContainerDefaults,
}

// ---- container create ----

fn wants_host_gateway(host: &Map<String, Value>) -> bool {
    let mode = host.get("NetworkMode").and_then(Value::as_str).unwrap_or("");
    if mode == "host" || mode == "none" || mode.starts_with("container:") {
        return false;
    }
    let present = host
        .get("ExtraHosts")
        .and_then(Value::as_array)
        .is_some_and(|hosts| hosts.iter().filter_map(Value::as_str).any(|h| h.starts_with("host.docker.internal:")));
    !present
}

/// The request body of `POST /containers/create` as the Linux engine needs it, or `None` when it
/// needs no change (or is not the JSON it should be).
pub fn rewrite_create(body: &[u8], opts: &Rewrite) -> Option<Vec<u8>> {
    let mut doc: Value = serde_json::from_slice(body).ok()?;
    let Some(distro) = opts.distro.as_deref() else {
        return apply_defaults(&mut doc, &opts.defaults).then(|| serde_json::to_vec(&doc).ok()).flatten();
    };
    let dns = gateway_dns(&doc, &BRIDGE_DNS.read().unwrap()).map(str::to_owned);
    let host = doc.as_object_mut()?.entry("HostConfig").or_insert(Value::Null);
    if host.is_null() {
        *host = json!({});
    }
    let host = host.as_object_mut()?;
    let mut changed = false;
    if let Some(ip) = dns {
        host.insert("Dns".to_string(), json!([ip]));
        changed = true;
    }

    if let Some(Value::Array(binds)) = host.get_mut("Binds") {
        for bind in binds {
            if let Some(new) = bind.as_str().and_then(|spec| paths::rewrite_bind(spec, distro)) {
                *bind = Value::String(new);
                changed = true;
            }
        }
    }
    if let Some(Value::Array(mounts)) = host.get_mut("Mounts") {
        for mount in mounts {
            let is_bind = mount.get("Type").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case("bind"));
            if let (true, Some(Value::String(source))) = (is_bind, mount.get_mut("Source")) {
                if let Some(new) = paths::to_linux_path(source, distro) {
                    *source = new;
                    changed = true;
                }
            }
        }
    }
    if opts.host_gateway && wants_host_gateway(host) {
        match host.get_mut("ExtraHosts") {
            Some(Value::Array(hosts)) => hosts.push(json!(HOST_GATEWAY_ENTRY)),
            _ => {
                host.insert("ExtraHosts".to_string(), json!([HOST_GATEWAY_ENTRY]));
            }
        }
        changed = true;
    }
    changed |= apply_defaults(&mut doc, &opts.defaults);
    if changed {
        serde_json::to_vec(&doc).ok()
    } else {
        None
    }
}

// ---- request heads ----

#[derive(Debug, PartialEq)]
enum Body {
    None,
    Length(u64),
    Chunked,
}

struct Head {
    raw: Vec<u8>,
    /// False when the head is not HTTP this proxy understands; the rest of the connection is then copied as is.
    parsed: bool,
    method: String,
    path: String,
    body: Body,
    upgrade: bool,
    expects_continue: bool,
}

fn strip_api_version(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/v") {
        if let Some(i) = rest.find('/') {
            if rest[..i].chars().all(|c| c.is_ascii_digit() || c == '.') {
                return &rest[i..];
            }
        }
    }
    path
}

impl Head {
    fn parse(raw: Vec<u8>) -> Head {
        let mut head = Head {
            raw: Vec::new(),
            parsed: false,
            method: String::new(),
            path: String::new(),
            body: Body::None,
            upgrade: false,
            expects_continue: false,
        };
        {
            let mut headers = [httparse::EMPTY_HEADER; 96];
            let mut request = httparse::Request::new(&mut headers);
            if !matches!(request.parse(&raw), Ok(httparse::Status::Complete(_))) {
                head.raw = raw;
                return head;
            }
            head.method = request.method.unwrap_or_default().to_string();
            head.path = request.path.unwrap_or_default().to_string();
            let mut length = None;
            let mut chunked = false;
            let mut valid = true;
            for header in request.headers.iter() {
                let value = String::from_utf8_lossy(header.value).to_ascii_lowercase();
                match header.name.to_ascii_lowercase().as_str() {
                    "content-length" => match (value.trim().parse::<u64>(), length) {
                        (Ok(n), None) => length = Some(n),
                        _ => valid = false,
                    },
                    "transfer-encoding" => chunked = value.contains("chunked"),
                    "upgrade" => head.upgrade = true,
                    "expect" => head.expects_continue = value.contains("100-continue"),
                    _ => {}
                }
            }
            if !valid {
                head.raw = raw;
                return head;
            }
            head.body = match (chunked, length) {
                (true, _) => Body::Chunked,
                (false, Some(n)) if n > 0 => Body::Length(n),
                _ => Body::None,
            };
        }
        head.parsed = true;
        head.raw = raw;
        head
    }

    fn is_container_create(&self) -> bool {
        self.method == "POST" && strip_api_version(self.path.split('?').next().unwrap_or("")) == "/containers/create"
    }

    /// The head again, with the framing headers replaced by one `Content-Length`.
    fn with_content_length(&self, length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.raw.len() + 24);
        for line in self.raw.split(|b| *b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if [&b"content-length:"[..], b"transfer-encoding:", b"expect:"].iter().any(|name| lower.starts_with(name)) {
                continue;
            }
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("Content-Length: {length}\r\n\r\n").as_bytes());
        out
    }
}

// ---- reading and copying request framing ----

fn eof() -> io::Error {
    io::Error::from(io::ErrorKind::UnexpectedEof)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

/// Appends one line, including its line feed, to `buf`. Returns the bytes read; 0 means end of input.
async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> io::Result<usize> {
    let n = (&mut *r).take(MAX_LINE).read_until(b'\n', buf).await?;
    if n as u64 == MAX_LINE && !buf.ends_with(b"\n") {
        return Err(invalid("a line in the request is too long"));
    }
    Ok(n)
}

fn is_blank(line: &[u8]) -> bool {
    line == b"\r\n" || line == b"\n"
}

/// The next request line and headers, up to and including the blank line. `None` at a clean end.
async fn read_head<R: AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut head = Vec::new();
    loop {
        let start = head.len();
        let n = read_line(r, &mut head).await?;
        if n == 0 {
            return if head.is_empty() { Ok(None) } else { Err(eof()) };
        }
        if head.len() > MAX_HEAD {
            return Err(invalid("the request head is too large"));
        }
        if is_blank(&head[start..]) {
            if start == 0 {
                head.clear(); // a stray blank line before the request line
                continue;
            }
            return Ok(Some(head));
        }
    }
}

async fn copy_exact<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(r: &mut R, w: &mut W, n: u64) -> io::Result<()> {
    if tokio::io::copy(&mut (&mut *r).take(n), w).await? == n {
        Ok(())
    } else {
        Err(eof())
    }
}

fn chunk_size(line: &[u8]) -> io::Result<u64> {
    let text = std::str::from_utf8(line).map_err(|_| invalid("bad chunk size"))?;
    let size = text.split(';').next().unwrap_or("").trim();
    u64::from_str_radix(size, 16).map_err(|_| invalid("bad chunk size"))
}

/// Copies a chunked body, trailers included, exactly as it arrives.
async fn copy_chunked<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(r: &mut R, w: &mut W) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if read_line(r, &mut line).await? == 0 {
            return Err(eof());
        }
        w.write_all(&line).await?;
        let size = chunk_size(&line)?;
        if size == 0 {
            loop {
                line.clear();
                if read_line(r, &mut line).await? == 0 {
                    return Err(eof());
                }
                w.write_all(&line).await?;
                if is_blank(&line) {
                    return Ok(());
                }
            }
        }
        copy_exact(r, w, size + 2).await?; // the data and the line break after it
    }
}

/// Reads a chunked body into memory, without the framing.
async fn read_chunked<R: AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        if read_line(r, &mut line).await? == 0 {
            return Err(eof());
        }
        let size = chunk_size(&line)?;
        if size == 0 {
            loop {
                line.clear();
                if read_line(r, &mut line).await? == 0 {
                    return Err(eof());
                }
                if is_blank(&line) {
                    return Ok(body);
                }
            }
        }
        if body.len() as u64 + size > MAX_CREATE_BODY {
            return Err(invalid("the request body is too large"));
        }
        let start = body.len();
        body.resize(start + size as usize, 0);
        r.read_exact(&mut body[start..]).await?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
    }
}

// ---- the proxy ----

async fn forward_requests<R, W>(reader: R, writer: &mut W, opts: &Rewrite) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut r = BufReader::new(reader);
    loop {
        let Some(raw) = read_head(&mut r).await? else { return Ok(()) };
        let head = Head::parse(raw);
        if !head.parsed {
            writer.write_all(&head.raw).await?;
            writer.flush().await?;
            tokio::io::copy(&mut r, writer).await?;
            return Ok(());
        }

        // Only a create request that carries its whole configuration, and does not wait for a
        // "100 Continue" first, is looked at; the engine has not seen its head yet, so it can be rebuilt.
        let candidate = head.is_container_create() && !head.expects_continue;
        let body = match head.body {
            Body::Length(n) if candidate && n <= MAX_CREATE_BODY => {
                let mut body = vec![0u8; n as usize];
                r.read_exact(&mut body).await?;
                Some(body)
            }
            Body::Chunked if candidate => Some(read_chunked(&mut r).await?),
            _ => None,
        };
        match body {
            Some(body) => {
                let body = rewrite_create(&body, opts).unwrap_or(body);
                writer.write_all(&head.with_content_length(body.len())).await?;
                writer.write_all(&body).await?;
            }
            None => {
                writer.write_all(&head.raw).await?;
                match head.body {
                    Body::Length(n) => copy_exact(&mut r, writer, n).await?,
                    Body::Chunked => copy_chunked(&mut r, writer).await?,
                    Body::None => {}
                }
            }
        }
        writer.flush().await?;

        if head.upgrade {
            tokio::io::copy(&mut r, writer).await?;
            writer.flush().await?;
            return Ok(());
        }
    }
}

/// Serves one client connection against one engine connection until either side closes.
pub async fn serve<C, G>(client: C, guest: G, opts: Rewrite) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    G: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, mut client_write) = tokio::io::split(client);
    let (mut guest_read, mut guest_write) = tokio::io::split(guest);
    let responses = async {
        let copied = tokio::io::copy(&mut guest_read, &mut client_write).await;
        let _ = client_write.shutdown().await;
        copied.map(|_| ())
    };
    let requests = async {
        let result = forward_requests(client_read, &mut guest_write, &opts).await;
        // The client has nothing more to send (or closed its end only): tell the engine, and let it finish answering.
        if result.is_ok() {
            let _ = guest_write.shutdown().await;
        }
        result
    };
    tokio::pin!(requests, responses);
    tokio::select! {
        result = &mut responses => result,
        result = &mut requests => match result {
            Ok(()) => (&mut responses).await,
            Err(e) => Err(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn opts() -> Rewrite {
        Rewrite { distro: Some("container-desktop".to_string()), host_gateway: true, ..Default::default() }
    }

    #[test]
    fn containers_get_the_engine_proxy_and_certificates_unless_they_set_their_own() {
        let defaults = ContainerDefaults {
            env: vec![("HTTP_PROXY".into(), "http://p:3128".into()), ("NO_PROXY".into(), "localhost".into())],
            ca_bundle: true,
        };
        let mut plain = json!({"Image":"alpine"});
        assert!(apply_defaults(&mut plain, &defaults));
        assert_eq!(
            plain["Env"],
            json!([
                "HTTP_PROXY=http://p:3128", "http_proxy=http://p:3128", "NO_PROXY=localhost", "no_proxy=localhost",
                "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt", "NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt",
                "REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt", "CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt"
            ])
        );
        assert_eq!(plain["HostConfig"]["Binds"], json!(["/etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro"]));

        let mut own = json!({"Env":["http_proxy=","SSL_CERT_FILE=/x"],"HostConfig":{"Mounts":[{"Type":"bind","Source":"/c","Target":"/etc/ssl/certs/"}]}});
        assert!(apply_defaults(&mut own, &defaults));
        assert_eq!(own["Env"], json!(["http_proxy=", "SSL_CERT_FILE=/x", "NO_PROXY=localhost", "no_proxy=localhost"]));
        assert!(own["HostConfig"]["Binds"].is_null());

        let mut untouched = json!({"Image":"alpine"});
        assert!(!apply_defaults(&mut untouched, &ContainerDefaults::default()));
        assert_eq!(untouched, json!({"Image":"alpine"}));
    }

    #[test]
    fn only_one_unambiguous_bridge_can_supply_dns() {
        let map = HashMap::from([("orders".into(), "172.29.10.1".into())]);
        let by_mode = json!({"HostConfig":{"NetworkMode":"orders", "Dns":[]}});
        assert_eq!(gateway_dns(&by_mode, &map), Some("172.29.10.1"));
        let mut compose = json!({"NetworkingConfig":{"EndpointsConfig":{"orders":{}}}});
        assert_eq!(gateway_dns(&compose, &map), Some("172.29.10.1"));
        compose["HostConfig"] = json!({"Dns":["10.1.0.4"]});
        assert_eq!(gateway_dns(&compose, &map), None);
        compose["HostConfig"] = json!({"NetworkMode":"container:abc"});
        assert_eq!(gateway_dns(&compose, &map), None);
        compose["HostConfig"] = json!({"NetworkMode":"orders"});
        compose["NetworkingConfig"]["EndpointsConfig"]["other"] = json!({});
        assert_eq!(gateway_dns(&compose, &map), None);
    }

    /// Sends `input` through the proxy and returns what the engine received.
    async fn through_proxy(input: Vec<u8>) -> Vec<u8> {
        through_relay(input, opts()).await
    }

    async fn through_relay(input: Vec<u8>, options: Rewrite) -> Vec<u8> {
        let (mut client, proxy_client) = duplex(1 << 20);
        let (proxy_guest, mut guest) = duplex(1 << 20);
        let proxy = tokio::spawn(serve(proxy_client, proxy_guest, options));
        client.write_all(&input).await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = Vec::new();
        guest.read_to_end(&mut received).await.unwrap();
        drop(guest);
        proxy.await.unwrap().unwrap();
        received
    }

    fn split(request: &[u8]) -> (String, Value) {
        let at = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        (String::from_utf8(request[..at].to_vec()).unwrap(), serde_json::from_slice(&request[at..]).unwrap())
    }

    fn create_request(body: &str, extra_headers: &str) -> Vec<u8> {
        format!(
            "POST /v1.51/containers/create?name=web HTTP/1.1\r\nHost: api.moby.localhost\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn lima_keeps_native_binds_and_applies_only_the_selected_defaults() {
        let body = r#"{"Image":"test","Env":["https_proxy=custom"],"HostConfig":{"Binds":["/Users/me:/src:ro"]}}"#;
        let defaults = ContainerDefaults {
            env: vec![("HTTP_PROXY".into(), "http://proxy".into()), ("HTTPS_PROXY".into(), "http://proxy".into())],
            ca_bundle: true,
        };
        let request = create_request(body, "");
        let received = through_relay(request.clone(), Rewrite { defaults, ..Default::default() }).await;
        let (head, doc) = split(&received);
        assert!(head.contains(&format!("Content-Length: {}\r\n", received.len() - head.len())));
        assert_eq!(doc["HostConfig"]["Binds"], json!(["/Users/me:/src:ro", format!("{CA_BUNDLE}:{CA_BUNDLE}:ro")]));
        assert!(doc["HostConfig"]["ExtraHosts"].is_null());
        let vars = doc["Env"].as_array().unwrap();
        assert_eq!(vars[0], "https_proxy=custom");
        assert!(vars.contains(&json!("http_proxy=http://proxy")));
        assert!(vars.contains(&json!(format!("SSL_CERT_FILE={CA_BUNDLE}"))));
        assert!(!vars.contains(&json!("HTTPS_PROXY=http://proxy")));
        assert_eq!(split(&through_relay(request, Rewrite::default()).await).1, serde_json::from_str::<Value>(body).unwrap());
    }

    #[tokio::test]
    async fn ordinary_requests_pass_through_unchanged() {
        let get = b"GET /v1.51/containers/json HTTP/1.1\r\nHost: docker\r\nUser-Agent: Docker-Client/29\r\n\r\n".to_vec();
        assert_eq!(through_proxy(get.clone()).await, get);

        let post = b"POST /v1.51/images/load HTTP/1.1\r\nHost: docker\r\nContent-Length: 11\r\n\r\nhello world".to_vec();
        assert_eq!(through_proxy(post.clone()).await, post);

        let chunked = b"POST /v1.51/build HTTP/1.1\r\nHost: docker\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nTrailer: x\r\n\r\n".to_vec();
        assert_eq!(through_proxy(chunked.clone()).await, chunked);
    }

    #[tokio::test]
    async fn create_gets_linux_bind_paths_and_a_matching_content_length() {
        let body = r#"{"Image":"busybox","HostConfig":{"NetworkMode":"bridge","Binds":["C:\\Users\\me\\app:/app:ro","data:/data"],"Mounts":[{"Type":"bind","Source":"D:\\src","Target":"/src"},{"Type":"volume","Source":"vol","Target":"/v"}]}}"#;
        let received = through_proxy(create_request(body, "")).await;
        let (head, json) = split(&received);
        assert!(head.starts_with("POST /v1.51/containers/create?name=web HTTP/1.1\r\n"));
        assert!(head.contains("Host: api.moby.localhost\r\n") && head.contains("Content-Type: application/json\r\n"));
        let length: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
        assert_eq!(length, received.len() - head.len());
        let host = &json["HostConfig"];
        assert_eq!(host["Binds"], json!(["/mnt/c/Users/me/app:/app:ro", "data:/data"]));
        assert_eq!(host["Mounts"][0]["Source"], "/mnt/d/src");
        assert_eq!(host["Mounts"][1]["Source"], "vol");
        assert_eq!(host["ExtraHosts"], json!([HOST_GATEWAY_ENTRY]));
        assert_eq!(json["Image"], "busybox");
    }

    #[tokio::test]
    async fn create_in_chunks_is_rebuilt_with_a_content_length() {
        let body = r#"{"HostConfig":{"Binds":["c:/x:/x"]}}"#;
        let (a, b) = body.split_at(10);
        let request = format!(
            "POST /containers/create HTTP/1.1\r\nHost: d\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        );
        let received = through_proxy(request.into_bytes()).await;
        let (head, json) = split(&received);
        assert!(!head.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(head.contains("Content-Length: "));
        assert_eq!(json["HostConfig"]["Binds"], json!(["/mnt/c/x:/x"]));
    }

    #[tokio::test]
    async fn host_docker_internal_is_added_only_where_it_fits() {
        let host_net = through_proxy(create_request(r#"{"HostConfig":{"NetworkMode":"host"}}"#, "")).await;
        assert_eq!(split(&host_net).1["HostConfig"].get("ExtraHosts"), None);

        let shared = through_proxy(create_request(r#"{"HostConfig":{"NetworkMode":"container:abc"}}"#, "")).await;
        assert_eq!(split(&shared).1["HostConfig"].get("ExtraHosts"), None);

        let own = through_proxy(create_request(r#"{"HostConfig":{"ExtraHosts":["host.docker.internal:10.0.0.1"]}}"#, "")).await;
        assert_eq!(split(&own).1["HostConfig"]["ExtraHosts"], json!(["host.docker.internal:10.0.0.1"]));

        let more = through_proxy(create_request(r#"{"HostConfig":{"ExtraHosts":["db:10.0.0.2"]}}"#, "")).await;
        assert_eq!(split(&more).1["HostConfig"]["ExtraHosts"], json!(["db:10.0.0.2", HOST_GATEWAY_ENTRY]));

        let none = through_proxy(create_request(r#"{"Image":"x"}"#, "")).await;
        assert_eq!(split(&none).1["HostConfig"]["ExtraHosts"], json!([HOST_GATEWAY_ENTRY]));
    }

    #[tokio::test]
    async fn requests_on_one_connection_are_each_followed() {
        let first = create_request(r#"{"HostConfig":{"Binds":["C:\\a:/a"]}}"#, "");
        let second = b"GET /v1.51/_ping HTTP/1.1\r\nHost: d\r\n\r\n".to_vec();
        let third = create_request(r#"{"HostConfig":{"Binds":["E:\\b:/b"]}}"#, "");
        let received = through_proxy([first, second.clone(), third].concat()).await;
        let text = String::from_utf8(received).unwrap();
        assert!(text.contains("/mnt/c/a:/a") && text.contains("/mnt/e/b:/b"));
        assert!(text.find("/mnt/c/a").unwrap() < text.find("GET /v1.51/_ping").unwrap());
        assert!(text.find("GET /v1.51/_ping").unwrap() < text.find("/mnt/e/b").unwrap());
    }

    #[tokio::test]
    async fn upgraded_connections_become_a_raw_stream_after_their_body() {
        let exec = b"POST /v1.51/exec/abc/start HTTP/1.1\r\nHost: d\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 28\r\n\r\n{\"Detach\":false,\"Tty\":false}".to_vec();
        let stream = b"\x01\x00\x00\x00 raw bytes that look like GET /x HTTP/1.1\r\n\r\n and C:\\keep:/this".to_vec();
        let input = [exec, stream].concat();
        assert_eq!(through_proxy(input.clone()).await, input);
    }

    #[tokio::test]
    async fn create_waiting_for_100_continue_and_garbage_are_forwarded_as_is() {
        let body = r#"{"HostConfig":{"Binds":["C:\\a:/a"]}}"#;
        let waiting = create_request(body, "Expect: 100-continue\r\n");
        assert_eq!(through_proxy(waiting.clone()).await, waiting);

        let garbage = b"\x16\x03\x01 this is not http\r\n\r\nGET / HTTP/1.1\r\n\r\n".to_vec();
        assert_eq!(through_proxy(garbage.clone()).await, garbage);
    }

    #[tokio::test]
    async fn responses_reach_the_client_and_closing_the_engine_closes_the_client() {
        let (mut client, proxy_client) = duplex(1 << 16);
        let (proxy_guest, mut guest) = duplex(1 << 16);
        let proxy = tokio::spawn(serve(proxy_client, proxy_guest, opts()));
        let ping = b"GET /_ping HTTP/1.1\r\nHost: d\r\n\r\n";
        client.write_all(ping).await.unwrap();
        let mut request = vec![0u8; ping.len()];
        guest.read_exact(&mut request).await.unwrap();
        guest.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").await.unwrap();
        drop(guest);
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        proxy.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_client_that_closes_only_its_input_still_gets_the_answer() {
        let (mut client, proxy_client) = duplex(1 << 16);
        let (proxy_guest, mut guest) = duplex(1 << 16);
        let proxy = tokio::spawn(serve(proxy_client, proxy_guest, opts()));
        client.write_all(b"POST /v1.51/containers/x/attach HTTP/1.1\r\nHost: d\r\nUpgrade: tcp\r\nConnection: Upgrade\r\n\r\ninput").await.unwrap();
        client.shutdown().await.unwrap();

        // The engine sees the end of the input, and may keep sending output afterwards.
        let mut received = Vec::new();
        guest.read_to_end(&mut received).await.unwrap();
        assert!(received.ends_with(b"input"));
        guest.write_all(b"output").await.unwrap();
        drop(guest);
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"output");
        proxy.await.unwrap().unwrap();
    }
}
