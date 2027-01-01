//! Calls: the HTTPS operations the host performs for a sandbox that has no network of its own. No TLS interception.
//!
//! The sandbox talks plain HTTP to the host, to a base URL that only it knows (`CDSBX_<NAME>_BASE`). The host checks
//! the request against the call's operations, adds the credential's headers, sends it over HTTPS to the one host the
//! call names, and hands back the answer. The sandbox never holds the secret, and it can reach nothing else.
use crate::credentials::{Present, Refusal, Request};
use anyhow::{bail, ensure, Context, Result};
use cdsbx_spec::{
    credential::{check_name, check_static_header},
    pathpat::{self, Pattern},
    scope::METHODS,
};
use reqwest::{
    blocking::Client,
    header::{HeaderMap, HeaderName, HeaderValue},
    redirect, Method,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, BufReader, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

/// The most request bytes a call forwards.
const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_SERVICES: usize = 32;
const MAX_OPERATIONS: usize = 64;
const MAX_QUERY_NAMES: usize = 16;
const MAX_QUERY: usize = 2048;
const MAX_SEND: usize = 8;
const USER_AGENT: &str = concat!("cdsbx/", env!("CARGO_PKG_VERSION"));

/// One request shape a call allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    /// Any of GET, POST, PUT, PATCH, DELETE.
    pub methods: Vec<String>,
    /// A path pattern: `*` is one segment, a last `**` is everything below.
    pub path: String,
    /// The query parameters the sandbox may add. Others are refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<String>,
    /// Plain headers the host adds, such as `Accept`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub send: BTreeMap<String, String>,
}

/// A name the sandbox gets a base URL for, one host, and what may be asked of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub domain: String,
    /// The credential that signs the requests. Without one they go out as they are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    pub operations: Vec<Operation>,
}

impl Operation {
    fn pattern(&self) -> Result<Pattern> {
        Pattern::parse(&self.path).map_err(anyhow::Error::msg)
    }

    fn validate(&self) -> Result<()> {
        ensure!(!self.methods.is_empty(), "a call needs a method");
        ensure!(
            self.methods.iter().all(|m| METHODS.contains(&m.as_str()))
                && self.methods.windows(2).all(|w| w[0] != w[1]),
            "a call is GET, POST, PUT, PATCH or DELETE, each once"
        );
        self.pattern()?;
        ensure!(
            self.query.len() <= MAX_QUERY_NAMES && self.query.iter().all(|q| query_name(q)),
            "at most {MAX_QUERY_NAMES} query parameters, each a name of letters, digits and `. _ ~ -`"
        );
        ensure!(self.send.len() <= MAX_SEND, "at most {MAX_SEND} headers in `send`");
        for (name, value) in &self.send {
            check_static_header(name, value).map_err(anyhow::Error::msg)?;
        }
        Ok(())
    }
}

fn query_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
}

impl Service {
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty()
                && self.name.len() <= 48
                && self.name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit()),
            "a call is named with A-Z, 0-9 or _"
        );
        crate::Policy::Allowlist(vec![self.domain.clone()]).validate()?;
        ensure!(
            !self.domain.contains('*') && self.domain == self.domain.to_ascii_lowercase(),
            "a call needs one exact lowercase DNS name"
        );
        if let Some(credential) = &self.credential {
            check_name(credential).map_err(anyhow::Error::msg)?;
        }
        ensure!(
            (1..=MAX_OPERATIONS).contains(&self.operations.len()),
            "a call has 1 to {MAX_OPERATIONS} operations"
        );
        for operation in &self.operations {
            operation.validate()?;
        }
        Ok(())
    }

    /// `CDSBX_<NAME>_URL` only makes sense for a call that is one exact address.
    fn exact(&self) -> Option<&Operation> {
        match self.operations.as_slice() {
            [only] if only.pattern().is_ok_and(|p| p.is_literal()) => Some(only),
            _ => None,
        }
    }

    fn operation(&self, method: &str, path: &str) -> Option<&Operation> {
        self.operations
            .iter()
            .find(|op| op.methods.iter().any(|m| m == method) && op.pattern().is_ok_and(|p| p.matches(path)))
    }
}

#[derive(Clone, Default)]
struct Capability(String);

impl std::fmt::Debug for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[private]")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Services {
    pub services: Vec<Service>,
    #[serde(skip)]
    key: Capability,
}

impl PartialEq for Services {
    fn eq(&self, other: &Self) -> bool {
        self.services == other.services
    }
}

impl Eq for Services {}

/// What a request turned out to be, as far as it got. The gateway logs it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Seen {
    pub service: Option<String>,
    pub method: Option<String>,
    pub host: Option<String>,
    /// The path asked of the service, without the query.
    pub path: Option<String>,
    pub credential: Option<String>,
    pub status: Option<u16>,
    pub bytes: u64,
}

/// The guest headers a call forwards, and the length of the body.
#[derive(Debug, Default, PartialEq, Eq)]
struct Forward {
    accept: Option<String>,
    content_type: Option<String>,
    if_none_match: Option<String>,
    length: usize,
}

fn printable(value: &[u8], most: usize) -> Option<&str> {
    let text = std::str::from_utf8(value).ok()?.trim();
    ((1..=most).contains(&text.len()) && text.bytes().all(|b| (0x20..0x7f).contains(&b))).then_some(text)
}

fn media_type(value: &str) -> bool {
    let token = |s: &str| (1..=127).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b));
    value.split(';').next().and_then(|t| t.trim().split_once('/')).is_some_and(|(t, s)| token(t) && token(s))
}

fn forward(headers: &[httparse::Header<'_>], method: &str) -> Result<Forward> {
    let mut found = Forward::default();
    let mut length = None;
    for header in headers {
        let name = header.name.to_ascii_lowercase();
        match name.as_str() {
            "transfer-encoding" | "expect" => bail!("a call needs a fixed-length body"),
            "content-length" => {
                ensure!(length.is_none(), "duplicate content length");
                length = Some(std::str::from_utf8(header.value)?.trim().parse::<usize>().context("invalid content length")?);
            }
            "accept" => found.accept = Some(printable(header.value, 256).context("invalid Accept")?.to_owned()),
            "if-none-match" => found.if_none_match = Some(printable(header.value, 256).context("invalid If-None-Match")?.to_owned()),
            "content-type" => {
                let value = printable(header.value, 256).filter(|v| media_type(v)).context("invalid Content-Type")?;
                found.content_type = Some(value.to_owned());
            }
            _ => {}
        }
    }
    found.length = length.unwrap_or_default();
    ensure!(
        found.length <= MAX_BODY && (found.length == 0 || method != "GET"),
        "invalid call body size"
    );
    Ok(found)
}

/// The query of a request against what the operation allows.
fn check_query(query: &str, allowed: &[String]) -> Result<()> {
    ensure!(query.len() <= MAX_QUERY, "the query is too long");
    if query.is_empty() {
        return Ok(());
    }
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        ensure!(
            allowed.iter().any(|a| a == name),
            "the query parameter `{}` is not allowed; the call lists {}",
            name.chars().filter(char::is_ascii_graphic).take(48).collect::<String>(),
            if allowed.is_empty() { "none".to_owned() } else { allowed.join(", ") }
        );
        ensure!(
            value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~%+:,/=".contains(&b)),
            "the query parameter `{name}` has a value with characters that are not allowed"
        );
    }
    Ok(())
}

/// What the sandbox's request becomes before the credential is added.
fn request_headers(operation: &Operation, forward: &Forward, body: bool) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    let mut put = |name: &str, value: &str| -> Result<()> {
        headers.insert(HeaderName::from_bytes(name.as_bytes())?, HeaderValue::from_str(value)?);
        Ok(())
    };
    put("user-agent", USER_AGENT)?;
    if let Some(accept) = &forward.accept {
        put("accept", accept)?;
    }
    if let Some(tag) = &forward.if_none_match {
        put("if-none-match", tag)?;
    }
    if body {
        put("content-type", forward.content_type.as_deref().unwrap_or("application/json"))?;
    }
    for (name, value) in &operation.send {
        put(name, value)?;
    }
    Ok(headers)
}

/// What the answer carries back: no cookies, no redirects, nothing the sandbox did not ask for.
fn answer_headers(headers: &HeaderMap, domain: &str, base: &str) -> Vec<(String, String)> {
    let mut kept = Vec::new();
    for (name, value) in headers {
        let name = name.as_str();
        let Some(text) = printable(value.as_bytes(), 8 * 1024) else { continue };
        let keep = match name {
            "content-type" => media_type(text).then(|| text.to_owned()),
            "link" => Some(text.replace(&format!("https://{domain}"), base)),
            "etag" | "last-modified" | "retry-after" => (text.len() <= 256).then(|| text.to_owned()),
            _ if name.starts_with("x-ratelimit-") => (text.len() <= 128).then(|| text.to_owned()),
            _ => None,
        };
        if let Some(value) = keep {
            kept.push((name.to_owned(), value));
        }
    }
    kept
}

impl Services {
    pub fn new(services: Vec<Service>) -> Self {
        Self {
            services,
            key: Capability::default(),
        }
    }

    /// The rules a profile writes for these calls, one per operation, in their YAML form.
    pub(crate) fn rules(&self) -> Vec<serde_json::Value> {
        let mut rules = Vec::new();
        for service in &self.services {
            for operation in &service.operations {
                let mut rule = serde_json::json!({
                    "call": format!("{} https://{}{}", operation.methods.join("|"), service.domain, operation.path),
                    "as": service.name,
                });
                if let Some(credential) = &service.credential {
                    rule["credential"] = credential.clone().into();
                }
                if !operation.query.is_empty() {
                    rule["query"] = serde_json::json!(operation.query);
                }
                if !operation.send.is_empty() {
                    rule["send"] = serde_json::json!(operation.send);
                }
                rules.push(rule);
            }
        }
        rules
    }

    pub(crate) fn describe(&self, lines: &mut Vec<String>) {
        lines.push("No tunnel: the host performs only these HTTPS calls".into());
        for service in &self.services {
            for operation in &service.operations {
                lines.push(format!(
                    "Call {}: {} https://{}{}{}",
                    service.name,
                    operation.methods.join("|"),
                    service.domain,
                    operation.path,
                    service
                        .credential
                        .as_ref()
                        .map(|name| format!(" with credential {name}"))
                        .unwrap_or_default()
                ));
            }
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_SERVICES).contains(&self.services.len()),
            "specify 1 to {MAX_SERVICES} calls"
        );
        for (i, item) in self.services.iter().enumerate() {
            item.validate()?;
            ensure!(
                !self.services[..i].iter().any(|s| s.name == item.name),
                "duplicate call name {}",
                item.name
            );
        }
        Ok(())
    }

    /// The credentials these calls name, each once.
    pub fn credentials(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.services.iter().filter_map(|s| s.credential.as_deref()).collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    pub(crate) fn activate(&mut self) -> Result<()> {
        self.validate()?;
        self.key = Capability(format!("{:032x}", u128::from_le_bytes(crate::machine::random()?)));
        Ok(())
    }

    pub(crate) fn variables(&self, port: u16, env: &mut BTreeMap<String, String>) -> Result<()> {
        ensure!(!self.key.0.is_empty(), "missing call grant");
        for service in &self.services {
            let base = format!("http://10.0.0.1:{port}/{}/{}", self.key.0, service.name);
            if let Some(operation) = service.exact() {
                env.insert(format!("CDSBX_{}_URL", service.name), format!("{base}{}", operation.path));
            }
            env.insert(format!("CDSBX_{}_BASE", service.name), base);
        }
        Ok(())
    }

    /// The call and operation a request is for, and the path (canonical) and query it asks of the host.
    fn route<'a>(&'a self, method: &str, target: &'a str) -> Result<(&'a Service, &'a Operation, String, &'a str)> {
        ensure!(!self.key.0.is_empty(), "inactive call");
        ensure!(METHODS.contains(&method), "method not supported");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let rest = path
            .strip_prefix('/')
            .and_then(|p| p.strip_prefix(self.key.0.as_str()))
            .and_then(|p| p.strip_prefix('/'))
            .context("call route denied")?;
        let (name, tail) = match rest.split_once('/') {
            Some((name, tail)) => (name, &path[path.len() - tail.len() - 1..]),
            None => (rest, "/"),
        };
        let service = self.services.iter().find(|s| s.name == name).context("call route denied")?;
        let tail = pathpat::canonical(tail).context("call route denied")?;
        let operation = service.operation(method, &tail).context("call route denied")?;
        check_query(query, &operation.query)?;
        Ok((service, operation, tail, query))
    }

    fn send(
        &self,
        remote: &Client,
        service: &Service,
        operation: &Operation,
        method: &str,
        url: &reqwest::Url,
        forward: &Forward,
        body: &[u8],
        credentials: &dyn Present,
        seen: &mut Seen,
    ) -> Result<reqwest::blocking::Response> {
        let mut headers = request_headers(operation, forward, !body.is_empty())?;
        if let Some(credential) = &service.credential {
            let request = Request {
                method,
                host: &service.domain,
                path: url.path(),
            };
            seen.credential = Some(credential.clone());
            for (name, value) in credentials.present(credential, &request)?.headers {
                let mut value = HeaderValue::from_str(&value)?;
                value.set_sensitive(true);
                headers.insert(HeaderName::from_bytes(name.as_bytes())?, value);
            }
        }
        let mut call = remote.request(Method::from_bytes(method.as_bytes())?, url.clone()).headers(headers);
        if !body.is_empty() {
            call = call.body(body.to_vec());
        }
        Ok(call.send()?)
    }

    /// Perform the operation a sandbox's request asks for. What is known about it is left in `seen`, even on an error.
    pub(crate) fn serve(
        &self,
        mut client: BufReader<TcpStream>,
        head: &[u8],
        credentials: &dyn Present,
        seen: &mut Seen,
    ) -> Result<()> {
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut request = httparse::Request::new(&mut headers);
        ensure!(
            request.parse(head)? == httparse::Status::Complete(head.len()),
            "invalid call request"
        );
        let method = request.method.context("missing method")?;
        let target = request.path.context("missing path")?;
        seen.method = Some(method.to_owned());
        let (service, operation, path, query) = self.route(method, target)?;
        seen.service = Some(service.name.clone());
        seen.host = Some(service.domain.clone());
        seen.path = Some(path.clone());
        seen.credential = service.credential.clone();
        let forward = forward(request.headers, method)?;
        let mut body = vec![0; forward.length];
        client.read_exact(&mut body)?;
        let addresses = (format!("{}.", service.domain), 443)
            .to_socket_addrs()?
            .filter(|s| s.is_ipv4())
            .collect::<Vec<_>>();
        ensure!(
            !addresses.is_empty()
                && addresses
                    .iter()
                    .all(|s| matches!(s.ip(), std::net::IpAddr::V4(ip) if crate::policy::public(ip))),
            "a call requires public IPv4"
        );
        let url = reqwest::Url::parse(&format!(
            "https://{}{path}{}{query}",
            service.domain,
            if query.is_empty() { "" } else { "?" }
        ))?;
        ensure!(
            url.domain() == Some(service.domain.as_str()) && url.path() == path,
            "ambiguous HTTPS destination"
        );
        let remote = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .resolve(&service.domain, addresses[0])
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(120))
            .build()?;
        let mut response = self.send(&remote, service, operation, method, &url, &forward, &body, credentials, seen)?;
        // A secret that was kept may have been revoked: ask for a new one, once.
        if response.status().as_u16() == 401 && service.credential.as_deref().is_some_and(|c| credentials.reject(c)) {
            response = self.send(&remote, service, operation, method, &url, &forward, &body, credentials, seen)?;
        }
        ensure!(!response.status().is_redirection(), "call redirects blocked");
        seen.status = Some(response.status().as_u16());
        let port = client.get_ref().local_addr()?.port();
        let base = format!("http://10.0.0.1:{port}/{}/{}", self.key.0, service.name);
        let output = client.get_mut();
        write!(output, "HTTP/1.1 {} Call\r\nConnection: close\r\n", response.status().as_u16())?;
        for (name, value) in answer_headers(response.headers(), &service.domain, &base) {
            write!(output, "{name}: {value}\r\n")?;
        }
        if let Some(length) = response.content_length() {
            write!(output, "Content-Length: {length}\r\n")?;
        }
        output.write_all(b"\r\n")?;
        seen.bytes = io::copy(&mut response, output)?;
        Ok(())
    }
}

/// The status line the sandbox gets for a call that was not performed: a refusal is 403, a credential that could not
/// be had is 502.
pub(crate) fn status_of(error: &anyhow::Error) -> &'static str {
    error.downcast_ref::<Refusal>().map_or("403 Forbidden", Refusal::status)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn services(text: &str) -> Services {
        let mut services: Services = serde_yaml::from_str(text).unwrap();
        services.activate().unwrap();
        services
    }

    const ISSUES: &str = "services:
  - name: GITHUB
    domain: api.github.com
    credential: github
    operations:
      - {methods: [GET], path: /user}
      - {methods: [GET, POST], path: '/repos/*/*/issues/**', query: [state, per_page, page], send: {Accept: application/vnd.github+json}}
  - name: MODEL
    domain: api.example.org
    operations: [{methods: [POST], path: /v1/chat}]";

    #[test]
    fn a_call_is_reached_only_through_its_own_base_url() -> Result<()> {
        let s = services(ISSUES);
        let key = s.key.0.clone();
        let route = |method: &str, target: &str| s.route(method, target).map(|(svc, op, path, query)| (svc.name.clone(), op.path.clone(), path, query.to_owned()));
        let ok = route("GET", &format!("/{key}/GITHUB/user"))?;
        assert_eq!((ok.0.as_str(), ok.1.as_str(), ok.2.as_str()), ("GITHUB", "/user", "/user"));
        let ok = route("POST", &format!("/{key}/GITHUB/repos/a/b/issues/7/comments?page=2"))?;
        assert_eq!((ok.1.as_str(), ok.2.as_str(), ok.3.as_str()), ("/repos/*/*/issues/**", "/repos/a/b/issues/7/comments", "page=2"));
        assert!(route("GET", &format!("/{key}/GITHUB/repos/a/b/issues?state=open&per_page=50")).is_ok());
        assert!(route("POST", &format!("/{key}/MODEL/v1/chat")).is_ok());
        for (method, target) in [
            ("POST", format!("/{key}/GITHUB/user")),
            ("GET", format!("/{key}/GITHUB/users")),
            ("GET", format!("/{key}/GITHUB/user/")),
            ("DELETE", format!("/{key}/GITHUB/repos/a/b/issues")),
            ("GET", format!("/{key}/GITHUB/repos/a/issues")),
            ("GET", format!("/{key}/GITHUB/repos/a/b/pulls")),
            ("GET", format!("/{key}/GITHUB/repos/a/b/issues/../../../../user")),
            ("GET", format!("/{key}/GITHUB/repos/a/b/issues/%2e%2e/x")),
            ("GET", format!("/{key}/GITHUB/repos//b/issues")),
            ("GET", format!("/{key}/GITHUB/repos/a/b/issues?secret=1")),
            ("GET", format!("/{key}/GITHUB/repos/a/b/issues?state=open&secret=1")),
            ("GET", format!("/{key}/GITHUB/repos/a/b/issues?state=a b")),
            ("GET", format!("/{key}/GITHUB/user?page=1")),
            ("GET", format!("/{key}/OTHER/user")),
            ("GET", format!("/{key}x/GITHUB/user")),
            ("GET", "/GITHUB/user".to_owned()),
            ("GET", format!("/{}/GITHUB/user", "0".repeat(32))),
            ("GET", format!("/{key}/GITHUBX/user")),
            ("HEAD", format!("/{key}/GITHUB/user")),
            ("GET", format!("/{key}")),
            ("GET", format!("/{key}/")),
        ] {
            assert!(route(method, &target).is_err(), "{method} {target}");
        }
        // Reactivating issues a new base URL: the old one is dead.
        let mut s = s;
        let old = format!("/{key}/MODEL/v1/chat");
        s.activate()?;
        assert!(s.route("POST", &old).is_err());
        assert!(!serde_json::to_string(&s)?.contains(&s.key.0));
        Ok(())
    }

    #[test]
    fn an_escaped_path_is_canonical_when_it_reaches_the_host() -> Result<()> {
        let s = services(ISSUES);
        let key = s.key.0.clone();
        let path = |target: &str| s.route("GET", target).map(|(_, _, path, _)| path);
        assert_eq!(path(&format!("/{key}/GITHUB/repos/a/b/issues/my%20file"))?, "/repos/a/b/issues/my%20file");
        assert_eq!(path(&format!("/{key}/GITHUB/repos/a/b/issues/%41%2d"))?, "/repos/a/b/issues/A-");
        assert_eq!(path(&format!("/{key}/GITHUB/repos/%61/b/issues"))?, "/repos/a/b/issues");
        for target in ["repos/a%2Fb/issues", "repos/a/b/issues/x%2fy", "repos/a/b/issues/%2E%2e", "repos/a/b/issues/%00"] {
            assert!(path(&format!("/{key}/GITHUB/{target}")).is_err(), "{target}");
        }
        Ok(())
    }

    #[test]
    fn a_call_at_the_root_of_a_host_is_reached_with_or_without_a_slash() -> Result<()> {
        let s = services("services: [{name: ROOT, domain: api.example.org, operations: [{methods: [GET], path: '/'}]}]");
        let key = s.key.0.clone();
        assert_eq!(s.route("GET", &format!("/{key}/ROOT"))?.2, "/");
        assert_eq!(s.route("GET", &format!("/{key}/ROOT/"))?.2, "/");
        assert!(s.route("GET", &format!("/{key}/ROOT/x")).is_err());
        Ok(())
    }

    #[test]
    fn the_sandbox_gets_a_base_url_for_every_call_and_a_url_for_an_exact_one() -> Result<()> {
        let s = services(ISSUES);
        let mut env = BTreeMap::new();
        s.variables(4711, &mut env)?;
        let key = &s.key.0;
        assert_eq!(env["CDSBX_GITHUB_BASE"], format!("http://10.0.0.1:4711/{key}/GITHUB"));
        assert_eq!(env["CDSBX_MODEL_BASE"], format!("http://10.0.0.1:4711/{key}/MODEL"));
        assert_eq!(env["CDSBX_MODEL_URL"], format!("http://10.0.0.1:4711/{key}/MODEL/v1/chat"));
        assert!(!env.contains_key("CDSBX_GITHUB_URL"), "{env:?}");
        assert_eq!(s.credentials(), ["github"]);
        Ok(())
    }

    #[test]
    fn calls_are_checked_where_they_are_written() {
        for (text, needle) in [
            ("services: []", "1 to 32"),
            ("services: [{name: m, domain: a.example.org, operations: [{methods: [GET], path: /}]}]", "A-Z, 0-9 or _"),
            ("services: [{name: M, domain: '*.example.org', operations: [{methods: [GET], path: /}]}]", ""),
            ("services: [{name: M, domain: a.example.org, operations: []}]", "1 to 64 operations"),
            ("services: [{name: M, domain: a.example.org, operations: [{methods: [], path: /}]}]", "needs a method"),
            ("services: [{name: M, domain: a.example.org, operations: [{methods: [HEAD], path: /}]}]", "GET, POST, PUT, PATCH or DELETE"),
            ("services: [{name: M, domain: a.example.org, operations: [{methods: [GET], path: /a*}]}]", "whole segment"),
            ("services: [{name: M, domain: a.example.org, operations: [{methods: [GET], path: /, query: ['a b']}]}]", "query parameters"),
            ("services: [{name: M, domain: a.example.org, operations: [{methods: [GET], path: /, send: {Authorization: x}}]}]", "secret"),
            ("services: [{name: M, domain: a.example.org, credential: Bad, operations: [{methods: [GET], path: /}]}]", "credential name"),
            ("services: [{name: M, domain: a.example.org, operations: [{methods: [GET], path: /}]}, {name: M, domain: b.example.org, operations: [{methods: [GET], path: /}]}]", "duplicate call name"),
        ] {
            let services: Services = serde_yaml::from_str(text).unwrap();
            let error = services.validate().unwrap_err().to_string();
            assert!(error.contains(needle), "{text}: {error}");
        }
        assert!(serde_yaml::from_str::<Services>("services: [{name: M, domain: a.example.org, bearer: x, operations: []}]").is_err());
    }

    fn heads(text: &str) -> Vec<(String, Vec<u8>)> {
        text.lines()
            .map(|l| l.split_once(": ").unwrap())
            .map(|(n, v)| (n.to_owned(), v.as_bytes().to_vec()))
            .collect()
    }

    fn forwarded(text: &str, method: &str) -> Result<Forward> {
        let parsed = heads(text);
        let headers: Vec<httparse::Header<'_>> = parsed.iter().map(|(n, v)| httparse::Header { name: n, value: v }).collect();
        forward(&headers, method)
    }

    #[test]
    fn only_a_few_request_headers_are_forwarded() -> Result<()> {
        let f = forwarded("Accept: application/json\nContent-Type: application/json; charset=utf-8\nIf-None-Match: \"abc\"\nContent-Length: 12\nAuthorization: Bearer x\nCookie: a=b\nX-Other: 1", "POST")?;
        assert_eq!(
            f,
            Forward {
                accept: Some("application/json".into()),
                content_type: Some("application/json; charset=utf-8".into()),
                if_none_match: Some("\"abc\"".into()),
                length: 12
            }
        );
        for (text, method) in [
            ("Transfer-Encoding: chunked", "POST"),
            ("Expect: 100-continue", "POST"),
            ("Content-Length: 1\nContent-Length: 1", "POST"),
            ("Content-Length: 5", "GET"),
            ("Content-Length: 99999999", "POST"),
            ("Content-Type: not a type", "POST"),
            ("Accept: a\u{7f}", "GET"),
        ] {
            assert!(forwarded(text, method).is_err(), "{method} {text}");
        }
        Ok(())
    }

    #[test]
    fn the_request_the_host_sends_has_its_own_agent_and_the_calls_headers() -> Result<()> {
        let s = services(ISSUES);
        let operation = &s.services[0].operations[1];
        let f = Forward {
            accept: Some("text/plain".into()),
            content_type: None,
            ..Forward::default()
        };
        let headers = request_headers(operation, &f, true)?;
        assert_eq!(headers["user-agent"], USER_AGENT);
        // The call decides `Accept`; a body without a type is JSON.
        assert_eq!(headers["accept"], "application/vnd.github+json");
        assert_eq!(headers["content-type"], "application/json");
        let headers = request_headers(&s.services[0].operations[0], &f, false)?;
        assert_eq!(headers["accept"], "text/plain");
        assert!(!headers.contains_key("content-type") && !headers.contains_key("authorization"));
        Ok(())
    }

    #[test]
    fn the_answer_keeps_pagination_and_drops_the_rest() {
        let mut upstream = HeaderMap::new();
        for (name, value) in [
            ("content-type", "application/json; charset=utf-8"),
            ("link", "<https://api.github.com/repositories/1/issues?page=2>; rel=\"next\", <https://other.example/x>; rel=\"last\""),
            ("etag", "W/\"abc\""),
            ("x-ratelimit-remaining", "4999"),
            ("retry-after", "30"),
            ("set-cookie", "a=b"),
            ("location", "https://evil.example"),
            ("content-encoding", "gzip"),
            ("x-github-request-id", "1"),
        ] {
            upstream.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        let kept = answer_headers(&upstream, "api.github.com", "http://10.0.0.1:9/k/GITHUB");
        let names: Vec<&str> = kept.iter().map(|(n, _)| n.as_str()).collect();
        for name in ["content-type", "link", "etag", "x-ratelimit-remaining", "retry-after"] {
            assert!(names.contains(&name), "{name}: {names:?}");
        }
        assert_eq!(names.len(), 5, "{names:?}");
        let link = &kept.iter().find(|(n, _)| n == "link").unwrap().1;
        assert!(link.starts_with("<http://10.0.0.1:9/k/GITHUB/repositories/1/issues?page=2>"), "{link}");
        assert!(link.contains("https://other.example/x"), "{link}");
    }

    #[test]
    fn a_refusal_is_a_403_and_a_credential_that_cannot_be_had_is_a_502() {
        let refusal = |r: Refusal| status_of(&anyhow::Error::new(r));
        assert_eq!(refusal(Refusal::Unknown("x".into())), "403 Forbidden");
        assert_eq!(refusal(Refusal::Scope { name: "x".into(), request: "GET https://a.org/".into() }), "403 Forbidden");
        assert_eq!(refusal(Refusal::Missing { name: "x".into(), how: "set it".into() }), "502 Bad Gateway");
        assert_eq!(refusal(Refusal::Failed { name: "x".into(), why: "no".into() }), "502 Bad Gateway");
        assert_eq!(status_of(&anyhow::anyhow!("call route denied")), "403 Forbidden");
    }

    #[test]
    fn the_description_lists_every_operation_with_its_credential() {
        let mut lines = Vec::new();
        services(ISSUES).describe(&mut lines);
        assert_eq!(lines[1], "Call GITHUB: GET https://api.github.com/user with credential github");
        assert_eq!(lines[2], "Call GITHUB: GET|POST https://api.github.com/repos/*/*/issues/** with credential github");
        assert_eq!(lines[3], "Call MODEL: POST https://api.example.org/v1/chat");
    }
}
