//! Strict HTTP/1.x parsing for the broker. Anything ambiguous is refused rather than guessed.
use anyhow::{bail, ensure, Context, Result};
use std::io::{self, BufRead, Read, Write};

pub(crate) const MAX_HEAD: usize = 32 * 1024;
const MAX_RESPONSE_HEAD: usize = 64 * 1024;
const MAX_LINE: u64 = 4096;

/// Headers that belong to one hop, or that would let the guest steer the broker or upstream.
const HOP: &[&str] = &[
    "connection",
    "expect",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

pub(crate) fn read_head<R: BufRead>(reader: &mut R, limit: usize) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        ensure!(head.len() < limit, "header too long");
        let n = reader
            .by_ref()
            .take((limit - head.len()) as u64)
            .read_until(b'\n', &mut head)?;
        ensure!(n > 0, "closed request");
    }
    Ok(head)
}

fn tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

#[derive(Debug)]
pub(crate) struct Head {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl Head {
    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// A Host header is optional, but must not contradict the request target.
    pub fn check_host(&self, authority: &str) -> Result<()> {
        let mut hosts = self.values("host");
        if let Some(host) = hosts.next() {
            ensure!(host.eq_ignore_ascii_case(authority), "ambiguous host");
        }
        ensure!(hosts.next().is_none(), "ambiguous host");
        Ok(())
    }
}

pub(crate) fn parse_request(head: &[u8]) -> Result<Head> {
    let text = std::str::from_utf8(head).context("request is not UTF-8")?;
    let text = text
        .strip_suffix("\r\n\r\n")
        .context("incomplete request")?;
    let mut lines = text.split("\r\n");
    let mut request = lines.next().context("missing request")?.split(' ');
    let (Some(method), Some(target), Some(version), None) = (
        request.next(),
        request.next(),
        request.next(),
        request.next(),
    ) else {
        bail!("invalid request line")
    };
    ensure!(
        matches!(version, "HTTP/1.0" | "HTTP/1.1"),
        "invalid request line"
    );
    ensure!(
        !method.is_empty() && method.bytes().all(tchar),
        "invalid method"
    );
    ensure!(
        !target.is_empty() && target.bytes().all(|b| b > 0x20 && b < 0x7f),
        "invalid request target"
    );
    let mut headers = Vec::new();
    for line in lines {
        ensure!(
            !line.starts_with([' ', '\t']),
            "folded headers are not supported"
        );
        let (name, value) = line.split_once(':').context("malformed header")?;
        ensure!(
            !name.is_empty() && name.bytes().all(tchar),
            "invalid header name"
        );
        let value = value.trim_matches([' ', '\t']);
        ensure!(
            value
                .bytes()
                .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f)),
            "invalid header value"
        );
        headers.push((name.to_owned(), value.to_owned()));
    }
    ensure!(headers.len() <= 128, "too many headers");
    Ok(Head {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
    })
}

/// `HOST:PORT`, or `HOST` with a default port. The name is checked by the policy, not here, so
/// that refusals are logged as policy decisions.
pub(crate) fn authority(text: &str, default: Option<u16>) -> Result<(String, u16)> {
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) if !host.ends_with(':') => {
            ensure!(
                (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit()),
                "invalid port"
            );
            let port: u16 = port.parse().context("invalid port")?;
            ensure!(port != 0, "invalid port");
            (host, port)
        }
        Some(_) => bail!("invalid authority"),
        None => (text, default.context("the port must be explicit")?),
    };
    ensure!(!host.is_empty(), "missing host");
    Ok((host.to_ascii_lowercase(), port))
}

#[derive(Debug)]
pub(crate) struct Absolute {
    pub host: String,
    pub port: u16,
    pub authority: String,
    /// Path and query exactly as the client sent them, starting with `/`.
    pub path: String,
}

pub(crate) fn absolute(target: &str) -> Result<Absolute> {
    let lower = target.get(..8).unwrap_or(target).to_ascii_lowercase();
    if lower.starts_with("https://") {
        bail!("use CONNECT for HTTPS");
    }
    ensure!(
        lower.starts_with("http://"),
        "only absolute http:// URLs are proxied"
    );
    let rest = &target[7..];
    ensure!(!rest.contains('#'), "fragments are not allowed");
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority_text, path) = rest.split_at(end);
    let path = match path.chars().next() {
        None => "/".to_owned(),
        Some('?') => format!("/{path}"),
        _ => path.to_owned(),
    };
    let (host, port) = authority(authority_text, Some(80))?;
    Ok(Absolute {
        host,
        port,
        authority: authority_text.to_owned(),
        path,
    })
}

fn hex(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|d| d as u8)
}

/// The path without its query, with unreserved percent-escapes decoded. `None` when the path is
/// ambiguous: encoded separators, dot segments, empty segments or backslashes.
pub(crate) fn canonical_path(raw: &str) -> Option<String> {
    let path = raw.split_once('?').map_or(raw, |(p, _)| p);
    if !path.starts_with('/') || path.contains('\\') {
        return None;
    }
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (hi, lo) = (hex(*bytes.get(i + 1)?)?, hex(*bytes.get(i + 2)?)?);
            let value = hi << 4 | lo;
            if value.is_ascii_alphanumeric() || b"-._~".contains(&value) {
                out.push(char::from(value));
            } else if value == b'/' || value == b'\\' || !(0x20..0x7f).contains(&value) {
                return None;
            } else {
                out.push_str(&format!("%{value:02X}"));
            }
            i += 3;
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    let segments: Vec<&str> = out[1..].split('/').collect();
    for (k, segment) in segments.iter().enumerate() {
        if matches!(*segment, "." | "..") || (segment.is_empty() && k + 1 != segments.len()) {
            return None;
        }
    }
    Some(out)
}

pub(crate) fn check_pattern(pattern: &str) -> Result<()> {
    ensure!(
        pattern.starts_with('/') && pattern.len() <= 1024,
        "path {pattern:?} must start with / and be at most 1024 characters"
    );
    let base = pattern.strip_suffix('*').unwrap_or(pattern);
    ensure!(
        base.bytes()
            .all(|b| b > 0x20 && b < 0x7f && !b"?#%*\\".contains(&b)),
        "path {pattern:?} may contain '*' only at the end, and no '?', '#', '%' or '\\'"
    );
    ensure!(
        canonical_path(base).as_deref() == Some(base),
        "path {pattern:?} must not contain dot segments or empty segments"
    );
    Ok(())
}

/// `/x` matches exactly; `/x/*` matches everything that starts with `/x/`.
pub(crate) fn pattern_matches(pattern: &str, path: &str, case_insensitive: bool) -> bool {
    let (base, prefix) = match pattern.strip_suffix('*') {
        Some(base) => (base, true),
        None => (pattern, false),
    };
    let head = if prefix {
        path.get(..base.len())
    } else {
        Some(path)
    };
    head.is_some_and(|head| {
        if case_insensitive {
            head.eq_ignore_ascii_case(base)
        } else {
            head == base
        }
    })
}

/// Spellings that common servers treat as the same resource, so deny rules cannot be sidestepped
/// with matrix parameters or a trailing slash.
pub(crate) fn deny_variants(path: &str) -> Vec<String> {
    let stripped = path
        .split('/')
        .map(|s| s.split(';').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("/");
    let mut variants = vec![path.to_owned(), stripped];
    for i in 0..variants.len() {
        let trimmed = variants[i].trim_end_matches('/');
        if !trimmed.is_empty() {
            variants.push(trimmed.to_owned());
        }
    }
    variants
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Body {
    None,
    Length(u64),
    Chunked,
}

pub(crate) fn body(head: &Head) -> Result<Body> {
    let te: Vec<&str> = head.values("transfer-encoding").collect();
    let cl: Vec<&str> = head.values("content-length").collect();
    match (te.as_slice(), cl.as_slice()) {
        ([], []) => Ok(Body::None),
        ([], [length]) => {
            ensure!(
                (1..=15).contains(&length.len()) && length.bytes().all(|b| b.is_ascii_digit()),
                "invalid Content-Length"
            );
            Ok(Body::Length(length.parse()?))
        }
        ([coding], []) if coding.eq_ignore_ascii_case("chunked") => Ok(Body::Chunked),
        ([_], []) => bail!("unsupported Transfer-Encoding"),
        _ => bail!("ambiguous message framing"),
    }
}

/// The origin-form request that goes upstream: one request, then the connection closes.
pub(crate) fn origin_request(head: &Head, target: &Absolute) -> Result<Vec<u8>> {
    head.check_host(&target.authority)?;
    let listed: Vec<String> = head
        .values("connection")
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_ascii_lowercase())
        .collect();
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        head.method, target.path, target.authority
    );
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if !HOP.contains(&lower.as_str()) && !listed.contains(&lower) {
            out += &format!("{name}: {value}\r\n");
        }
    }
    out += "Connection: close\r\n\r\n";
    Ok(out.into_bytes())
}

fn line<R: BufRead>(from: &mut R) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    from.by_ref().take(MAX_LINE).read_until(b'\n', &mut line)?;
    ensure!(line.ends_with(b"\r\n"), "invalid chunked body");
    Ok(line)
}

/// Forwards exactly one request body, so that nothing after it reaches the upstream server.
pub(crate) fn copy_body<R: BufRead, W: Write>(body: &Body, from: &mut R, to: &mut W) -> Result<()> {
    match *body {
        Body::None => {}
        Body::Length(n) => {
            ensure!(
                io::copy(&mut from.by_ref().take(n), to)? == n,
                "truncated body"
            );
        }
        Body::Chunked => loop {
            let size_line = line(from)?;
            let text = &size_line[..size_line.len() - 2];
            let digits = text.split(|&b| b == b';').next().unwrap_or_default();
            ensure!(
                (1..=15).contains(&digits.len()) && digits.iter().all(u8::is_ascii_hexdigit),
                "invalid chunk size"
            );
            let size = u64::from_str_radix(std::str::from_utf8(digits)?, 16)?;
            to.write_all(&size_line)?;
            if size == 0 {
                loop {
                    let trailer = line(from)?;
                    to.write_all(&trailer)?;
                    if trailer == b"\r\n" {
                        return Ok(());
                    }
                    let name = trailer.split(|&b| b == b':').next().unwrap_or_default();
                    ensure!(
                        trailer.contains(&b':')
                            && !name.is_empty()
                            && name.iter().all(|&b| tchar(b)),
                        "invalid trailer"
                    );
                }
            }
            ensure!(
                io::copy(&mut from.by_ref().take(size), to)? == size,
                "truncated chunk"
            );
            let mut end = [0; 2];
            from.read_exact(&mut end)?;
            ensure!(&end == b"\r\n", "invalid chunk terminator");
            to.write_all(&end)?;
        },
    }
    Ok(())
}

/// The upstream response head with its connection headers replaced by `Connection: close`.
pub(crate) fn response_head<R: BufRead>(from: &mut R) -> Result<Vec<u8>> {
    let head = read_head(from, MAX_RESPONSE_HEAD)?;
    let mut lines = head[..head.len() - 4].split(|&b| b == b'\n');
    let status = lines.next().context("missing status")?;
    ensure!(status.starts_with(b"HTTP/1."), "invalid upstream response");
    let lines: Vec<&[u8]> = lines.map(|l| l.strip_suffix(b"\r").unwrap_or(l)).collect();
    let name = |l: &[u8]| {
        String::from_utf8_lossy(l.split(|&b| b == b':').next().unwrap_or_default())
            .trim()
            .to_ascii_lowercase()
    };
    let listed: Vec<String> = lines
        .iter()
        .filter(|l| name(l) == "connection")
        .flat_map(|l| {
            let value = l.splitn(2, |&b| b == b':').nth(1).unwrap_or_default();
            String::from_utf8_lossy(value)
                .split(',')
                .map(|v| v.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect();
    let mut out = status.strip_suffix(b"\r").unwrap_or(status).to_vec();
    out.extend_from_slice(b"\r\n");
    for l in lines {
        let n = name(l);
        if !matches!(n.as_str(), "connection" | "keep-alive" | "proxy-connection")
            && !listed.contains(&n)
        {
            out.extend_from_slice(l);
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn requests_are_parsed_strictly() {
        let head = parse_request(
            b"GET http://Example.org:8080/a?b=1 HTTP/1.1\r\nHost: Example.org:8080\r\nX: y\r\n\r\n",
        )
        .unwrap();
        let target = absolute(&head.target).unwrap();
        assert_eq!((target.host.as_str(), target.port), ("example.org", 8080));
        assert_eq!(target.path, "/a?b=1");
        assert!(head.check_host(&target.authority).is_ok());
        let out = String::from_utf8(origin_request(&head, &target).unwrap()).unwrap();
        assert_eq!(
            out,
            "GET /a?b=1 HTTP/1.1\r\nHost: Example.org:8080\r\nX: y\r\nConnection: close\r\n\r\n"
        );
        for bad in [
            &b"GET http://a.org/ HTTP/1.1\r\n x: folded\r\n\r\n"[..],
            b"GET  http://a.org/ HTTP/1.1\r\n\r\n",
            b"GET http://a.org/ HTTP/2\r\n\r\n",
            b"GET http://a.org/ HTTP/1.1\r\nBad Name: x\r\n\r\n",
            b"GET http://a.org/ HTTP/1.1\r\nX: a\x01b\r\n\r\n",
        ] {
            assert!(
                parse_request(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(absolute("https://a.org/").is_err());
        assert!(absolute("/relative").is_err());
        assert!(absolute("http://a.org/#frag").is_err());
        assert_eq!(absolute("http://a.org").unwrap().path, "/");
        assert_eq!(absolute("http://a.org?x").unwrap().path, "/?x");
        let mismatch = parse_request(b"GET http://a.org/ HTTP/1.1\r\nHost: b.org\r\n\r\n").unwrap();
        assert!(origin_request(&mismatch, &absolute(&mismatch.target).unwrap()).is_err());
    }

    #[test]
    fn hop_headers_and_listed_headers_are_dropped() {
        let head = parse_request(
            b"POST http://a.org/x HTTP/1.1\r\nConnection: keep-alive, X-Secret\r\nX-Secret: 1\r\nProxy-Authorization: Basic x\r\nUpgrade: websocket\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
        )
        .unwrap();
        let out =
            String::from_utf8(origin_request(&head, &absolute(&head.target).unwrap()).unwrap())
                .unwrap();
        assert_eq!(
            out,
            "POST /x HTTP/1.1\r\nHost: a.org\r\nContent-Length: 3\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn paths_are_canonical_or_refused() {
        assert_eq!(
            canonical_path("/a/%7Euser/%41?q=%2F").as_deref(),
            Some("/a/~user/A")
        );
        assert_eq!(canonical_path("/a%20b/").as_deref(), Some("/a%20b/"));
        assert_eq!(canonical_path("/").as_deref(), Some("/"));
        for bad in [
            "/a/../b",
            "/a/%2e%2E/b",
            "/a%2Fb",
            "/a//b",
            "/a/./b",
            "/a\\b",
            "a",
            "/%zz",
            "/%2",
        ] {
            assert_eq!(canonical_path(bad), None, "{bad}");
        }
        assert!(pattern_matches("/v1/*", "/v1/models", false));
        assert!(!pattern_matches("/v1/*", "/v1", false));
        assert!(!pattern_matches("/v1/*", "/V1/models", false));
        assert!(pattern_matches("/v1/*", "/V1/models", true));
        assert!(pattern_matches("/health", "/health", false));
        assert!(!pattern_matches("/health", "/healthz", false));
        assert!(deny_variants("/admin;jsessionid=1/").contains(&"/admin".to_owned()));
        for bad in ["v1", "/a*b", "/a?", "/a/../b", "/a//b", "/%41"] {
            assert!(check_pattern(bad).is_err(), "{bad}");
        }
        assert!(check_pattern("/v1/*").is_ok() && check_pattern("/*").is_ok());
    }

    #[test]
    fn bodies_are_framed_exactly() {
        let framing = |raw: &[u8]| body(&parse_request(raw).unwrap());
        assert!(framing(
            b"POST http://a.org/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n"
        )
        .is_err());
        assert!(framing(b"POST http://a.org/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
        assert!(framing(
            b"POST http://a.org/ HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        )
        .is_err());
        assert!(framing(b"POST http://a.org/ HTTP/1.1\r\nContent-Length: -1\r\n\r\n").is_err());

        let mut input = BufReader::new(&b"abcSMUGGLED"[..]);
        let mut out = Vec::new();
        copy_body(&Body::Length(3), &mut input, &mut out).unwrap();
        assert_eq!(out, b"abc");

        let chunked = b"3;x=y\r\nabc\r\n0\r\nT: 1\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n";
        let mut input = BufReader::new(&chunked[..]);
        let mut out = Vec::new();
        copy_body(&Body::Chunked, &mut input, &mut out).unwrap();
        assert_eq!(out, b"3;x=y\r\nabc\r\n0\r\nT: 1\r\n\r\n");
        for bad in [&b"x\r\n"[..], b"3\r\nabcd\r\n", b"3\nabc\r\n0\r\n\r\n"] {
            assert!(copy_body(&Body::Chunked, &mut BufReader::new(bad), &mut Vec::new()).is_err());
        }
    }

    #[test]
    fn responses_close_the_connection() {
        let raw = b"HTTP/1.1 200 OK\r\nConnection: keep-alive, X-Hop\r\nKeep-Alive: timeout=5\r\nX-Hop: 1\r\nContent-Length: 2\r\n\r\nhi";
        let mut input = BufReader::new(&raw[..]);
        let head = response_head(&mut input).unwrap();
        assert_eq!(
            head,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
        );
        let mut rest = Vec::new();
        input.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"hi");
        assert!(response_head(&mut BufReader::new(&b"SSH-2.0\r\n\r\n"[..])).is_err());
    }
}
