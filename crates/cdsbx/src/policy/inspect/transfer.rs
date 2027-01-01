//! Inspect one HTTP/1.1 exchange. Rebuild both heads and finish all checks on each body
//! before releasing any part of that message to the other side.
use super::{check_route, http, media_type, BrokerRule, Content, Inspection, FORWARDED};
use crate::credentials::{self, Present, Refusal};
use anyhow::{ensure, Context, Result};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
};

type Fields<'a> = BTreeMap<String, &'a str>;

fn fields(head: &http::Head) -> Result<Fields<'_>> {
    let mut fields = Fields::new();
    for (name, value) in &head.headers {
        let name = name.to_ascii_lowercase();
        ensure!(
            fields.insert(name, value.as_str()).is_none(),
            "duplicate inspection header"
        );
    }
    ensure!(
        !fields.contains_key("upgrade")
            && !fields.contains_key("trailer")
            && !fields.contains_key("content-range")
            && fields
                .get("content-encoding")
                .is_none_or(|s| s.eq_ignore_ascii_case("identity")),
        "unsupported inspection coding or partial message"
    );
    Ok(fields)
}

fn mime(fields: &Fields<'_>) -> Result<String> {
    let Some(value) = fields.get("content-type") else {
        return Ok(String::new());
    };
    let mime = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    ensure!(
        media_type(&mime)
            && !value.contains(',')
            && value.bytes().all(|b| (0x20..0x7f).contains(&b)),
        "invalid Content-Type"
    );
    Ok(mime)
}

fn check_request(
    rule: &BrokerRule,
    inspection: &Inspection,
    host: &str,
    port: u16,
    head: &http::Head,
    fields: &Fields<'_>,
    mime: &str,
) -> Result<()> {
    let authority = fields.get("host").context("missing Host")?;
    ensure!(
        (port == 443 && authority.eq_ignore_ascii_case(host))
            || authority.eq_ignore_ascii_case(&format!("{host}:{port}")),
        "Host differs from CONNECT"
    );
    ensure!(
        !fields.contains_key("expect")
            && !fields.contains_key("range")
            && fields.get("connection").is_none_or(|v| {
                v.eq_ignore_ascii_case("close") || v.eq_ignore_ascii_case("keep-alive")
            }),
        "unsupported request options"
    );
    check_route(rule, &head.method, &head.target, Some(mime))?;
    if let Some(headers) = &inspection.headers {
        ensure!(
            headers
                .require
                .iter()
                .all(|(n, v)| fields.get(&n.to_ascii_lowercase()) == Some(&v.as_str()))
                && headers
                    .deny
                    .iter()
                    .all(|n| !fields.contains_key(&n.to_ascii_lowercase())),
            "inspection header policy denied"
        );
    }
    if inspection.inject.is_some() {
        // What a guest sends on its own could shadow or reveal a credential; only the host adds them.
        ensure!(
            port == 443
                && !fields.contains_key("authorization")
                && !fields.contains_key("proxy-authorization")
                && !fields.contains_key("cookie"),
            "credential request denied"
        );
    }
    Ok(())
}

fn body(
    from: &mut impl BufRead,
    framing: &http::Body,
    limit: u64,
    types: &[String],
    mime: &str,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut append = |from: &mut _, size: u64| -> Result<()> {
        ensure!(
            size <= limit - bytes.len() as u64,
            "inspection body too large"
        );
        ensure!(
            size == 0 || types.is_empty() || types.iter().any(|t| t.eq_ignore_ascii_case(mime)),
            "inspection content type denied"
        );
        http::copy_body(&http::Body::Length(size), from, &mut bytes)
    };
    match framing {
        http::Body::None => {}
        http::Body::Length(length) => append(from, *length)?,
        http::Body::Chunked => {
            // Do not relay extensions, trailers or chunk framing. The next hop sees a single
            // Content-Length and cannot reinterpret the chunk boundaries or pipelined bytes.
            let mut chunks = 0;
            loop {
                let mut line = Vec::new();
                from.by_ref().take(18).read_until(b'\n', &mut line)?;
                let digits = line.strip_suffix(b"\r\n").context("invalid chunk")?;
                ensure!(
                    !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit),
                    "invalid chunk length"
                );
                let size = u64::from_str_radix(std::str::from_utf8(digits)?, 16)?;
                chunks += 1;
                ensure!(chunks <= 65536, "too many chunks");
                append(from, size)?;
                let mut end = [0; 2];
                from.read_exact(&mut end)?;
                ensure!(end == *b"\r\n", "invalid chunk terminator or trailers");
                if size == 0 {
                    break;
                }
            }
        }
    }
    Ok(bytes)
}

fn executable_name(name: &str) -> bool {
    let Some((_, ext)) = name.trim_end_matches(['.', ' ', '/']).rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "dll"
            | "msi"
            | "msp"
            | "com"
            | "scr"
            | "sys"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "hta"
            | "lnk"
            | "sh"
            | "jar"
            | "class"
            | "apk"
            | "appimage"
            | "wasm"
    )
}

fn check_download(path: &str, fields: &Fields<'_>, mime: &str, data: &[u8]) -> Result<()> {
    if let Some(disposition) = fields
        .get("content-disposition")
        .filter(|d| d.contains(';'))
    {
        // Only an unambiguous ASCII filename is supported, not encoded or multiple names.
        let (_, param) = disposition
            .split_once(';')
            .context("unsupported Content-Disposition")?;
        let (key, name) = param.trim().split_once('=').context("invalid filename")?;
        let name = name.trim_matches('"');
        ensure!(
            key.eq_ignore_ascii_case("filename")
                && !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && !executable_name(name),
            "download filename denied"
        );
    }
    let executable_type = matches!(
        mime,
        "application/x-dosexec"
            | "application/x-msdownload"
            | "application/x-msdos-program"
            | "application/vnd.microsoft.portable-executable"
            | "application/x-executable"
            | "application/x-pie-executable"
            | "application/x-sharedlib"
            | "application/x-mach-binary"
            | "application/x-sh"
            | "application/x-shellscript"
            | "application/java-archive"
            | "application/java-vm"
            | "application/wasm"
            | "application/vnd.android.package-archive"
    );
    let signatures: &[&[u8]] = &[
        b"MZ",
        b"\x7fELF",
        b"#!",
        b"\0asm",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    ];
    ensure!(
        !executable_name(path)
            && !executable_type
            && !signatures.iter().any(|s| data.starts_with(s)),
        "executable download denied"
    );
    Ok(())
}

fn response(
    from: &mut impl BufRead,
    guest: &mut impl Write,
    request: &http::Head,
    content: &Content,
    charge: &dyn Fn(usize, bool) -> std::io::Result<()>,
) -> Result<(u16, u64)> {
    let raw = http::read_head(from, 64 * 1024)?;
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut headers);
    ensure!(
        raw.starts_with(b"HTTP/1.1 ")
            && response.parse(&raw)? == httparse::Status::Complete(raw.len())
            && response.version == Some(1)
            && raw
                .windows(2)
                .all(|pair| pair[1] != b'\n' || pair[0] == b'\r'),
        "invalid upstream HTTP/1.1 response"
    );
    let status = response.code.context("missing response status")?;
    ensure!(
        matches!(status, 200..=299 | 400..=599) && status != 206,
        "interim, partial or redirect response refused"
    );
    let head = http::Head {
        method: String::new(),
        target: String::new(),
        headers: response
            .headers
            .iter()
            .map(|h| Ok((h.name.to_owned(), std::str::from_utf8(h.value)?.to_owned())))
            .collect::<Result<_>>()?,
    };
    let fields = fields(&head)?;
    let mime = mime(&fields)?;
    let framing = http::body(&head)?;
    let bytes = if request.method == "HEAD" {
        Vec::new()
    } else if matches!(status, 204 | 205) {
        ensure!(
            matches!(framing, http::Body::None | http::Body::Length(0)),
            "unexpected response body"
        );
        Vec::new()
    } else {
        ensure!(framing != http::Body::None, "missing response length");
        body(
            from,
            &framing,
            content.max_download_bytes,
            &content.download_types,
            &mime,
        )?
    };
    if content.block_executables && !bytes.is_empty() {
        check_download(
            request.target.split('?').next().unwrap_or_default(),
            &fields,
            &mime,
            &bytes,
        )?;
    }
    charge(bytes.len(), false)?;
    write!(
        guest,
        "HTTP/1.1 {status} Inspected\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n"
    )?;
    if let Some(value) = fields.get("content-type") {
        write!(guest, "Content-Type: {value}\r\n")?;
    }
    if status != 204 {
        write!(guest, "Content-Length: {}\r\n", bytes.len())?;
    }
    guest.write_all(b"\r\n")?;
    guest.write_all(&bytes)?;
    guest.flush()?;
    Ok((status, bytes.len() as u64))
}

/// What the guest is told when the credential a rule names could not be presented: the reason, which holds no secret.
fn refuse(guest: &mut impl Write, refusal: &Refusal) -> std::io::Result<()> {
    let text = format!("cdsbx: {refusal}\n");
    write!(
        guest,
        "HTTP/1.1 {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n{text}",
        refusal.status(),
        text.len()
    )?;
    guest.flush()
}

/// A header a credential adds is a token and a printable value; nothing here can end a header or start a body.
fn sendable(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        && value.bytes().all(|b| (0x20..0x7f).contains(&b))
}

pub(super) fn exchange<U: Read + Write>(
    rule: &BrokerRule,
    host: &str,
    port: u16,
    guest: &mut (impl BufRead + Write),
    charge: &dyn Fn(usize, bool) -> std::io::Result<()>,
    credentials: &dyn Present,
    connect: impl FnOnce() -> Result<U>,
) -> Result<(u64, u64)> {
    let inspection = rule.inspection.as_ref().context("inspection not enabled")?;
    let defaults = Content::default();
    let content = inspection.content.as_ref().unwrap_or(&defaults);
    let raw = http::read_head(guest, http::MAX_HEAD)?;
    ensure!(
        raw.split(|&b| b == b'\n')
            .next()
            .is_some_and(|s| s.ends_with(b" HTTP/1.1\r")),
        "inspection needs HTTP/1.1"
    );
    let request = http::parse_request(&raw)?;
    let fields = fields(&request)?;
    let mime = mime(&fields)?;
    check_request(rule, inspection, host, port, &request, &fields, &mime)?;
    let framing = http::body(&request)?;
    ensure!(
        !matches!(request.method.as_str(), "GET" | "HEAD")
            || matches!(framing, http::Body::None | http::Body::Length(0)),
        "unexpected request body"
    );
    let bytes = body(
        guest,
        &framing,
        content.max_upload_bytes,
        &content.upload_types,
        &mime,
    )?;
    let upload = bytes.len() as u64;
    charge(bytes.len(), true)?;
    // What is sent is the path that was checked, in its canonical form.
    let path = http::canonical_path(&request.target).context("inspection path denied")?;
    let target = match request.target.split_once('?') {
        Some((_, query)) => format!("{path}?{query}"),
        None => path.clone(),
    };
    // Ask before connecting: a credential that cannot be had never costs an upstream connection.
    let presented = match &inspection.inject {
        Some(inject) => {
            let asked = credentials::Request {
                method: &request.method,
                host,
                path: &path,
            };
            match credentials.present(&inject.credential, &asked) {
                Ok(presented) => Some((inject.credential.as_str(), presented)),
                Err(refusal) => {
                    let _ = refuse(guest, &refusal);
                    return Err(refusal.into());
                }
            }
        }
        None => None,
    };
    let mut upstream = connect()?;
    let authority = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    write!(
        upstream,
        "{} {target} HTTP/1.1\r\nHost: {authority}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        request.method
    )?;
    let added = |name: &str| {
        presented
            .as_ref()
            .is_some_and(|(_, p)| p.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)))
    };
    for name in FORWARDED {
        if let Some(value) = fields.get(*name).filter(|_| !added(name)) {
            write!(upstream, "{name}: {value}\r\n")?;
        }
    }
    if let Some((_, presented)) = &presented {
        for (name, value) in &presented.headers {
            ensure!(sendable(name, value), "credential header refused");
            write!(upstream, "{name}: {}\r\n", value.as_str())?;
        }
    }
    write!(upstream, "Content-Length: {upload}\r\n\r\n")?;
    upstream.write_all(&bytes)?;
    upstream.flush()?;
    drop(bytes);
    let (status, download) = response(
        &mut BufReader::new(upstream),
        guest,
        &request,
        content,
        charge,
    )?;
    if let Some((name, _)) = presented.filter(|_| status == 401) {
        // What was presented may have been revoked: the next request asks again.
        credentials.reject(name);
    }
    Ok((upload, download))
}
