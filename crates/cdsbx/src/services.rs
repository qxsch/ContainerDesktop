//! Fixed HTTPS operations for clients with a configurable API URL. No TLS interception.
use anyhow::{ensure, Context, Result};
use reqwest::{blocking::Client, header::HeaderValue, redirect, Method};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, BufReader, Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub domain: String,
    pub path: String,
    pub method: String,
    pub bearer: Option<String>,
}

impl Service {
    pub fn credential_target(&self) -> Result<Option<String>> {
        let Some(alias) = &self.bearer else {
            return Ok(None);
        };
        crate::store::valid(alias)?;
        // Credential Manager target matching is case-insensitive; hash the case-sensitive route.
        Ok(Some(format!(
            "cdsbx:{alias}:{}",
            crate::plan_id(&(&self.domain, &self.path, &self.method))?
        )))
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty()
                && self.name.len() <= 48
                && self
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit()),
            "service name must use A-Z, 0-9 or _"
        );
        crate::Policy::Allowlist(vec![self.domain.clone()]).validate()?;
        ensure!(
            !self.domain.contains('*') && self.domain == self.domain.to_ascii_lowercase(),
            "service needs an exact lowercase DNS name"
        );
        ensure!(
            matches!(self.method.as_str(), "GET" | "POST"),
            "service method must be GET or POST"
        );
        ensure!(
            self.path.starts_with('/')
                && !self.path.contains("//")
                && !self
                    .path
                    .split('/')
                    .any(|segment| matches!(segment, "." | ".."))
                && self
                    .path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b)),
            "use an exact absolute API path without query or escapes"
        );
        self.credential_target()?;
        Ok(())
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

impl Services {
    pub fn new(services: Vec<Service>) -> Self {
        Self {
            services,
            key: Capability::default(),
        }
    }
    pub(crate) fn describe(&self, lines: &mut Vec<String>) {
        lines.push("No tunnel: the host performs only these HTTPS operations".into());
        for s in &self.services {
            lines.push(format!(
                "Service {}: {} https://{}{}{}",
                s.name,
                s.method,
                s.domain,
                s.path,
                s.bearer
                    .as_ref()
                    .map(|alias| format!(" with bearer credential {alias}"))
                    .unwrap_or_default()
            ));
        }
    }
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (1..=32).contains(&self.services.len()),
            "specify 1..32 HTTPS services"
        );
        for (i, item) in self.services.iter().enumerate() {
            item.validate()?;
            ensure!(
                !self.services[..i].iter().any(|s| s.name == item.name),
                "duplicate service name"
            );
        }
        Ok(())
    }
    pub(crate) fn activate(&mut self) -> Result<()> {
        self.validate()?;
        self.key = Capability(format!(
            "{:032x}",
            u128::from_le_bytes(crate::machine::random()?)
        ));
        Ok(())
    }
    pub(crate) fn variables(&self, port: u16, env: &mut BTreeMap<String, String>) -> Result<()> {
        ensure!(!self.key.0.is_empty(), "missing service grant");
        for service in &self.services {
            env.insert(
                format!("CDSBX_{}_URL", service.name),
                format!(
                    "http://10.0.0.1:{port}/{}/{}{}",
                    self.key.0, service.name, service.path
                ),
            );
        }
        Ok(())
    }
    fn route(&self, method: &str, path: &str) -> Result<&Service> {
        ensure!(!self.key.0.is_empty(), "inactive service");
        self.services
            .iter()
            .find(|service| {
                service.method == method
                    && path == format!("/{}/{}{}", self.key.0, service.name, service.path)
            })
            .context("service route denied")
    }
    pub(crate) fn serve(&self, mut client: BufReader<TcpStream>, head: &[u8]) -> Result<()> {
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut request = httparse::Request::new(&mut headers);
        ensure!(
            request.parse(head)? == httparse::Status::Complete(head.len()),
            "invalid service request"
        );
        let method = request.method.context("missing method")?;
        let service = self.route(method, request.path.context("missing path")?)?;
        let mut length = None;
        for header in request.headers.iter() {
            ensure!(
                !header.name.eq_ignore_ascii_case("transfer-encoding")
                    && !header.name.eq_ignore_ascii_case("expect"),
                "service needs a fixed-length body"
            );
            if header.name.eq_ignore_ascii_case("content-length") {
                ensure!(length.is_none(), "duplicate content length");
                length = Some(std::str::from_utf8(header.value)?.parse::<usize>()?);
            }
        }
        let length = length.unwrap_or_default();
        ensure!(
            length <= 4 * 1024 * 1024 && (length == 0 || method == "POST"),
            "invalid service body size"
        );
        let mut body = vec![0; length];
        client.read_exact(&mut body)?;
        let addresses = (format!("{}.", service.domain), 443)
            .to_socket_addrs()?
            .filter(|s| s.is_ipv4())
            .collect::<Vec<_>>();
        ensure!(
            !addresses.is_empty()
                && addresses.iter().all(
                    |s| matches!(s.ip(), std::net::IpAddr::V4(ip) if crate::policy::public(ip))
                ),
            "service requires public IPv4"
        );
        let url = reqwest::Url::parse(&format!("https://{}{}", service.domain, service.path))?;
        ensure!(
            url.domain() == Some(service.domain.as_str()) && url.path() == service.path,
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
        let mut call = remote.request(Method::from_bytes(method.as_bytes())?, url);
        if let Some(target) = service.credential_target()? {
            let secret = credential(&target)?;
            let auth = Zeroizing::new(format!("Bearer {}", secret.as_str()));
            let mut value = HeaderValue::from_str(&auth)?;
            value.set_sensitive(true);
            call = call.header("authorization", value);
        }
        if method == "POST" {
            call = call.header("content-type", "application/json").body(body);
        }
        let mut response = call.send()?;
        ensure!(
            !response.status().is_redirection(),
            "service redirects blocked"
        );
        let output = client.get_mut();
        write!(output, "HTTP/1.1 {} Service\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n\r\n", response.status().as_u16())?;
        io::copy(&mut response, output)?;
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) fn credential(target: &str) -> Result<Zeroizing<String>> {
    use windows_sys::Win32::Security::Credentials::{CredFree, CredReadW, CRED_TYPE_GENERIC};
    let wide: Vec<_> = target.encode_utf16().chain([0]).collect();
    let mut ptr = std::ptr::null_mut();
    // CredReadW allocates one block. Copy the generic UTF-16 password before releasing it.
    let bytes = unsafe {
        if CredReadW(wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) == 0 {
            return Err(io::Error::last_os_error())
                .context("cannot open scoped Windows credential");
        }
        let entry = &*ptr;
        let data = if entry.CredentialBlobSize == 0 || entry.CredentialBlob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(entry.CredentialBlob, entry.CredentialBlobSize as usize)
                .to_vec()
        };
        CredFree(ptr.cast());
        Zeroizing::new(data)
    };
    ensure!(
        !bytes.is_empty() && bytes.len() % 2 == 0,
        "expected a Windows generic password"
    );
    let wide = Zeroizing::new(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect::<Vec<_>>(),
    );
    let secret = Zeroizing::new(String::from_utf16(&wide)?);
    ensure!(
        secret.bytes().all(|b| b.is_ascii_graphic()),
        "expected a bearer token"
    );
    Ok(secret)
}

#[cfg(not(windows))]
pub(crate) fn credential(_: &str) -> Result<Zeroizing<String>> {
    anyhow::bail!("Windows Credential Manager required")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capability_is_ephemeral_and_scoped_to_one_operation() -> Result<()> {
        let mut services: Services = serde_yaml::from_str("services: [{name: MODEL, domain: api.example.org, method: POST, path: /v1/model, bearer: dev}]")?;
        services.activate()?;
        let path = format!("/{}/MODEL/v1/model", services.key.0);
        let id = services.route("POST", &path)?.credential_target()?;
        assert!(services.route("GET", &path).is_err());
        assert!(services.route("POST", &format!("{path}?query")).is_err());
        assert!(!serde_json::to_string(&services)?.contains(&services.key.0));
        services.activate()?;
        assert!(services.route("POST", &path).is_err());
        services.services[0].path.push_str("/other");
        assert_ne!(id, services.services[0].credential_target()?);
        Ok(())
    }
}
