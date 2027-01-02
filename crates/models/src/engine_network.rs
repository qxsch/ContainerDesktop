//! Proxies and CA certificates of the built-in engine (full edition). Kept on the data disk, so they outlive updates.

use serde::{Deserialize, Serialize};

/// What the engine and, on Windows, new containers use to reach the network.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct EngineNetwork {
    /// For plain HTTP, such as `http://proxy.corp.example:8080`. Empty for none.
    pub http_proxy: String,
    /// For HTTPS, usually the same proxy.
    pub https_proxy: String,
    /// Hosts, domains (`.corp.example`), IP ranges (`10.0.0.0/8`) and `*`, separated by commas.
    pub no_proxy: String,
    /// New containers get `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, unless they set their own.
    pub container_proxy: bool,
    /// New containers get the engine's CA bundle, with these certificates, at `/etc/ssl/certs/ca-certificates.crt`.
    pub container_certificates: bool,
    pub certificates: Vec<CaCertificate>,
    /// Whether this platform can pass the proxy and certificates on to new containers (Windows only: the engine's pipe
    /// adjusts every new container; on macOS Lima forwards the socket untouched).
    #[serde(default)]
    pub containers_supported: bool,
    /// The saved settings differ from the ones the running engine started with.
    #[serde(default)]
    pub restart_needed: bool,
}

/// A trusted root or intermediate certificate, in PEM. The engine fills in the rest when it reads or saves one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct CaCertificate {
    pub pem: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub issuer: String,
    /// Seconds since the Unix epoch.
    #[serde(default)]
    pub not_after: i64,
    /// SHA-256 of the DER encoding, as colon-separated hex.
    #[serde(default)]
    pub fingerprint: String,
    /// The certificate says it is a certificate authority.
    #[serde(default)]
    pub authority: bool,
}

/// `http://`, `https://` or `socks5://` with a host, an optional port and optional credentials; nothing else.
pub fn valid_proxy(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Ok(());
    }
    let rest = ["http://", "https://", "socks5://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme))
        .ok_or("A proxy starts with http://, https:// or socks5://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let host = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    if host.is_empty()
        || rest.contains(['/', '?', '#', ' '])
        || !host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'[' | b']' | b'_'))
    {
        return Err("Enter a proxy as scheme://host:port, optionally with user:password@, without a path".into());
    }
    if let Some((_, port)) = host.rsplit_once(':').filter(|_| !host.ends_with(']')) {
        if !port.parse::<u16>().is_ok_and(|p| p > 0) {
            return Err(format!("{port} is not a valid proxy port"));
        }
    }
    Ok(())
}

/// The no-proxy list as Docker and most tools read it: entries separated by commas, without blanks.
pub fn normalize_no_proxy(list: &str) -> Result<String, String> {
    let entries: Vec<&str> = list.split([',', ' ', '\n', '\r', '\t', ';']).filter(|s| !s.is_empty()).collect();
    for entry in &entries {
        if !entry.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'/' | b'*' | b'[' | b']' | b'_')) {
            return Err(format!("{entry} is not a host, domain or IP range"));
        }
    }
    Ok(entries.join(","))
}

/// Credentials in a proxy address, masked for display.
pub fn mask_proxy(url: &str) -> String {
    match url.split_once("://").and_then(|(scheme, rest)| rest.rsplit_once('@').map(|(_, host)| (scheme, host))) {
        Some((scheme, host)) => format!("{scheme}://****@{host}"),
        None => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies_are_origins_only() {
        for good in ["", "http://proxy.corp:8080", "https://user:p%40ss@proxy:3128/", "socks5://10.0.0.1:1080", "http://[fd00::1]:3128"] {
            assert!(valid_proxy(good).is_ok(), "{good}");
        }
        for bad in ["proxy:8080", "ftp://proxy", "http://", "http://proxy:0", "http://proxy:99999", "http://proxy/path", "http://proxy?x", "http://a b"] {
            assert!(valid_proxy(bad).is_err(), "{bad}");
        }
        assert_eq!(mask_proxy("http://me:secret@proxy:8080"), "http://****@proxy:8080");
        assert_eq!(mask_proxy("http://proxy:8080"), "http://proxy:8080");
    }

    #[test]
    fn no_proxy_lists_are_comma_separated() {
        assert_eq!(normalize_no_proxy(" localhost, .corp.example\n10.0.0.0/8;;*").unwrap(), "localhost,.corp.example,10.0.0.0/8,*");
        assert!(normalize_no_proxy("a$b").is_err());
        assert_eq!(normalize_no_proxy("").unwrap(), "");
    }
}
