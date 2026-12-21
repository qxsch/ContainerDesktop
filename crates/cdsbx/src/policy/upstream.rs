//! Windows proxy discovery is independent of the broker's destination decision. WinHTTP
//! sees the origin for PAC selection; the proxy itself gets only a vetted numeric CONNECT.
use anyhow::{ensure, Context, Result};
use std::net::{IpAddr, SocketAddr, TcpStream};

#[cfg(windows)]
mod roots;
#[cfg(windows)]
mod sspi;
#[cfg(any(windows, test))]
mod tunnel;
#[cfg(windows)]
mod winhttp;

fn check_pac(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .context("PAC requires an HTTPS URL")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, _) = super::http::authority(authority, Some(443))?;
    ensure!(
        url.len() <= 2048
            && super::domain(&host)
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
            && !path.split('/').any(|s| matches!(s, "." | "..")),
        "PAC requires a DNS name and simple path, without credentials, escapes, query or fragment"
    );
    Ok(())
}

pub(super) fn validate(upstream: &str, auth: Option<&str>) -> Result<()> {
    if upstream == "direct" {
        ensure!(auth.is_none(), "direct connections cannot use proxy auth");
        return Ok(());
    }
    if upstream != "system" {
        check_pac(
            upstream
                .strip_prefix("pac:")
                .context("upstream must be direct, system or pac:https://...")?,
        )?;
    }
    ensure!(
        matches!(auth, None | Some("negotiate" | "ntlm")),
        "proxy auth must be negotiate or ntlm"
    );
    ensure!(cfg!(windows), "upstream proxying requires Windows");
    Ok(())
}

pub(super) fn connect(
    upstream: &str,
    auth: Option<&str>,
    host: &str,
    port: u16,
    tls: bool,
    addresses: &[SocketAddr],
) -> Result<(TcpStream, IpAddr)> {
    validate(upstream, auth)?;
    ensure!(upstream != "direct", "an upstream proxy is required");
    ensure!(super::domain(host) && port != 0, "invalid proxy origin");
    let destination = *addresses
        .first()
        .filter(|a| a.is_ipv4() && a.port() == port)
        .context("no vetted IPv4 destination for this port")?;
    #[cfg(windows)]
    {
        let upstream = upstream.to_owned();
        let host = host.to_owned();
        let authenticate = auth.is_some();
        let ntlm = auth == Some("ntlm");
        tunnel::bounded(move |deadline| {
            let (proxy, proxy_port) =
                winhttp::resolve(&upstream, authenticate, &host, destination, tls)?;
            let mut stream = tunnel::dial(&proxy, proxy_port, destination, deadline)?;
            let mut auth = authenticate
                .then(|| sspi::ProxyAuth::new(&proxy, ntlm, &stream))
                .transpose()?;
            tunnel::open(
                &mut stream,
                destination,
                auth.as_mut().map(|a| a as &mut dyn tunnel::Authenticate),
                deadline,
            )?;
            Ok((stream, destination.ip()))
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (tls, destination);
        anyhow::bail!("upstream proxying requires Windows")
    }
}

pub(super) fn enterprise_roots() -> Result<String> {
    #[cfg(windows)]
    {
        roots::export()
    }
    #[cfg(not(windows))]
    anyhow::bail!("enterprise root export requires Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_supported_proxy_options_and_credential_free_pac_urls() {
        validate("direct", None).unwrap();
        assert!(validate("direct", Some("negotiate")).is_err());
        assert!(validate("system", Some("basic")).is_err());
        assert!(validate("http://user:secret@proxy.example", None).is_err());
        check_pac("https://proxy.example:8443/config/corp.pac").unwrap();
        for bad in [
            "http://proxy.example/corp.pac",
            "https://user:secret@proxy.example/corp.pac",
            "https://proxy.example/?token=secret",
            "https://proxy.example/#secret",
            "https://proxy.example/%0a",
            "https://proxy.example/../corp.pac",
            "https://proxy.example/corp.pac\0",
            "https://proxy.example\\@other.example/corp.pac",
            "https://127.0.0.1/corp.pac",
        ] {
            assert!(check_pac(bad).is_err());
        }
        for mode in ["system", "pac:https://proxy.example/corp.pac"] {
            assert_eq!(validate(mode, Some("negotiate")).is_ok(), cfg!(windows));
            assert_eq!(validate(mode, Some("ntlm")).is_ok(), cfg!(windows));
        }
    }
}
