//! Use the machine's static WinHTTP configuration as the sole source of trust for SSPI.
//! User settings, PAC and WPAD are routing information, never credential grants.
use crate::policy::{domain, http};
use anyhow::{ensure, Context, Result};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    ptr::null,
};
use windows_sys::{
    core::w,
    Win32::{Foundation::GlobalFree, Networking::WinHttp::*},
};

type Proxy = (String, u16);

fn select(list: &str, tls: bool) -> Result<Proxy> {
    let scheme = if tls { "https" } else { "http" };
    let list = list.to_ascii_lowercase();
    let value = list
        .split(|c: char| c == ';' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .find_map(|s| match s.split_once('=') {
            Some((key, value)) => (key == scheme).then_some(value),
            None => Some(s),
        })
        .context("no upstream proxy for this protocol")?;
    let (host, port) = http::authority(value.strip_prefix("http://").unwrap_or(value), Some(80))?;
    ensure!(
        domain(&host) || host.parse::<Ipv4Addr>().is_ok(),
        "an HTTP proxy with a DNS name or IPv4 address is required"
    );
    Ok((host, port))
}

fn check_bypass(list: &str, host: &str, destination: SocketAddr) -> Result<()> {
    let host = host.to_ascii_lowercase();
    let ip = destination.ip().to_string();
    for entry in list
        .to_ascii_lowercase()
        .split(|c: char| c == ';' || c.is_ascii_whitespace())
    {
        if entry.is_empty() || entry == "<local>" {
            // The broker accepts fully qualified names only.
            continue;
        }
        let (pattern, port) = http::authority(entry, Some(destination.port()))?;
        ensure!(
            pattern
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-*".contains(&b)),
            "unsupported proxy bypass pattern"
        );
        if port == destination.port() {
            for value in [&host, &ip] {
                let bypass = if let Some((prefix, suffix)) = pattern.split_once('*') {
                    ensure!(!suffix.contains('*'), "unsupported proxy bypass pattern");
                    value
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.ends_with(suffix))
                } else {
                    *value == pattern
                };
                ensure!(!bypass, "proxy bypass would require a direct connection");
            }
        }
    }
    Ok(())
}

fn require_trusted(proxy: &Proxy, machine: Option<&Proxy>) -> Result<()> {
    ensure!(
        domain(&proxy.0) && machine == Some(proxy),
        "proxy authentication requires the exact DNS name and port of a machine-configured WinHTTP proxy"
    );
    Ok(())
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

// WinHTTP transfers ownership of each NUL-terminated string independently. Take all
// strings before propagating conversion errors, including bypass fields we may not use.
unsafe fn take(ptr: *mut u16) -> Result<String> {
    if ptr.is_null() {
        return Ok(String::new());
    }
    let mut len = 0;
    while len < 32768 && *ptr.add(len) != 0 {
        len += 1;
    }
    let text = String::from_utf16(std::slice::from_raw_parts(ptr, len));
    GlobalFree(ptr.cast());
    ensure!(len < 32768, "Windows proxy setting too long");
    Ok(text?)
}

fn named(
    info: WINHTTP_PROXY_INFO,
    host: &str,
    destination: SocketAddr,
    tls: bool,
) -> Result<Option<Proxy>> {
    let (proxy, bypass) = unsafe { (take(info.lpszProxy), take(info.lpszProxyBypass)) };
    if info.dwAccessType == WINHTTP_ACCESS_TYPE_NO_PROXY {
        return Ok(None);
    }
    ensure!(
        info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY,
        "invalid WinHTTP proxy result"
    );
    check_bypass(&bypass?, host, destination)?;
    Ok(Some(select(&proxy?, tls)?))
}

fn automatic(url: Option<&str>, host: &str, destination: SocketAddr, tls: bool) -> Result<Proxy> {
    let scheme = if tls { "https" } else { "http" };
    let origin = wide(&format!("{scheme}://{host}:{}/", destination.port()));
    let mut options = WINHTTP_AUTOPROXY_OPTIONS {
        // Do not offer the host's credentials to a PAC download or discovery server.
        fAutoLogonIfChallenged: 0,
        dwFlags: WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY,
        ..Default::default()
    };
    let config;
    if let Some(url) = url {
        super::check_pac(url)?;
        config = wide(url);
        options.dwFlags |= WINHTTP_AUTOPROXY_CONFIG_URL;
        options.lpszAutoConfigUrl = config.as_ptr();
    } else {
        options.dwFlags |= WINHTTP_AUTOPROXY_AUTO_DETECT;
        options.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
    }
    let mut info = WINHTTP_PROXY_INFO::default();
    unsafe {
        let session = WinHttpOpen(w!("cdsbx"), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0);
        if session.is_null() {
            return Err(io::Error::last_os_error()).context("open WinHTTP session");
        }
        let success = WinHttpSetTimeouts(session, 8000, 8000, 8000, 8000) != 0
            && WinHttpGetProxyForUrl(session, origin.as_ptr(), &mut options, &mut info) != 0;
        let error = io::Error::last_os_error();
        WinHttpCloseHandle(session);
        if !success {
            return Err(error).context("WinHTTP proxy discovery failed");
        }
    }
    named(info, host, destination, tls)?.context("PAC returned DIRECT, not a proxy")
}

fn user_proxy(host: &str, destination: SocketAddr, tls: bool) -> Result<Proxy> {
    let mut config = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
    let (pac, proxy, bypass) = unsafe {
        if WinHttpGetIEProxyConfigForCurrentUser(&mut config) == 0 {
            return Err(io::Error::last_os_error()).context("read Windows Internet settings");
        }
        (
            take(config.lpszAutoConfigUrl),
            take(config.lpszProxy),
            take(config.lpszProxyBypass),
        )
    };
    let pac = pac?;
    let proxy = proxy?;
    if !pac.is_empty() {
        return automatic(Some(&pac), host, destination, tls);
    }
    if !proxy.is_empty() {
        check_bypass(&bypass?, host, destination)?;
        return select(&proxy, tls);
    }
    ensure!(config.fAutoDetect != 0, "no Windows proxy configured");
    automatic(None, host, destination, tls)
}

pub(super) fn resolve(
    upstream: &str,
    authenticate: bool,
    host: &str,
    destination: SocketAddr,
    tls: bool,
) -> Result<Proxy> {
    let pac = upstream.strip_prefix("pac:");
    let mut machine = None;
    if pac.is_none() || authenticate {
        let mut info = WINHTTP_PROXY_INFO::default();
        if unsafe { WinHttpGetDefaultProxyConfiguration(&mut info) } == 0 {
            return Err(io::Error::last_os_error()).context("read machine WinHTTP settings");
        }
        machine = named(info, host, destination, tls)?;
    }
    ensure!(
        !authenticate || machine.is_some(),
        "proxy authentication requires a machine-configured WinHTTP proxy"
    );
    let proxy = match (pac, &machine) {
        (Some(url), _) => automatic(Some(url), host, destination, tls)?,
        (None, Some(proxy)) => proxy.clone(),
        (None, None) => user_proxy(host, destination, tls)?,
    };
    if authenticate {
        require_trusted(&proxy, machine.as_ref())?;
    }
    Ok(proxy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_selection_is_not_proxy_transport_or_auth_permission() {
        let list = "http=plain.example:80; https=http://CORP.example:3128";
        let machine = select(list, true).unwrap();
        assert_eq!(machine, ("corp.example".into(), 3128));
        assert_eq!(select(list, false).unwrap().0, "plain.example");
        require_trusted(&machine, Some(&machine)).unwrap();
        assert!(require_trusted(&machine, None).is_err());
        for untrusted in [
            "corp.example:3129",
            "corp.example.evil:3128",
            "192.168.1.4:3128",
        ] {
            let other = select(untrusted, true).unwrap();
            assert!(require_trusted(&other, Some(&machine)).is_err());
        }
        for invalid in [
            "DIRECT;proxy.example",
            "http=other.example",
            "socks://other.example",
            "https://other.example",
            "user:secret@other.example",
        ] {
            assert!(select(invalid, true).is_err());
        }
    }

    #[test]
    fn bypass_is_refused_instead_of_opening_direct_or_sending_to_proxy() {
        let destination = "192.0.2.3:443".parse().unwrap();
        let host = "git.corp.example";
        for bypass in [
            "local.example;*.corp.example",
            "git.CORP.example:443",
            "*",
            "192.0.*",
            "192.0.2.3",
        ] {
            assert!(check_bypass(bypass, host, destination).is_err());
        }
        check_bypass(
            "<local>;*.other.example;git.corp.example:80",
            host,
            destination,
        )
        .unwrap();
    }
}
