//! The proxy that this Mac's network settings, or a PAC file, choose for a destination: the counterpart of WinHTTP.
//!
//! macOS has one set of proxy settings per network service. Changing them needs an administrator or a device
//! management profile, so the static proxy in them is what `auth` may send credentials to. A PAC file and automatic
//! discovery are routing information, never a credential grant.
use crate::policy::domain;
use anyhow::{Context, Result, anyhow, bail, ensure};
use core_foundation::{
    array::{CFArray, CFArrayRef},
    base::{CFType, TCFType},
    dictionary::{CFDictionary, CFDictionaryRef},
    error::{CFError, CFErrorRef},
    number::CFNumber,
    runloop::{CFRunLoop, CFRunLoopSource, CFRunLoopSourceInvalidate, CFRunLoopSourceRef},
    string::{CFString, CFStringRef, kCFStringEncodingUTF8},
    url::{CFURL, CFURLCreateWithBytes, CFURLRef},
};
use std::{
    ffi::c_void,
    net::{Ipv4Addr, SocketAddr},
    ptr::null,
    time::{Duration, Instant},
};

type Proxy = (String, u16);
type Settings = CFDictionary<CFString, CFType>;

/// `CFStreamClientContext`.
#[repr(C)]
struct ClientContext {
    version: isize,
    info: *mut c_void,
    retain: *const c_void,
    release: *const c_void,
    describe: *const c_void,
}

type Callback = extern "C" fn(*mut c_void, CFArrayRef, CFErrorRef);

#[link(name = "CFNetwork", kind = "framework")]
unsafe extern "C" {
    static kCFProxyTypeKey: CFStringRef;
    static kCFProxyHostNameKey: CFStringRef;
    static kCFProxyPortNumberKey: CFStringRef;
    static kCFProxyTypeNone: CFStringRef;
    static kCFProxyTypeHTTP: CFStringRef;
    static kCFProxyTypeHTTPS: CFStringRef;
    fn CFNetworkCopyProxiesForURL(url: CFURLRef, settings: CFDictionaryRef) -> CFArrayRef;
    fn CFNetworkExecuteProxyAutoConfigurationURL(
        pac: CFURLRef,
        target: CFURLRef,
        callback: Callback,
        context: *mut ClientContext,
    ) -> CFRunLoopSourceRef;
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyProxies(store: *const c_void) -> CFDictionaryRef;
}

fn constant(value: CFStringRef) -> CFString {
    // The framework's constants are never released.
    unsafe { CFString::wrap_under_get_rule(value) }
}

fn text(settings: &Settings, key: &CFString) -> Option<String> {
    settings
        .find(key)?
        .downcast::<CFString>()
        .map(|s| s.to_string())
}

fn number(settings: &Settings, key: &CFString) -> Option<i32> {
    settings.find(key)?.downcast::<CFNumber>()?.to_i32()
}

fn enabled(settings: &Settings, key: &str) -> bool {
    number(settings, &CFString::new(key)).is_some_and(|n| n != 0)
}

fn url(text: &str) -> Result<CFURL> {
    let url = unsafe {
        CFURLCreateWithBytes(
            null(),
            text.as_ptr(),
            text.len() as isize,
            kCFStringEncodingUTF8,
            null(),
        )
    };
    ensure!(!url.is_null(), "invalid proxy URL");
    Ok(unsafe { CFURL::wrap_under_create_rule(url) })
}

fn origin(host: &str, port: u16, tls: bool) -> Result<CFURL> {
    let scheme = if tls { "https" } else { "http" };
    url(&format!("{scheme}://{host}:{port}/"))
}

/// The first choice of a list from macOS. Later ones are fallbacks, which a required proxy does not have.
fn select(list: &CFArray<Settings>) -> Result<Proxy> {
    let first = list
        .get(0)
        .context("no upstream proxy for this protocol")?;
    let key = |key: CFStringRef| constant(key);
    let (kind, direct, http, https) = unsafe {
        (
            text(&first, &key(kCFProxyTypeKey)).context("invalid proxy result")?,
            key(kCFProxyTypeNone).to_string(),
            key(kCFProxyTypeHTTP).to_string(),
            key(kCFProxyTypeHTTPS).to_string(),
        )
    };
    ensure!(kind != direct, "a direct connection was chosen, not a proxy");
    ensure!(kind == http || kind == https, "an HTTP proxy is required");
    let host = text(&first, &constant(unsafe { kCFProxyHostNameKey }))
        .context("the proxy has no name")?
        .to_ascii_lowercase();
    let port = number(&first, &constant(unsafe { kCFProxyPortNumberKey })).unwrap_or(80);
    let port = u16::try_from(port).context("invalid proxy port")?;
    ensure!(
        port != 0 && (domain(&host) || host.parse::<Ipv4Addr>().is_ok()),
        "an HTTP proxy with a DNS name or IPv4 address is required"
    );
    Ok((host, port))
}

/// The static proxy of these settings, or `None` without one. A matching bypass entry, for the name or for the
/// address, is an error: the broker never connects directly when a proxy is required.
fn fixed(
    settings: &Settings,
    host: &str,
    destination: SocketAddr,
    tls: bool,
) -> Result<Option<Proxy>> {
    if !enabled(settings, if tls { "HTTPSEnable" } else { "HTTPEnable" }) {
        return Ok(None);
    }
    let automatic = [
        "ProxyAutoConfigEnable",
        "ProxyAutoDiscoveryEnable",
        "SOCKSEnable",
    ];
    let (keys, values) = settings.get_keys_and_values();
    let entries: Vec<(CFString, CFType)> = keys
        .into_iter()
        .zip(values)
        .map(|(key, value)| unsafe {
            (
                CFString::wrap_under_get_rule(key.cast()),
                CFType::wrap_under_get_rule(value),
            )
        })
        .filter(|(key, _)| !automatic.contains(&key.to_string().as_str()))
        .collect();
    let only = Settings::from_CFType_pairs(&entries);
    let mut chosen = None;
    for name in [host, &destination.ip().to_string()] {
        let target = origin(name, destination.port(), tls)?;
        let list = unsafe {
            CFNetworkCopyProxiesForURL(target.as_concrete_TypeRef(), only.as_concrete_TypeRef())
        };
        ensure!(!list.is_null(), "macOS could not choose a proxy");
        let list = unsafe { CFArray::<Settings>::wrap_under_create_rule(list) };
        let proxy =
            select(&list).context("the Mac's proxy settings do not use the proxy for this")?;
        chosen.get_or_insert(proxy);
    }
    Ok(chosen)
}

#[derive(Default)]
struct Answer(Option<Result<Proxy>>);

extern "C" fn answered(info: *mut c_void, list: CFArrayRef, error: CFErrorRef) {
    // `info` is the `Answer` in `automatic`, which outlives the run loop source.
    let answer = unsafe { &mut *info.cast::<Answer>() };
    answer.0 = Some(if !error.is_null() {
        let code = unsafe { CFError::wrap_under_get_rule(error) }.code();
        Err(anyhow!("PAC evaluation failed (error {code})"))
    } else if list.is_null() {
        Err(anyhow!("PAC evaluation failed"))
    } else {
        select(&unsafe { CFArray::<Settings>::wrap_under_get_rule(list) })
            .context("PAC returned no usable proxy")
    });
    CFRunLoop::get_current().stop();
}

/// Evaluates a PAC file for the origin's scheme, name, port and `/`. macOS runs the script in a separate process.
fn automatic(pac: &str, host: &str, destination: SocketAddr, tls: bool) -> Result<Proxy> {
    let (pac, target) = (url(pac)?, origin(host, destination.port(), tls)?);
    let answer = Box::into_raw(Box::<Answer>::default());
    let mut context = ClientContext {
        version: 0,
        info: answer.cast(),
        retain: null(),
        release: null(),
        describe: null(),
    };
    let source = unsafe {
        CFNetworkExecuteProxyAutoConfigurationURL(
            pac.as_concrete_TypeRef(),
            target.as_concrete_TypeRef(),
            answered,
            &mut context,
        )
    };
    if !source.is_null() {
        let source = unsafe { CFRunLoopSource::wrap_under_create_rule(source) };
        let mode = CFString::from_static_string("dev.qxsch.cdsbx.pac");
        let run_loop = CFRunLoop::get_current();
        run_loop.add_source(&source, mode.as_concrete_TypeRef());
        let deadline = Instant::now() + Duration::from_secs(8);
        while unsafe { (*answer).0.is_none() } && Instant::now() < deadline {
            CFRunLoop::run_in_mode(
                mode.as_concrete_TypeRef(),
                Duration::from_millis(250),
                false,
            );
        }
        // Once the source is invalid, no callback can come and the answer is ours again.
        run_loop.remove_source(&source, mode.as_concrete_TypeRef());
        unsafe { CFRunLoopSourceInvalidate(source.as_concrete_TypeRef()) };
    }
    let answer = unsafe { Box::from_raw(answer) };
    match answer.0 {
        Some(result) => result,
        None => bail!("PAC evaluation timed out"),
    }
}

fn system() -> Result<Settings> {
    let settings = unsafe { SCDynamicStoreCopyProxies(null()) };
    ensure!(
        !settings.is_null(),
        "cannot read the Mac's proxy settings"
    );
    Ok(unsafe { Settings::wrap_under_create_rule(settings) })
}

fn require_trusted(proxy: &Proxy, machine: Option<&Proxy>) -> Result<()> {
    ensure!(
        domain(&proxy.0) && machine == Some(proxy),
        "proxy authentication requires the exact DNS name and port of the proxy in the Mac's network settings"
    );
    Ok(())
}

fn choose(
    settings: &Settings,
    upstream: &str,
    authenticate: bool,
    host: &str,
    destination: SocketAddr,
    tls: bool,
) -> Result<Proxy> {
    let pac = upstream.strip_prefix("pac:");
    let machine = if pac.is_none() || authenticate {
        fixed(settings, host, destination, tls)?
    } else {
        None
    };
    ensure!(
        !authenticate || machine.is_some(),
        "proxy authentication requires a static proxy in the Mac's network settings"
    );
    let proxy = if let Some(url) = pac {
        super::check_pac(url)?;
        automatic(url, host, destination, tls)?
    } else if let Some(proxy) = &machine {
        proxy.clone()
    } else if enabled(settings, "ProxyAutoConfigEnable") {
        let url = text(settings, &CFString::new("ProxyAutoConfigURLString"))
            .context("the Mac's proxy settings have no PAC URL")?;
        super::check_pac(&url)?;
        automatic(&url, host, destination, tls)?
    } else {
        ensure!(
            enabled(settings, "ProxyAutoDiscoveryEnable"),
            "no proxy in the Mac's network settings"
        );
        automatic("http://wpad/wpad.dat", host, destination, tls)?
    };
    if authenticate {
        require_trusted(&proxy, machine.as_ref())?;
    }
    Ok(proxy)
}

pub(super) fn resolve(
    upstream: &str,
    authenticate: bool,
    host: &str,
    destination: SocketAddr,
    tls: bool,
) -> Result<Proxy> {
    choose(&system()?, upstream, authenticate, host, destination, tls)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "git.corp.example";

    fn settings(entries: &[(&str, CFType)]) -> Settings {
        let pairs: Vec<_> = entries
            .iter()
            .map(|(key, value)| (CFString::new(key), value.clone()))
            .collect();
        Settings::from_CFType_pairs(&pairs)
    }

    fn int(n: i32) -> CFType {
        CFNumber::from(n).as_CFType()
    }

    fn string(s: &str) -> CFType {
        CFString::new(s).as_CFType()
    }

    fn corporate(exceptions: &[&str]) -> Settings {
        let exceptions: Vec<_> = exceptions.iter().map(|e| CFString::new(e)).collect();
        settings(&[
            ("HTTPSEnable", int(1)),
            ("HTTPSProxy", string("Proxy.Corp.example")),
            ("HTTPSPort", int(3128)),
            (
                "ExceptionsList",
                CFArray::from_CFTypes(&exceptions).as_CFType(),
            ),
        ])
    }

    fn destination() -> SocketAddr {
        "192.0.2.3:443".parse().unwrap()
    }

    #[test]
    fn the_static_proxy_applies_to_its_protocol_and_may_get_credentials() {
        let mac = corporate(&["*.other.example"]);
        let proxy = ("proxy.corp.example".to_string(), 3128);
        for auth in [false, true] {
            assert_eq!(
                choose(&mac, "system", auth, HOST, destination(), true).unwrap(),
                proxy
            );
        }
        assert!(choose(&mac, "system", false, HOST, destination(), false).is_err());
        assert!(choose(&settings(&[]), "system", false, HOST, destination(), true).is_err());
        assert!(require_trusted(&proxy, None).is_err());
        let other = ("proxy.corp.example".to_string(), 3129);
        assert!(require_trusted(&other, Some(&proxy)).is_err());
    }

    #[test]
    fn a_bypass_is_refused_instead_of_connecting_directly() {
        for entry in ["git.corp.example", "*.corp.example", "192.0.2.3"] {
            let mac = corporate(&[entry]);
            assert!(
                choose(&mac, "system", false, HOST, destination(), true).is_err(),
                "{entry}"
            );
        }
    }

    #[test]
    fn socks_is_no_http_proxy_and_an_address_gets_no_credentials() {
        let socks = settings(&[
            ("SOCKSEnable", int(1)),
            ("SOCKSProxy", string("proxy.corp.example")),
            ("SOCKSPort", int(1080)),
        ]);
        assert!(choose(&socks, "system", false, HOST, destination(), true).is_err());
        let numeric = settings(&[
            ("HTTPSEnable", int(1)),
            ("HTTPSProxy", string("198.51.100.7")),
            ("HTTPSPort", int(3128)),
        ]);
        assert!(choose(&numeric, "system", false, HOST, destination(), true).is_ok());
        assert!(choose(&numeric, "system", true, HOST, destination(), true).is_err());
    }

    /// macOS itself fetches and runs the script; `check_pac` limits what real settings may point at.
    #[test]
    fn a_pac_file_chooses_the_proxy_and_never_a_direct_connection() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let pac = format!("http://127.0.0.1:{port}/proxy.pac");
        std::thread::spawn(move || {
            let script = "function FindProxyForURL(url, host) {
                if (host == 'direct.example') return 'DIRECT';
                if (url.substring(0, 5) == 'https') return 'PROXY tls.corp.example:8080; DIRECT';
                return 'SOCKS plain.corp.example:1080';
            }";
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{script}",
                    script.len()
                );
            }
        });
        assert_eq!(
            automatic(&pac, HOST, destination(), true).unwrap(),
            ("tls.corp.example".to_string(), 8080)
        );
        assert!(automatic(&pac, "direct.example", destination(), true).is_err());
        assert!(automatic(&pac, HOST, destination(), false).is_err());
        let missing = "http://127.0.0.1:1/none.pac";
        assert!(automatic(missing, HOST, destination(), true).is_err());
    }
}
