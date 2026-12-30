//! Kerberos for one connection to the proxy in the Mac's network settings: the counterpart of SSPI Negotiate.
//!
//! It uses the ticket the user already has (from `kinit`, Ticket Viewer or the Kerberos SSO extension of a managed
//! Mac) and never asks for a password or delegates. A Kerberos exchange needs one token from us and one proof from the
//! proxy. A second challenge is refused, because answering it is how a negotiation would fall back to NTLM.
use super::tunnel::Authenticate;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::c_void,
    ptr::{null, null_mut},
};
use zeroize::{Zeroize, Zeroizing};

#[repr(C)]
struct Oid {
    length: u32,
    elements: *const c_void,
}

#[repr(C)]
struct Buffer {
    length: usize,
    value: *mut c_void,
}

impl Buffer {
    const EMPTY: Self = Self {
        length: 0,
        value: null_mut(),
    };

    fn of(bytes: &mut [u8]) -> Self {
        Self {
            length: bytes.len(),
            value: bytes.as_mut_ptr().cast(),
        }
    }
}

type Handle = *mut c_void;

const COMPLETE: u32 = 0;
const CONTINUE_NEEDED: u32 = 1;
const MUTUAL: u32 = 2;

#[link(name = "GSS", kind = "framework")]
unsafe extern "C" {
    static __gss_spnego_mechanism_oid_desc: Oid;
    static __gss_c_nt_hostbased_service_oid_desc: Oid;
    fn gss_import_name(minor: *mut u32, text: *const Buffer, kind: *const Oid, name: *mut Handle) -> u32;
    fn gss_release_name(minor: *mut u32, name: *mut Handle) -> u32;
    fn gss_release_buffer(minor: *mut u32, buffer: *mut Buffer) -> u32;
    fn gss_delete_sec_context(minor: *mut u32, context: *mut Handle, token: *mut Buffer) -> u32;
    fn gss_init_sec_context(
        minor: *mut u32,
        credentials: Handle,
        context: *mut Handle,
        target: Handle,
        mechanism: *const Oid,
        flags: u32,
        lifetime: u32,
        bindings: *const c_void,
        input: *const Buffer,
        actual: *mut *const Oid,
        output: *mut Buffer,
        granted: *mut u32,
        remaining: *mut u32,
    ) -> u32;
}

pub(super) struct ProxyAuth {
    target: Handle,
    context: Handle,
}

impl ProxyAuth {
    pub(super) fn new(proxy: &str) -> Result<Self> {
        let mut service = format!("HTTP@{proxy}").into_bytes();
        let mut target = null_mut();
        let status = unsafe {
            gss_import_name(
                &mut 0,
                &Buffer::of(&mut service),
                &raw const __gss_c_nt_hostbased_service_oid_desc,
                &mut target,
            )
        };
        ensure!(
            status == COMPLETE && !target.is_null(),
            "invalid proxy service name"
        );
        Ok(Self {
            target,
            context: null_mut(),
        })
    }
}

impl Drop for ProxyAuth {
    fn drop(&mut self) {
        unsafe {
            if !self.context.is_null() {
                gss_delete_sec_context(&mut 0, &mut self.context, null_mut());
            }
            gss_release_name(&mut 0, &mut self.target);
        }
    }
}

impl Authenticate for ProxyAuth {
    fn step(&mut self, input: &mut [u8], last: bool) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(
            last != input.is_empty() && last != self.context.is_null(),
            "the proxy did not accept the Kerberos ticket"
        );
        let mut output = Buffer::EMPTY;
        let (mut minor, mut granted) = (0, 0);
        let status = unsafe {
            gss_init_sec_context(
                &mut minor,
                null_mut(),
                &mut self.context,
                self.target,
                &raw const __gss_spnego_mechanism_oid_desc,
                MUTUAL,
                0,
                null(),
                &Buffer::of(input),
                null_mut(),
                &mut output,
                &mut granted,
                null_mut(),
            )
        };
        let mut token = Zeroizing::new(Vec::new());
        if !output.value.is_null() {
            // The library owns the token. Wipe it before the library frees it.
            unsafe {
                let bytes = std::slice::from_raw_parts_mut(output.value.cast::<u8>(), output.length);
                token.extend_from_slice(bytes);
                bytes.zeroize();
                gss_release_buffer(&mut minor, &mut output);
            }
        }
        if last {
            ensure!(
                status == COMPLETE && granted & MUTUAL != 0,
                "proxy mutual authentication failed"
            );
        } else {
            ensure!(
                status == CONTINUE_NEEDED && !token.is_empty(),
                "no Kerberos ticket for the proxy; sign in with kinit or your organization's single sign-on"
            );
            ensure!(token.len() <= 64 * 1024, "oversized proxy token");
        }
        Ok(token)
    }
}

/// Fails early, before the proxy is contacted, when the name cannot be used.
pub(super) fn for_proxy(proxy: &str) -> Result<ProxyAuth> {
    ProxyAuth::new(proxy).context("prepare proxy authentication")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_challenge_or_an_early_proof_is_refused() {
        let mut auth = for_proxy("proxy.corp.example").unwrap();
        assert!(auth.step(&mut [1, 2, 3], false).is_err());
        assert!(auth.step(&mut [1, 2, 3], true).is_err());
        assert!(auth.step(&mut [], true).is_err());
    }

    /// `CDSBX_TEST_KRB_PROXY` is `name:port` of a proxy that wants Negotiate, reachable on 127.0.0.1, and the user has
    /// a ticket. `KRB5_CONFIG` can name a test realm.
    #[test]
    #[ignore = "needs a Kerberos realm and a proxy in it"]
    fn authenticates_to_a_real_proxy_and_checks_its_proof() {
        use std::{io::Read, net::TcpStream, time::{Duration, Instant}};
        let proxy = std::env::var("CDSBX_TEST_KRB_PROXY").unwrap();
        let (name, port) = proxy.split_once(':').unwrap();
        let destination = std::env::var("CDSBX_TEST_KRB_TARGET").unwrap().parse().unwrap();
        let connect = |name: &str| {
            let mut stream = TcpStream::connect(("127.0.0.1", port.parse().unwrap()))?;
            let mut auth = for_proxy(name)?;
            let deadline = Instant::now() + Duration::from_secs(8);
            super::super::tunnel::open(&mut stream, destination, Some(&mut auth), deadline)?;
            let mut greeting = String::new();
            stream.read_to_string(&mut greeting)?;
            anyhow::Ok(greeting)
        };
        assert_eq!(connect(name).unwrap(), "hello from the origin");
        assert!(connect("unknown.corp.example").is_err());
    }
}
