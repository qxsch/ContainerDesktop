//! Challenge-driven SSPI on one connection to an approved machine proxy. Never supply
//! a password, ask for delegation, or fall back to NTLM on a failed service ticket.
use super::tunnel::Authenticate;
use anyhow::{ensure, Result};
use std::{
    net::TcpStream,
    os::windows::io::AsRawSocket,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED},
    Networking::WinSock::{
        WSAQuerySocketSecurity, SOCKET_INFO_CONNECTION_ENCRYPTED, SOCKET_INFO_CONNECTION_SECURED,
        SOCKET_SECURITY_QUERY_INFO,
    },
    Security::{Authentication::Identity::*, Credentials::SecHandle},
};
use zeroize::Zeroizing;

pub(super) struct ProxyAuth {
    credentials: SecHandle,
    context: Option<SecHandle>,
    spn: Vec<u16>,
    ntlm: bool,
}

// NTLM cannot authenticate the proxy to us. Require Windows connection security
// on the actual machine-approved proxy socket, never a PAC-only target.
fn require_ipsec(stream: &TcpStream) -> Result<()> {
    let mut info = SOCKET_SECURITY_QUERY_INFO::default();
    let mut length = size_of::<SOCKET_SECURITY_QUERY_INFO>() as u32;
    let result = unsafe {
        WSAQuerySocketSecurity(
            stream.as_raw_socket() as usize,
            null(),
            0,
            &mut info,
            &mut length,
            null(),
            None,
        )
    };
    let required = SOCKET_INFO_CONNECTION_SECURED | SOCKET_INFO_CONNECTION_ENCRYPTED;
    ensure!(
        result == 0 && info.Flags & required == required,
        "NTLM requires an authenticated, encrypted IPsec connection to the machine proxy"
    );
    Ok(())
}

impl ProxyAuth {
    pub(super) fn new(proxy: &str, ntlm: bool, stream: &TcpStream) -> Result<Self> {
        if ntlm {
            require_ipsec(stream)?;
        }
        // SEC_WINNT_AUTH_IDENTITY_UNICODE is defined in the unrelated Win32_System_Rpc module.
        const UNICODE: u32 = 2;
        let mut packages: Vec<u16> = "!ntlm\0".encode_utf16().collect();
        let identity = SEC_WINNT_AUTH_IDENTITY_EXW {
            Version: SEC_WINNT_AUTH_IDENTITY_VERSION,
            Length: std::mem::size_of::<SEC_WINNT_AUTH_IDENTITY_EXW>() as u32,
            Flags: UNICODE,
            PackageList: packages.as_mut_ptr(),
            PackageListLength: packages.len() as u32 - 1,
            ..Default::default()
        };
        let mut credentials = SecHandle::default();
        let status = unsafe {
            AcquireCredentialsHandleW(
                null(),
                if ntlm { NTLMSP_NAME } else { NEGOSSP_NAME_W },
                SECPKG_CRED_OUTBOUND,
                null(),
                if ntlm {
                    null()
                } else {
                    std::ptr::from_ref(&identity).cast()
                },
                None,
                null(),
                &mut credentials,
                null_mut(),
            )
        };
        ensure!(
            status == SEC_E_OK,
            "cannot acquire Windows proxy credentials"
        );
        Ok(Self {
            credentials,
            ntlm,
            context: None,
            spn: format!("HTTP/{proxy}\0").encode_utf16().collect(),
        })
    }
}

impl Drop for ProxyAuth {
    fn drop(&mut self) {
        unsafe {
            if let Some(context) = &self.context {
                DeleteSecurityContext(context);
            }
            FreeCredentialsHandle(&self.credentials);
        }
    }
}

fn buffer(bytes: &mut [u8]) -> SecBuffer {
    SecBuffer {
        cbBuffer: bytes.len() as u32,
        BufferType: SECBUFFER_TOKEN,
        pvBuffer: bytes.as_mut_ptr().cast(),
    }
}

fn descriptor(token: &mut SecBuffer) -> SecBufferDesc {
    SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        cBuffers: 1,
        pBuffers: token,
    }
}

impl Authenticate for ProxyAuth {
    fn scheme(&self) -> &'static str {
        if self.ntlm {
            "NTLM"
        } else {
            "Negotiate"
        }
    }

    fn step(&mut self, input: &mut [u8], last: bool) -> Result<Zeroizing<Vec<u8>>> {
        let mut output = Zeroizing::new(vec![0; 64 * 1024]);
        let mut incoming = buffer(input);
        let mut outgoing = buffer(&mut output);
        let input_desc = descriptor(&mut incoming);
        let mut context = SecHandle::default();
        let mut attrs = 0;
        let status = unsafe {
            InitializeSecurityContextW(
                &self.credentials,
                self.context.as_ref().map_or(null(), std::ptr::from_ref),
                self.spn.as_ptr(),
                if self.ntlm {
                    ISC_REQ_CONNECTION
                } else {
                    ISC_REQ_CONNECTION | ISC_REQ_MUTUAL_AUTH
                },
                0,
                SECURITY_NATIVE_DREP,
                if input.is_empty() {
                    null()
                } else {
                    &input_desc
                },
                0,
                &mut context,
                &mut descriptor(&mut outgoing),
                &mut attrs,
                null_mut(),
            )
        };
        ensure!(
            matches!(status, SEC_E_OK | SEC_I_CONTINUE_NEEDED),
            "Windows proxy authentication failed"
        );
        self.context = Some(context);
        ensure!(
            if self.ntlm {
                !last
                    && if input.is_empty() {
                        status == SEC_I_CONTINUE_NEEDED
                    } else {
                        status == SEC_E_OK
                    }
            } else if last {
                status == SEC_E_OK && attrs & ISC_RET_MUTUAL_AUTH != 0
            } else {
                status == SEC_I_CONTINUE_NEEDED
            },
            "proxy mutual authentication failed"
        );
        ensure!(
            outgoing.cbBuffer as usize <= output.len(),
            "oversized proxy token"
        );
        output.truncate(outgoing.cbBuffer as usize);
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_loopback_cannot_request_ntlm() -> Result<()> {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        assert!(require_ipsec(&client).is_err());
        Ok(())
    }
}
