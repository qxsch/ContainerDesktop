use super::{transfer, validate, BrokerRule, MAX_NAMES};
use crate::credentials::Present;
use anyhow::{ensure, Context, Result};
use native_tls::TlsConnector;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::{
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::{CertifiedKey, SingleCertAndKey},
    ServerConfig, ServerConnection, StreamOwned,
};
use std::{
    collections::BTreeMap,
    io::{self, BufReader, Read, Write},
    net::TcpStream,
    sync::Arc,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

pub(in crate::policy) struct Authority {
    pem: String,
    leaves: BTreeMap<String, Leaf>,
    expires: OffsetDateTime,
    upstream: TlsConnector,
}

struct Leaf {
    certificate: CertificateDer<'static>,
    protected_key: Zeroizing<Vec<u8>>,
}

// Use only the workspace-enabled ring provider for the VM-local hop, not a process default.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(ring::default_provider())
}

impl Leaf {
    // Each root signs just one exact SAN. Dropping its key here also protects clients which
    // ignore the constraints of a trust anchor. No signing key is saved for future issuance.
    fn issue(host: &str, expires: OffsetDateTime, pem: &mut String) -> Result<Self> {
        let mut ca = CertificateParams::default();
        ca.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
        ca.not_after = expires;
        ca.distinguished_name.push(
            DnType::CommonName,
            format!(
                "cdsbx sandbox {:032x}",
                u128::from_le_bytes(crate::machine::random()?)
            ),
        );
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        ca.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName(host.into())],
            excluded_subtrees: vec![
                GeneralSubtree::DnsName(format!(".{host}")),
                GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
                GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
            ],
        });
        let signer = KeyPair::generate()?;
        pem.push_str(&ca.self_signed(&signer)?.pem());
        let mut leaf = CertificateParams::new(vec![host.to_owned()])?;
        leaf.not_before = ca.not_before;
        leaf.not_after = expires;
        leaf.distinguished_name
            .push(DnType::CommonName, "cdsbx inspected HTTPS");
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate()?;
        let cert = leaf.signed_by(&key, &Issuer::new(ca, signer))?;
        Ok(Self {
            certificate: cert.der().clone(),
            protected_key: dpapi(key.serialized_der(), true)?,
        })
    }

    fn connection(&self) -> Result<ServerConnection> {
        let raw = dpapi(&self.protected_key, false)?;
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(raw.as_slice()));
        let signing_key = ring::sign::any_supported_type(&der)?;
        let cert = CertifiedKey::new(vec![self.certificate.clone()], signing_key);
        cert.keys_match()?;
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(cert)));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(ServerConnection::new(Arc::new(config))?)
    }
}

#[cfg(windows)]
fn dpapi(input: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    use zeroize::Zeroize;

    let data = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // DPAPI only reads `data`. Use the current user's scope, never machine scope or UI.
    let success = unsafe {
        if protect {
            CryptProtectData(
                &data,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &data,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
    };
    if success == 0 {
        return Err(io::Error::last_os_error()).context("inspection key protection failed");
    }
    ensure!(!out.pbData.is_null(), "missing DPAPI output");
    // On success DPAPI returns cbData bytes owned by the caller. Wipe before LocalFree.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        LocalFree(out.pbData.cast());
        Ok(copy)
    }
}

#[cfg(not(windows))]
fn dpapi(_: &[u8], _: bool) -> Result<Zeroizing<Vec<u8>>> {
    anyhow::bail!("HTTPS inspection requires Windows DPAPI")
}

// Keep both the already consumed ClientHello and any read-ahead in the broker's reader.
struct Replay<'a>(io::Chain<&'a [u8], BufReader<TcpStream>>);

impl Read for Replay<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Replay<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.get_mut().1.get_mut().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.get_mut().1.get_mut().flush()
    }
}

fn timeout(stream: &TcpStream, seconds: u64) -> io::Result<()> {
    let idle = Some(std::time::Duration::from_secs(seconds));
    stream.set_read_timeout(idle)?;
    stream.set_write_timeout(idle)
}

impl Authority {
    pub(in crate::policy) fn new(rules: &[BrokerRule]) -> Result<Option<Self>> {
        let expires = OffsetDateTime::now_utc() + Duration::hours(24);
        let mut pem = String::new();
        let mut leaves = BTreeMap::new();
        for rule in rules.iter().filter(|r| r.inspection.is_some()) {
            validate(rule)?;
            for host in &rule.domains {
                if !leaves.contains_key(host) {
                    ensure!(
                        leaves.len() < MAX_NAMES,
                        "at most {MAX_NAMES} inspected DNS names per sandbox"
                    );
                    leaves.insert(host.clone(), Leaf::issue(host, expires, &mut pem)?);
                }
            }
        }
        if leaves.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            pem,
            leaves,
            expires,
            upstream: TlsConnector::new()?,
        }))
    }

    pub(in crate::policy) fn pem(&self) -> &str {
        &self.pem
    }

    pub(in crate::policy) fn serve(
        &self,
        rule: &BrokerRule,
        (host, port): (&str, u16),
        hello: &[u8],
        client: BufReader<TcpStream>,
        remote: TcpStream,
        charge: &dyn Fn(usize, bool) -> io::Result<()>,
        credentials: &dyn Present,
    ) -> Result<(u64, u64)> {
        validate(rule)?;
        ensure!(
            OffsetDateTime::now_utc() < self.expires,
            "inspection expired; restart the sandbox"
        );
        ensure!(
            rule.domains.iter().any(|d| d == host)
                && if rule.ports.is_empty() {
                    port == 443
                } else {
                    rule.ports.iter().any(|p| p.contains(port))
                },
            "inspection destination mismatch"
        );
        let mut conn = self
            .leaves
            .get(host)
            .context("host not inspected")?
            .connection()?;
        timeout(client.get_ref(), 8)?;
        let mut socket = Replay(hello.chain(client));
        conn.complete_io(&mut socket)?;
        ensure!(
            conn.server_name()
                .is_some_and(|s| s.eq_ignore_ascii_case(host)),
            "inspection SNI mismatch"
        );
        timeout(socket.0.get_ref().1.get_ref(), 60)?;
        let mut guest = StreamOwned::new(conn, socket);
        let result = transfer::exchange(rule, host, port, &mut guest, charge, credentials, || {
            // The broker has already resolved, vetted and connected this socket. Native TLS
            // validates the upstream chain and name against Windows trust, not the guest CA.
            timeout(&remote, 8)?;
            let upstream = self
                .upstream
                .connect(host, remote)
                .context("upstream TLS validation failed")?;
            timeout(upstream.get_ref(), 60)?;
            Ok(upstream)
        });
        guest.conn.send_close_notify();
        let _ = guest.flush();
        result
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::policy::{http, inspect::tests::rule};
    use rustls::{pki_types::pem::PemObject, ClientConfig, ClientConnection, RootCertStore};
    use std::{io::BufRead, net::TcpListener};

    const NAME: &str = "api.example.test";

    fn client(pem: &str, name: &'static str) -> Result<ClientConnection> {
        let mut trust = RootCertStore::empty();
        trust.add(CertificateDer::from_pem_slice(pem.as_bytes())?)?;
        let config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(trust)
            .with_no_client_auth();
        Ok(ClientConnection::new(Arc::new(config), name.try_into()?)?)
    }

    fn handshake(leaf: &Leaf, pem: &str, name: &'static str) -> Result<()> {
        let mut client = client(pem, name)?;
        let mut server = leaf.connection()?;
        for _ in 0..8 {
            let mut wire = Vec::new();
            client.write_tls(&mut wire)?;
            server.read_tls(&mut wire.as_slice())?;
            server.process_new_packets()?;
            wire.clear();
            server.write_tls(&mut wire)?;
            client.read_tls(&mut wire.as_slice())?;
            client.process_new_packets()?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        anyhow::bail!("incomplete local TLS handshake")
    }

    #[test]
    fn fresh_scoped_trust_per_sandbox() -> Result<()> {
        let rules = [rule("{}")?];
        let a = Authority::new(&rules)?.unwrap();
        let b = Authority::new(&rules)?.unwrap();
        assert!(!a.pem().contains("PRIVATE KEY"));
        assert_ne!(a.pem(), b.pem());
        let leaf = &a.leaves[NAME];
        handshake(leaf, a.pem(), NAME)?;
        assert!(handshake(leaf, b.pem(), NAME).is_err());
        assert!(handshake(leaf, a.pem(), "child.api.example.test").is_err());
        Ok(())
    }

    fn pair() -> Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        timeout(&client, 8)?;
        timeout(&server, 8)?;
        Ok((client, server))
    }

    #[test]
    fn replay_and_tls_use_the_preconnected_local_streams() -> Result<()> {
        let rules = [rule("{}")?];
        let mut broker = Authority::new(&rules)?.unwrap();
        let origin = Authority::new(&rules)?.unwrap();
        // Only this connector trusts the local origin. Never install a certificate on the OS.
        broker.upstream = TlsConnector::builder()
            .disable_built_in_roots(true)
            .add_root_certificate(native_tls::Certificate::from_pem(origin.pem().as_bytes())?)
            .build()?;
        let (mut guest, socket) = pair()?;
        let (remote, endpoint) = pair()?;
        let mut client = client(broker.pem(), NAME)?;
        let mut hello = Vec::new();
        client.write_tls(&mut hello)?;
        guest.write_all(&hello[8..])?;
        let mut reader = BufReader::new(socket);
        reader.fill_buf()?;
        std::thread::scope(|scope| -> Result<()> {
            let server = scope.spawn(move || -> Result<()> {
                let mut tls = StreamOwned::new(origin.leaves[NAME].connection()?, endpoint);
                let req = http::parse_request(&http::read_head(&mut tls, http::MAX_HEAD)?)?;
                req.check_host(NAME)?;
                assert_eq!(req.target, "/v1/api");
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")?;
                tls.conn.send_close_notify();
                tls.flush()?;
                Ok(())
            });
            let request = scope.spawn(move || -> Result<()> {
                let mut tls = StreamOwned::new(client, guest);
                tls.write_all(b"GET /v1/api HTTP/1.1\r\nHost: api.example.test\r\n\r\n")?;
                let mut response = Vec::new();
                tls.read_to_end(&mut response)?;
                ensure!(
                    response.ends_with(b"\r\n\r\nok"),
                    "missing inspected response"
                );
                Ok(())
            });
            let counts = broker.serve(
                &rules[0],
                (NAME, 443),
                &hello[..8],
                reader,
                remote,
                &|_, _| Ok(()),
                &crate::policy::inspect::tests::Vault::empty(),
            )?;
            server.join().unwrap()?;
            request.join().unwrap()?;
            assert_eq!(counts, (0, 2));
            Ok(())
        })
    }
}
