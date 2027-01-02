//! Proxies and CA certificates of the built-in engine. The data disk holds them, so they outlive updates:
//!
//! - the proxies in `/etc/docker/daemon.json` (`proxies`), for the engine's own pulls and pushes;
//! - the certificates in `/etc/docker/container-desktop/ca/<sha256>.crt`, which the guest adds to its trust store
//!   before dockerd starts (`cd-init`, `cd-provision`);
//! - what new containers get in `/etc/docker/container-desktop/network.json`. The pipe and Unix socket relays
//!   apply the same [`super::proxy::ContainerDefaults`] to container create requests.
//!
//! Everything takes effect when the engine starts next.

use super::{guest_command, owns, OPERATION};
use anyhow::{bail, ensure, Context, Result};
use base64::Engine as _;
use cd_models::engine_network::{normalize_no_proxy, valid_proxy, CaCertificate, EngineNetwork};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{process::Stdio, time::Duration};
use tokio::io::AsyncWriteExt;

const MAX_CERTIFICATES: usize = 64;
const PROXY_KEYS: [&str; 3] = ["http-proxy", "https-proxy", "no-proxy"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Options {
    pub container_proxy: bool,
    pub container_certificates: bool,
}

/// What the guest has on its data disk.
struct Stored {
    daemon: Vec<u8>,
    options: Options,
    certificates: Vec<String>,
    restart_needed: bool,
}

const READ: &str = r#"
cd /etc/docker
cat daemon.json
printf '\0'
if [ -f container-desktop/network.json ]; then cat container-desktop/network.json; fi
printf '\0'
cat /run/container-desktop/network.sha256 2>/dev/null || true
printf '\0'
(cat daemon.json container-desktop/network.json container-desktop/ca/*.crt 2>/dev/null || true) | sha256sum | cut -d' ' -f1
printf '\0'
for cert in container-desktop/ca/*.crt; do
  [ -f "$cert" ] || continue
  cat "$cert"
  printf '\0'
done
"#;

fn parse_stored(bytes: &[u8]) -> Result<Stored> {
    let mut parts = bytes.split(|b| *b == 0);
    let mut next = || parts.next().context("Incomplete engine network settings");
    let daemon = next()?.to_vec();
    let options = next()?;
    let options = if options.iter().all(u8::is_ascii_whitespace) {
        Options::default()
    } else {
        serde_json::from_slice(options).context("Invalid container network settings")?
    };
    let applied = String::from_utf8_lossy(next()?).trim().to_string();
    let current = String::from_utf8_lossy(next()?).trim().to_string();
    let certificates = parts
        .filter(|p| !p.iter().all(u8::is_ascii_whitespace))
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    Ok(Stored { daemon, options, certificates, restart_needed: !applied.is_empty() && applied != current })
}

async fn guest(script: &str, input: Option<Vec<u8>>) -> Result<Vec<u8>> {
    let mut child = guest_command()?
        .args(["sh", "-ec", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    if let Some(data) = input {
        stdin.write_all(&data).await?;
    }
    drop(stdin);
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
        bail!(
            "Cannot read or save the built-in engine's network settings{}",
            if detail.is_empty() { String::new() } else { format!(": {}", detail.chars().take(300).collect::<String>()) }
        );
    }
    Ok(output.stdout)
}

fn proxies(daemon: &Value) -> (String, String, String) {
    let get = |key: &str| daemon["proxies"][key].as_str().unwrap_or_default().to_string();
    (get("http-proxy"), get("https-proxy"), get("no-proxy"))
}

/// Writes the proxies into daemon.json, leaving every other setting as it was.
fn set_proxies(daemon: &mut Value, network: &EngineNetwork) -> Result<()> {
    let object = daemon.as_object_mut().context("Invalid daemon configuration")?;
    let mut proxies = object.get("proxies").and_then(Value::as_object).cloned().unwrap_or_default();
    let values = [network.http_proxy.trim(), network.https_proxy.trim(), network.no_proxy.trim()];
    for (key, value) in PROXY_KEYS.iter().zip(values) {
        if value.is_empty() {
            proxies.remove(*key);
        } else {
            proxies.insert(key.to_string(), Value::String(value.to_string()));
        }
    }
    if proxies.is_empty() {
        object.remove("proxies");
    } else {
        object.insert("proxies".into(), Value::Object(proxies));
    }
    Ok(())
}

fn hex_colons(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Every certificate in `pem`, described, with its DER re-encoded as clean PEM.
pub fn parse_certificates(pem: &str) -> Result<Vec<(CaCertificate, Vec<u8>)>> {
    use x509_parser::prelude::*;
    let mut found = Vec::new();
    for block in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        let block = block.map_err(|e| anyhow::anyhow!("Not a PEM certificate: {e}"))?;
        ensure!(block.label == "CERTIFICATE", "Only certificates are accepted, not {}", block.label);
        let (_, cert) = X509Certificate::from_der(&block.contents).map_err(|e| anyhow::anyhow!("Invalid certificate: {e}"))?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&block.contents);
        let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            text.push_str(std::str::from_utf8(line).unwrap());
            text.push('\n');
        }
        text.push_str("-----END CERTIFICATE-----\n");
        let authority = cert.basic_constraints().ok().flatten().is_some_and(|c| c.value.ca);
        found.push((
            CaCertificate {
                pem: text,
                subject: cert.subject().to_string(),
                issuer: cert.issuer().to_string(),
                not_after: cert.validity().not_after.timestamp(),
                fingerprint: hex_colons(&Sha256::digest(&block.contents)),
                authority,
            },
            block.contents.clone(),
        ));
    }
    ensure!(!found.is_empty(), "No PEM certificate found. Paste text that starts with -----BEGIN CERTIFICATE-----");
    Ok(found)
}

fn describe(stored: Stored) -> Result<EngineNetwork> {
    let daemon: Value = serde_json::from_slice(&stored.daemon).context("Invalid built-in daemon configuration")?;
    let (http_proxy, https_proxy, no_proxy) = proxies(&daemon);
    let mut certificates = Vec::new();
    for pem in &stored.certificates {
        // A file someone edited by hand is shown as it is rather than hiding the rest.
        match parse_certificates(pem) {
            Ok(list) => certificates.extend(list.into_iter().map(|(c, _)| c)),
            Err(e) => certificates.push(CaCertificate { pem: pem.clone(), subject: format!("Unreadable: {e}"), ..Default::default() }),
        }
    }
    Ok(EngineNetwork {
        http_proxy,
        https_proxy,
        no_proxy,
        container_proxy: stored.options.container_proxy,
        container_certificates: stored.options.container_certificates,
        certificates,
        restart_needed: stored.restart_needed,
    })
}

/// What new containers get, from what the guest keeps on its data disk.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
pub(crate) fn container_defaults(daemon: &Value, options: &Options) -> super::proxy::ContainerDefaults {
    let mut env = Vec::new();
    if options.container_proxy {
        let (http, https, no) = proxies(daemon);
        for (key, value) in [("HTTP_PROXY", http), ("HTTPS_PROXY", https), ("NO_PROXY", no)] {
            if !value.is_empty() {
                env.push((key.to_string(), value));
            }
        }
    }
    super::proxy::ContainerDefaults { env, ca_bundle: options.container_certificates }
}

/// Reads what new containers should get, while the engine starts (the caller already holds the operation lock).
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
pub(crate) async fn load_container_defaults() -> Result<super::proxy::ContainerDefaults> {
    let read = async {
        let stored = parse_stored(&guest(READ, None).await?)?;
        let daemon: Value = serde_json::from_slice(&stored.daemon)?;
        anyhow::Ok(container_defaults(&daemon, &stored.options))
    };
    tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .context("Reading container network settings timed out")?
        .context("Could not load the built-in engine's container network settings")
}

fn validate(network: &EngineNetwork) -> Result<(String, Vec<(String, Vec<u8>)>)> {
    for proxy in [&network.http_proxy, &network.https_proxy] {
        valid_proxy(proxy.trim()).map_err(anyhow::Error::msg)?;
    }
    let no_proxy = normalize_no_proxy(&network.no_proxy).map_err(anyhow::Error::msg)?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for certificate in &network.certificates {
        for (cert, der) in parse_certificates(&certificate.pem)? {
            let name = hex::encode(&Sha256::digest(&der));
            if !files.iter().any(|(n, _)| *n == name) {
                files.push((name, cert.pem.into_bytes()));
            }
        }
    }
    ensure!(files.len() <= MAX_CERTIFICATES, "Add at most {MAX_CERTIFICATES} certificates");
    Ok((no_proxy, files))
}

mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn save_script(daemon_sha: &str) -> String {
    format!(
        r#"
        cd /etc/docker
        test "$(sha256sum daemon.json | cut -d' ' -f1)" = "{daemon_sha}" || {{ echo "daemon.json changed meanwhile; reload and try again" >&2; exit 1; }}
        mkdir -p container-desktop
        stage=$(mktemp -d container-desktop/.stage.XXXXXX)
        trap 'rm -rf "$stage"' EXIT
        mkdir "$stage/ca"
        while read -r kind name data; do
          case $kind in
            daemon) printf '%s' "$data" | base64 -d > "$stage/daemon.json" ;;
            network) printf '%s' "$data" | base64 -d > "$stage/network.json" ;;
            ca)
              case $name in ''|*[!0-9a-f]*) echo "invalid certificate name" >&2; exit 1 ;; esac
              printf '%s' "$data" | base64 -d > "$stage/ca/$name.crt"
              ;;
          esac
        done
        dockerd --validate --config-file "$stage/daemon.json" > /dev/null || {{ echo "dockerd rejected the proxy settings" >&2; exit 1; }}
        test "$(sha256sum daemon.json | cut -d' ' -f1)" = "{daemon_sha}"
        mv -f "$stage/network.json" container-desktop/network.json
        rm -rf container-desktop/ca.old
        if [ -d container-desktop/ca ]; then mv container-desktop/ca container-desktop/ca.old; fi
        mv "$stage/ca" container-desktop/ca
        rm -rf container-desktop/ca.old
        mv -f "$stage/daemon.json" daemon.json
    "#
    )
}

fn payload(daemon: &Value, options: &Options, certificates: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut text = format!("daemon - {}\n", b64(&serde_json::to_vec_pretty(daemon)?));
    text.push_str(&format!("network - {}\n", b64(&serde_json::to_vec_pretty(options)?)));
    for (name, pem) in certificates {
        text.push_str(&format!("ca {name} {}\n", b64(pem)));
    }
    Ok(text.into_bytes())
}

/// Reads the settings, or saves `save` first. Only for the running built-in engine.
pub async fn configure(endpoint: &str, save: Option<EngineNetwork>) -> Result<EngineNetwork> {
    let _guard = OPERATION.try_lock().context("The built-in engine is busy")?;
    ensure!(
        owns(endpoint),
        "Proxies and certificates belong to the running built-in engine. Configure external engines in their own settings."
    );
    tokio::time::timeout(Duration::from_secs(45), async {
        let stored = parse_stored(&guest(READ, None).await?)?;
        if let Some(save) = save {
            let (no_proxy, files) = validate(&save)?;
            let mut daemon: Value = serde_json::from_slice(&stored.daemon).context("Invalid built-in daemon configuration")?;
            let network = EngineNetwork { no_proxy, ..save.clone() };
            set_proxies(&mut daemon, &network)?;
            let options = Options { container_proxy: save.container_proxy, container_certificates: save.container_certificates };
            let script = save_script(&format!("{:x}", Sha256::digest(&stored.daemon)));
            guest(&script, Some(payload(&daemon, &options, &files)?)).await?;
            let stored = parse_stored(&guest(READ, None).await?)?;
            return describe(stored);
        }
        describe(stored)
    })
    .await
    .context("Reading or saving the engine's network settings timed out")?
}

/// Keys of daemon.json this module owns, for tests that check nothing else changes.
#[cfg(test)]
fn untouched(daemon: &Value) -> serde_json::Map<String, Value> {
    let mut object = daemon.as_object().cloned().unwrap_or_default();
    object.remove("proxies");
    object
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // A self-signed test CA (CN=Container Desktop Test CA, O=Example Corp) made with openssl for these tests only.
    const TEST_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBqjCCAVCgAwIBAgIUJesjlrD/S2bfOvbCt5PRCaeBpzwwCgYIKoZIzj0EAwIw
OzEiMCAGA1UEAwwZQ29udGFpbmVyIERlc2t0b3AgVGVzdCBDQTEVMBMGA1UECgwM
RXhhbXBsZSBDb3JwMB4XDTI3MDEwMTIyMjcyM1oXDTM2MTIyOTIyMjcyM1owOzEi
MCAGA1UEAwwZQ29udGFpbmVyIERlc2t0b3AgVGVzdCBDQTEVMBMGA1UECgwMRXhh
bXBsZSBDb3JwMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeqpHRuqGu7yiMf3X
toIOe87glaLn9V+bot0nICPeJ3sKI3UX7UzY6sgEM8vdrRtOF2VqKeKikWs6oz7Z
m4LOEKMyMDAwHQYDVR0OBBYEFK/k1TIyMsznE1YaKW+241+6slRZMA8GA1UdEwEB
/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgXD9CkQJ/iHMUzlIQOVbJSULozNfy
URpaGvM/I+zBAooCIQDcx2wQOHyex5Ib7HdPmv1D4smgGriCDevhVr50QmYlow==
-----END CERTIFICATE-----
";

    #[test]
    fn proxies_change_only_their_own_keys() {
        let mut daemon = json!({"builder":{"gc":{"enabled":true}},"registry-mirrors":["https://m.example"],"proxies":{"other":"x"}});
        let before = untouched(&daemon);
        let mut network = EngineNetwork { http_proxy: "http://proxy:3128".into(), no_proxy: "localhost,.corp".into(), ..Default::default() };
        set_proxies(&mut daemon, &network).unwrap();
        assert_eq!(daemon["proxies"], json!({"other":"x","http-proxy":"http://proxy:3128","no-proxy":"localhost,.corp"}));
        assert_eq!(untouched(&daemon), before);
        network = EngineNetwork::default();
        set_proxies(&mut daemon, &network).unwrap();
        assert_eq!(daemon["proxies"], json!({"other":"x"}));
        let mut plain = json!({});
        set_proxies(&mut plain, &network).unwrap();
        assert_eq!(plain, json!({}));
    }

    #[test]
    fn stored_settings_are_read_back_with_their_restart_state() {
        let mut bytes = br#"{"proxies":{"https-proxy":"http://p:1"}}"#.to_vec();
        bytes.extend_from_slice(b"\0{\"containerProxy\":true}\0\0abc\n\0");
        let stored = parse_stored(&bytes).unwrap();
        assert!(stored.options.container_proxy && !stored.options.container_certificates);
        assert!(stored.certificates.is_empty());
        assert!(!stored.restart_needed, "an unknown stamp never asks for a restart");
        let mut bytes = b"{}\0\0old\n\0new\n\0".to_vec();
        bytes.extend_from_slice(b"pem one\0");
        let stored = parse_stored(&bytes).unwrap();
        assert!(stored.restart_needed);
        assert_eq!(stored.certificates, ["pem one"]);
        assert_eq!(stored.options, Options::default());
        assert!(!parse_stored(b"{}\0\0same\n\0same\n\0").unwrap().restart_needed);
    }

    #[test]
    fn invalid_input_is_refused_before_anything_is_written() {
        let bad_proxy = EngineNetwork { https_proxy: "proxy:8080".into(), ..Default::default() };
        assert!(validate(&bad_proxy).is_err());
        let bad_cert = EngineNetwork {
            certificates: vec![CaCertificate { pem: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".into(), ..Default::default() }],
            ..Default::default()
        };
        assert!(validate(&bad_cert).is_err());
        let none = EngineNetwork { certificates: vec![CaCertificate { pem: "hello".into(), ..Default::default() }], ..Default::default() };
        assert!(validate(&none).is_err());
    }

    #[test]
    fn container_defaults_follow_the_options() {
        let daemon = json!({"proxies":{"http-proxy":"http://p:1","no-proxy":"localhost"}});
        let off = container_defaults(&daemon, &Options::default());
        assert!(off.env.is_empty() && !off.ca_bundle);
        let on = container_defaults(&daemon, &Options { container_proxy: true, container_certificates: true });
        assert_eq!(on.env, [("HTTP_PROXY".to_string(), "http://p:1".to_string()), ("NO_PROXY".to_string(), "localhost".to_string())]);
        assert!(on.ca_bundle);
    }

    #[test]
    fn the_payload_names_certificates_by_their_fingerprint() {
        let text = String::from_utf8(payload(&json!({}), &Options::default(), &[("ab12".into(), b"pem".to_vec())]).unwrap()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("daemon - ") && lines[1].starts_with("network - "));
        assert_eq!(lines[2], "ca ab12 cGVt");
    }

    #[test]
    fn certificates_are_described_and_deduplicated() {
        let list = parse_certificates(&format!("junk before\n{TEST_CA}")).unwrap();
        assert_eq!(list.len(), 1);
        let (cert, der) = &list[0];
        assert!(cert.subject.contains("CN=Container Desktop Test CA"), "{}", cert.subject);
        assert!(cert.authority);
        assert!(cert.fingerprint.starts_with("EF:EE:0A:14:C8:08:81:B6"), "{}", cert.fingerprint);
        assert!(cert.not_after > 2_000_000_000);
        assert_eq!(parse_certificates(&cert.pem).unwrap()[0].1, *der);
        let twice = EngineNetwork {
            certificates: vec![
                CaCertificate { pem: format!("{TEST_CA}{TEST_CA}"), ..Default::default() },
                CaCertificate { pem: TEST_CA.into(), ..Default::default() },
            ],
            ..Default::default()
        };
        let (_, files) = validate(&twice).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].0.starts_with("efee0a14c80881b6") && files[0].0.len() == 64);
    }
}
