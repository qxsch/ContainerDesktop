//! Demo backend for image update awareness (registry digests, Cosign verification, trusted signers and rollback points)
//! and for the full edition's proxies and certificates. The rules are the real backend's; the digests, signatures and
//! certificates are made up, so the Updates tab and the Settings card can be tried without an engine.

use crate::demo::{arg_str, emit, ok, with, DemoEngine};
use crate::demo_image_ops::hex_of;
use cd_models::engine_network::*;
use cd_models::*;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;

/// A self-signed test CA (CN=Container Desktop Test CA, O=Example Corp) that stands in for a corporate root.
const DEMO_CA: &str = "-----BEGIN CERTIFICATE-----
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

/// Tags whose registry has a newer image than the demo's engines.
const NEWER_IN_REGISTRY: &[&str] = &["ghcr.io/acme/shop-web:2.4.1", "nginx:1.27", "nginx:latest", "postgres:17-alpine", "grafana/grafana:11.4.0"];

const ACME_KEY: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeqpHRuqGu7yiMf3XtoIOe87glaLn
9V+bot0nICPeJ3sKI3UX7UzY6sgEM8vdrRtOF2VqKeKikWs6oz7Zm4LOEA==
-----END PUBLIC KEY-----
";

struct State {
    network: EngineNetwork,
    checks: HashMap<DemoEngine, Vec<ImageUpdate>>,
    signatures: HashMap<String, SignatureCheck>,
    signers: Vec<TrustedSigner>,
    rollbacks: Vec<(DemoEngine, RollbackPoint)>,
    /// Which build of a tag the engine has, and which one its registry has: 1 unless something moved.
    local: HashMap<String, u32>,
}

fn now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

fn image_id(short: &str) -> String {
    format!("sha256:{short}{}", "9f8e7d6c5b4a3210".repeat(3))
}

fn fingerprint(seed: &str) -> String {
    let hex = hex_of(seed).to_uppercase();
    hex.as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(":")
}

fn certificate(pem: &str, subject: &str, issuer: &str, not_after: i64, authority: bool) -> CaCertificate {
    CaCertificate { pem: pem.into(), subject: subject.into(), issuer: issuer.into(), not_after, fingerprint: fingerprint(pem), authority }
}

impl State {
    fn new() -> Self {
        let now = now();
        let inspection = format!("{DEMO_CA}\n# TLS inspection\n");
        State {
            network: EngineNetwork {
                http_proxy: "http://proxy.contoso.com:8080".into(),
                https_proxy: "http://proxy.contoso.com:8080".into(),
                no_proxy: "localhost,127.0.0.1,.contoso.com,10.0.0.0/8,host.docker.internal".into(),
                container_proxy: true,
                container_certificates: true,
                certificates: vec![
                    certificate(DEMO_CA, "CN=Contoso Root CA 2024, O=Contoso Ltd, C=US", "CN=Contoso Root CA 2024, O=Contoso Ltd, C=US", now + 9 * 365 * 86400, true),
                    certificate(&inspection, "CN=Contoso TLS Inspection CA, OU=Network Security, O=Contoso Ltd", "CN=Contoso Root CA 2024, O=Contoso Ltd, C=US", now + 19 * 86400, true),
                ],
                restart_needed: false,
            },
            checks: HashMap::new(),
            signatures: HashMap::new(),
            signers: vec![
                TrustedSigner { name: "Acme release key".into(), scope: "ghcr.io/acme/".into(), public_key: ACME_KEY.into(), ..Default::default() },
                TrustedSigner {
                    name: "Grafana CI".into(),
                    scope: "docker.io/grafana/".into(),
                    identity: "https://github.com/grafana/grafana/.github/workflows/*".into(),
                    issuer: "https://token.actions.githubusercontent.com".into(),
                    ..Default::default()
                },
            ],
            rollbacks: vec![(
                DemoEngine::Default,
                RollbackPoint {
                    reference: "ghcr.io/acme/shop-api:2.4.1".into(),
                    previous_id: image_id("b27d40"),
                    current_id: image_id("b27d41"),
                    created: now - 2 * 86400 - 5 * 3600,
                    expires: now - 2 * 86400 - 5 * 3600 + ROLLBACK_DAYS * 86400,
                    rolled_back: false,
                },
            )],
            local: HashMap::new(),
        }
    }

    /// The build a tag had when the demo started.
    fn base_build(key: &str) -> u32 {
        if key == "ghcr.io/acme/shop-api:2.4.1" { 2 } else { 1 }
    }

    /// The registry has one build more of the tags in [`NEWER_IN_REGISTRY`].
    fn remote_build(&self, tag: &str) -> u32 {
        let key = canonical_image(tag);
        State::base_build(&key) + u32::from(NEWER_IN_REGISTRY.iter().any(|t| canonical_image(t) == key))
    }

    fn local_build(&self, tag: &str) -> u32 {
        let key = canonical_image(tag);
        self.local.get(&key).copied().unwrap_or_else(|| State::base_build(&key))
    }
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(s.borrow_mut().get_or_insert_with(State::new)))
}

fn digest(tag: &str, build: u32) -> String {
    format!("sha256:{}", hex_of(&format!("{}#{build}", canonical_image(tag))))
}

/// Built or loaded here: there is no registry to compare with.
fn local_only(tag: &str) -> bool {
    tag.starts_with("vsc-") || tag.starts_with("container-desktop/")
}

/// Whether pulling `reference` brings a newer image than the engine has.
pub(crate) fn pull_brings_update(reference: &str) -> bool {
    !local_only(reference) && state(|s| s.local_build(reference) < s.remote_build(reference))
}

/// A pull moved `tag` from `previous` to `current`: the engine has the registry's build now, and the older image stays
/// a week to roll back to.
pub(crate) fn pulled(engine: DemoEngine, tag: &str, previous: &str, current: &str) {
    state(|s| {
        let build = s.remote_build(tag);
        s.local.insert(canonical_image(tag), build);
        s.rollbacks.retain(|(e, p)| !(*e == engine && canonical_image(&p.reference) == canonical_image(tag)));
        s.rollbacks.push((
            engine,
            RollbackPoint { reference: tag.into(), previous_id: previous.into(), current_id: current.into(), created: now(), expires: now() + ROLLBACK_DAYS * 86400, rolled_back: false },
        ));
        refresh_rows(s, engine, tag);
    });
}

/// Keeps the last check in step with a tag that moved, the way the real backend does after a pull or a rollback.
fn refresh_rows(s: &mut State, engine: DemoEngine, tag: &str) {
    let key = canonical_image(tag);
    let id = engine.with(|d| d.images.iter().find(|i| i.repo_tags.iter().any(|t| canonical_image(t) == key)).map(|i| i.id.clone()));
    let local = digest(tag, s.local_build(tag));
    let remote = digest(tag, s.remote_build(tag));
    if let Some(rows) = s.checks.get_mut(&engine) {
        for row in rows.iter_mut().filter(|r| canonical_image(&r.reference) == key) {
            if let Some(id) = &id {
                row.image_id = id.clone();
            }
            row.state = if local == remote { UpdateState::Current } else { UpdateState::Available };
            row.local_digest = Some(local.clone());
            row.checked = now();
        }
    }
}

/// Tells the demo that the built-in engine started again: saved proxies and certificates are in effect now.
pub(crate) fn engine_started() {
    state(|s| s.network.restart_needed = false);
}

fn check(ids: Option<Vec<String>>) -> Vec<ImageUpdate> {
    let engine = DemoEngine::current();
    let images = with(|d| d.images.clone());
    let wanted: Option<Vec<String>> = ids.map(|ids| ids.iter().map(|id| normalize_image_id(id)).collect());
    state(|s| {
        let mut rows = Vec::new();
        for image in images.iter().filter(|i| wanted.as_ref().is_none_or(|w| w.contains(&normalize_image_id(&i.id)))) {
            for tag in &image.repo_tags {
                let mut row = ImageUpdate { image_id: image.id.clone(), reference: tag.clone(), checked: now(), ..Default::default() };
                if local_only(tag) {
                    row.detail = "Built or loaded here, so there is no registry digest to compare with.".into();
                } else {
                    let (local, remote) = (digest(tag, s.local_build(tag)), digest(tag, s.remote_build(tag)));
                    row.state = if local == remote { UpdateState::Current } else { UpdateState::Available };
                    row.local_digest = Some(local);
                    row.remote_digest = Some(remote);
                }
                rows.push(row);
            }
        }
        let cached = s.checks.entry(engine).or_default();
        match wanted {
            Some(wanted) => {
                cached.retain(|u| !wanted.contains(&normalize_image_id(&u.image_id)) && !rows.iter().any(|n| n.reference == u.reference));
                cached.extend(rows);
            }
            None => *cached = rows,
        }
        cached.sort_by(|a, b| a.reference.cmp(&b.reference));
        cached.clone()
    })
}

fn verify(reference: &str, digest: &str) -> SignatureCheck {
    let repository = qualified_repository(reference);
    let mut check = SignatureCheck { reference: reference.into(), digest: digest.into(), checked: now(), ..Default::default() };
    let signers = state(|s| s.signers.clone());
    let covering: Vec<&TrustedSigner> = signers.iter().filter(|s| s.covers(&repository)).collect();
    let keyless = |check: &mut SignatureCheck, identity: &str, issuer: &str| {
        check.method = "keyless".into();
        check.issuer = issuer.into();
        check.logged = now() - 11 * 86400;
        match covering.iter().find(|s| s.keyless() && s.matches(identity, issuer)) {
            Some(signer) => {
                check.state = SignatureState::Verified;
                check.signer = signer.name.clone();
                check.detail = format!("Keyless signature of {identity}, certified by Fulcio and logged in Rekor.");
            }
            None => {
                check.state = SignatureState::Signed;
                check.signer = identity.into();
                check.detail = "A valid keyless signature, certified by Fulcio and logged in Rekor, from an identity that is not among the trusted signers.".into();
            }
        }
    };
    if repository.starts_with("gcr.io/distroless/") {
        keyless(&mut check, "keyless@distroless.iam.gserviceaccount.com", "https://accounts.google.com");
    } else if repository.starts_with("docker.io/grafana/") {
        keyless(&mut check, "https://github.com/grafana/grafana/.github/workflows/release.yml@refs/tags/v11.4.0", "https://token.actions.githubusercontent.com");
    } else if repository.starts_with("ghcr.io/acme/") {
        check.method = "key".into();
        match covering.iter().find(|s| !s.keyless() && s.public_key.trim() == ACME_KEY.trim()) {
            Some(signer) => {
                check.state = SignatureState::Verified;
                check.signer = signer.name.clone();
                check.detail = format!("The signature matches the public key of {}.", signer.name);
            }
            None => {
                check.state = SignatureState::Signed;
                check.detail = "Signed with a key that is not among the trusted signers. Add its public key to verify it.".into();
            }
        }
    } else if repository == "docker.io/prom/prometheus" {
        check.state = SignatureState::Unsupported;
        check.detail = "Signed with Sigstore bundles attached as OCI referrers, which this version does not verify".into();
    } else {
        check.state = SignatureState::Unsigned;
        check.detail = "No Cosign signature found for this digest".into();
    }
    check
}

/// The images a prune keeps: both sides of every rollback point of the selected engine.
pub(crate) fn rollback_ids() -> Vec<String> {
    let engine = DemoEngine::current();
    state(|s| {
        s.rollbacks
            .iter()
            .filter(|(e, p)| *e == engine && p.expires > now())
            .flat_map(|(_, p)| [normalize_image_id(&p.previous_id), normalize_image_id(&p.current_id)])
            .collect()
    })
}

fn rollbacks(engine: DemoEngine) -> Vec<RollbackPoint> {
    let present: Vec<String> = with(|d| d.images.iter().map(|i| i.id.clone()).collect());
    state(|s| {
        s.rollbacks.retain(|(_, p)| p.expires > now());
        s.rollbacks
            .iter()
            .filter(|(e, p)| *e == engine && present.contains(&p.previous_id) && present.contains(&p.current_id))
            .map(|(_, p)| p.clone())
            .collect()
    })
}

fn roll_back(reference: &str) -> Result<RollbackPoint, String> {
    let engine = DemoEngine::current();
    let point = rollbacks(engine)
        .into_iter()
        .find(|p| p.reference == reference)
        .ok_or_else(|| format!("{reference} has no image to go back to"))?;
    let key = canonical_image(reference);
    if !with(|d| d.images.iter().any(|i| i.id == point.current_id && i.repo_tags.iter().any(|t| canonical_image(t) == key))) {
        return Err(format!("{reference} has changed or was removed since this rollback point was created. The tag was not overwritten."));
    }
    // Move the tag the way `docker tag` does: off the image it is on, onto the other one.
    with(|d| {
        let mut name = reference.to_string();
        for image in d.images.iter_mut() {
            if let Some(at) = image.repo_tags.iter().position(|t| canonical_image(t) == key) {
                name = image.repo_tags.remove(at);
                image.dangling = image.repo_tags.is_empty();
            }
        }
        if let Some(image) = d.images.iter_mut().find(|i| i.id == point.previous_id) {
            image.repo_tags.insert(0, name);
            image.dangling = false;
        }
    });
    let swapped = state(|s| {
        let entry = s.rollbacks.iter_mut().find(|(e, p)| *e == engine && p.reference == reference).map(|(_, p)| p)?;
        std::mem::swap(&mut entry.previous_id, &mut entry.current_id);
        entry.rolled_back = !entry.rolled_back;
        let swapped = entry.clone();
        let build = s.local_build(reference);
        s.local.insert(key.clone(), if swapped.rolled_back { build.saturating_sub(1) } else { build + 1 });
        refresh_rows(s, engine, reference);
        Some(swapped)
    });
    emit(events::CHANGED, &());
    swapped.ok_or_else(|| "The rollback point is gone.".into())
}

fn parse_certificates(text: &str) -> Result<Vec<CaCertificate>, String> {
    let blocks: Vec<String> = text
        .split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|rest| rest.split_once("-----END CERTIFICATE-----").map(|(body, _)| format!("-----BEGIN CERTIFICATE-----{body}-----END CERTIFICATE-----\n")))
        .collect();
    if blocks.is_empty() {
        return Err("No PEM certificate found. Paste text that starts with -----BEGIN CERTIFICATE-----".into());
    }
    Ok(blocks
        .iter()
        .enumerate()
        .map(|(i, pem)| {
            let name = if blocks.len() == 1 { "Imported Root CA".to_string() } else { format!("Imported CA {}", i + 1) };
            certificate(pem, &format!("CN={name}, O=Example Corp"), &format!("CN={name}, O=Example Corp"), now() + 5 * 365 * 86400, true)
        })
        .collect())
}

fn engine_network(save: Option<EngineNetwork>) -> Result<EngineNetwork, String> {
    if let Some(mut next) = save {
        valid_proxy(next.http_proxy.trim())?;
        valid_proxy(next.https_proxy.trim())?;
        next.no_proxy = normalize_no_proxy(&next.no_proxy)?;
        next.http_proxy = next.http_proxy.trim().into();
        next.https_proxy = next.https_proxy.trim().into();
        state(|s| {
            next.restart_needed = true;
            s.network = next;
        });
    }
    Ok(state(|s| s.network.clone()))
}

pub fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "image_updates_check" => {
            let ids = serde_json::from_value::<Option<Vec<String>>>(args["ids"].clone()).unwrap_or_default();
            ok(check(ids))
        }
        "image_updates" => ok(state(|s| s.checks.get(&DemoEngine::current()).cloned().unwrap_or_default())),
        "image_verify" => {
            let reference = arg_str(args, "reference");
            let digest = match arg_str(args, "digest") {
                d if !d.is_empty() => d,
                _ => {
                    if local_only(&reference) {
                        return Err("This image was built or loaded here, so it has no registry digest to verify.".into());
                    }
                    digest(&reference, state(|s| s.local_build(&reference)))
                }
            };
            let check = verify(&reference, &digest);
            state(|s| s.signatures.insert(signature_key(&reference, &digest), check.clone()));
            ok(check)
        }
        "image_signatures" => ok(state(|s| s.signatures.values().cloned().collect::<Vec<_>>())),
        "image_signers" => ok(state(|s| s.signers.clone())),
        "image_signers_save" => {
            let list: Vec<TrustedSigner> = serde_json::from_value(args["signers"].clone()).map_err(|e| e.to_string())?;
            for signer in &list {
                signer.validate().map_err(|e| format!("{}: {e}", signer.name))?;
            }
            ok(state(|s| {
                s.signers = list;
                s.signatures.clear();
                s.signers.clone()
            }))
        }
        "image_rollbacks" => ok(rollbacks(DemoEngine::current())),
        "image_rollback" => roll_back(&arg_str(args, "reference")).and_then(ok),
        "engine_network" => {
            let save = serde_json::from_value::<Option<EngineNetwork>>(args["save"].clone()).map_err(|e| e.to_string())?;
            engine_network(save).and_then(ok)
        }
        "engine_certificates_parse" => parse_certificates(&arg_str(args, "pem")).and_then(ok),
        _ => Err(format!("demo: unknown command {cmd}")),
    }
}
