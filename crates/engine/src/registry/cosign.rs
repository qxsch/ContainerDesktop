//! Verifies Cosign signatures kept the classic way: a `sha256-<digest>.sig` tag next to the image, with one layer per
//! signature. Its blob is the signed payload (Red Hat simple signing), the layer's annotations carry the signature
//! and, for keyless signing, the Fulcio certificate and the Rekor bundle.
//!
//! - Key: the signature must verify with the public key of a trusted signer that covers the repository.
//! - Keyless: the certificate must chain to a Fulcio CA of Sigstore's public-good instance, be for code signing, and
//!   the signature must verify with it. Its Rekor bundle must be signed by Rekor, record this signature and payload,
//!   and be logged while the certificate was valid. The certificate's identity and issuer then name the signer.
//!
//! The Fulcio and Rekor keys come from Sigstore's `trusted_root.json`, embedded at build time. Certificate
//! transparency (SCT) proofs are not checked. Sigstore bundles attached as OCI referrers are recognised, not verified.

use super::http::{body, json, Registry, METADATA};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::Engine as _;
use cd_models::{SignatureState, TrustedSigner};
use ring::signature::{self as sig, UnparsedPublicKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use x509_parser::prelude::*;

const SIGNATURE: &str = "dev.cosignproject.cosign/signature";
const CERTIFICATE: &str = "dev.sigstore.cosign/certificate";
const BUNDLE: &str = "dev.sigstore.cosign/bundle";
const TRUSTED_ROOT: &str = include_str!("sigstore_trusted_root.json");
const OID_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";
const OID_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const OID_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const MAX_SIGNATURES: usize = 16;
const PAYLOAD_LIMIT: usize = 1 << 20;

fn b64(text: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text.trim()).context("Invalid base64")
}

/// Sigstore's public-good CAs and transparency logs, as DER.
struct TrustedRoot {
    authorities: Vec<Vec<u8>>,
    /// Rekor's keys by log ID (hex SHA-256 of the key), as DER SubjectPublicKeyInfo.
    logs: Vec<(String, Vec<u8>)>,
}

static ROOT: LazyLock<TrustedRoot> = LazyLock::new(|| {
    let root: Value = serde_json::from_str(TRUSTED_ROOT).expect("embedded trusted root");
    let authorities = root["certificateAuthorities"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|ca| ca["certChain"]["certificates"].as_array().cloned().unwrap_or_default())
        .filter_map(|c| c["rawBytes"].as_str().and_then(|s| b64(s).ok()))
        .collect();
    let logs = root["tlogs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|log| {
            let key = b64(log["publicKey"]["rawBytes"].as_str()?).ok()?;
            Some((format!("{:x}", Sha256::digest(&key)), key))
        })
        .collect();
    TrustedRoot { authorities, logs }
});

// ---------- keys ----------

/// A public key that can check signatures.
pub struct PublicKey {
    algorithms: Vec<&'static dyn sig::VerificationAlgorithm>,
    key: Vec<u8>,
}

impl PublicKey {
    fn from_spki(spki: &SubjectPublicKeyInfo) -> Result<Self> {
        use x509_parser::oid_registry as oids;
        let algorithm = &spki.algorithm;
        let key = spki.subject_public_key.data.to_vec();
        let algorithms: Vec<&'static dyn sig::VerificationAlgorithm> = if algorithm.algorithm == oids::OID_KEY_TYPE_EC_PUBLIC_KEY {
            let curve = algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).context("EC key without a curve")?;
            if curve == oids::OID_EC_P256 {
                vec![&sig::ECDSA_P256_SHA256_ASN1]
            } else if curve == oids::OID_NIST_EC_P384 {
                vec![&sig::ECDSA_P384_SHA384_ASN1, &sig::ECDSA_P384_SHA256_ASN1]
            } else {
                bail!("Unsupported elliptic curve {curve}")
            }
        } else if algorithm.algorithm == oids::OID_PKCS1_RSAENCRYPTION {
            vec![&sig::RSA_PKCS1_2048_8192_SHA256, &sig::RSA_PSS_2048_8192_SHA256]
        } else if algorithm.algorithm == oids::OID_SIG_ED25519 {
            vec![&sig::ED25519]
        } else {
            bail!("Unsupported key type {}", algorithm.algorithm)
        };
        Ok(Self { algorithms, key })
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        self.algorithms.iter().any(|a| UnparsedPublicKey::new(*a, &self.key).verify(message, signature).is_ok())
    }
}

/// A PEM public key, as `cosign generate-key-pair` writes it.
pub fn public_key(pem: &str) -> Result<PublicKey> {
    let block = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
        .next()
        .context("No PEM block found")?
        .map_err(|e| anyhow!("Invalid PEM: {e}"))?;
    ensure!(block.label == "PUBLIC KEY", "Expected a PUBLIC KEY block, not {}", block.label);
    let (_, spki) = SubjectPublicKeyInfo::from_der(&block.contents).map_err(|e| anyhow!("Invalid public key: {e}"))?;
    PublicKey::from_spki(&spki)
}

fn key_from_der(der: &[u8]) -> Result<PublicKey> {
    let (_, spki) = SubjectPublicKeyInfo::from_der(der).map_err(|e| anyhow!("Invalid public key: {e}"))?;
    PublicKey::from_spki(&spki)
}

// ---------- signatures ----------

/// One signature of the `.sig` manifest.
struct Signed {
    signature: Vec<u8>,
    payload: Vec<u8>,
    certificate: Option<String>,
    bundle: Option<Value>,
}

/// What one signature turned out to be.
#[derive(Debug, PartialEq)]
pub(crate) enum Finding {
    Verified { signer: String, issuer: String, method: &'static str, logged: i64 },
    Signed { signer: String, issuer: String, method: &'static str, logged: i64, detail: String },
    Invalid(String),
}

/// The payload must name exactly this image.
fn check_payload(payload: &[u8], digest: &str) -> Result<()> {
    let payload: Value = serde_json::from_slice(payload).context("The signed payload is not JSON")?;
    let signed = payload["critical"]["image"]["docker-manifest-digest"].as_str().unwrap_or_default();
    ensure!(signed == digest, "The signature is for another image ({})", if signed.is_empty() { "none" } else { signed });
    Ok(())
}

/// Verifies the Rekor bundle of a keyless signature and returns when it was logged.
fn check_bundle(bundle: &Value, signature: &[u8], payload: &[u8], certificate_pem: &str) -> Result<i64> {
    let entry = &bundle["Payload"];
    let body = entry["body"].as_str().context("The Rekor bundle has no entry")?;
    let integrated = entry["integratedTime"].as_i64().context("The Rekor bundle has no time")?;
    let index = entry["logIndex"].as_i64().context("The Rekor bundle has no index")?;
    let log = entry["logID"].as_str().context("The Rekor bundle has no log ID")?;
    let set = b64(bundle["SignedEntryTimestamp"].as_str().context("The Rekor bundle is not signed")?)?;
    let (_, key) = ROOT.logs.iter().find(|(id, _)| id == log).context("The bundle is from an unknown transparency log")?;
    // The signed entry timestamp covers the entry as canonical JSON: keys sorted, no blanks.
    let canonical = format!(
        r#"{{"body":{},"integratedTime":{integrated},"logID":{},"logIndex":{index}}}"#,
        serde_json::to_string(body)?,
        serde_json::to_string(log)?
    );
    ensure!(key_from_der(key)?.verify(canonical.as_bytes(), &set), "Rekor's signature on the bundle is invalid");
    let entry: Value = serde_json::from_slice(&b64(body)?).context("The Rekor entry is not JSON")?;
    let spec = &entry["spec"];
    let hash = spec["data"]["hash"]["value"].as_str().unwrap_or_default();
    ensure!(hash == format!("{:x}", Sha256::digest(payload)), "The Rekor entry is for another payload");
    let logged_signature = b64(spec["signature"]["content"].as_str().unwrap_or_default())?;
    ensure!(logged_signature == signature, "The Rekor entry has another signature");
    let logged_certificate = b64(spec["signature"]["publicKey"]["content"].as_str().unwrap_or_default())?;
    ensure!(
        String::from_utf8_lossy(&logged_certificate).trim() == certificate_pem.trim(),
        "The Rekor entry has another certificate"
    );
    Ok(integrated)
}

/// The identity (e-mail or URI) and OIDC issuer Fulcio wrote into a certificate.
fn identity(cert: &X509Certificate) -> (String, String) {
    let identity = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .and_then(|san| {
            san.value.general_names.iter().find_map(|name| match name {
                GeneralName::RFC822Name(email) => Some(email.to_string()),
                GeneralName::URI(uri) => Some(uri.to_string()),
                _ => None,
            })
        })
        .unwrap_or_default();
    let extension = |oid: &str| cert.extensions().iter().find(|e| e.oid.to_id_string() == oid).map(|e| e.value.to_vec());
    let issuer = extension(OID_ISSUER_V2)
        .and_then(|der| {
            // A DER UTF8String: tag, length, text.
            let (_, value) = x509_parser::der_parser::der::parse_der_utf8string(&der).ok()?;
            value.as_str().ok().map(str::to_string)
        })
        .or_else(|| extension(OID_ISSUER_V1).map(|raw| String::from_utf8_lossy(&raw).into_owned()))
        .unwrap_or_default();
    (identity, issuer)
}

/// A keyless signature: the certificate, its chain to Fulcio, the signature and the Rekor bundle.
fn keyless(signed: &Signed, pem: &str, signers: &[&TrustedSigner]) -> Result<Finding> {
    let block = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
        .next()
        .context("The signature's certificate is not PEM")?
        .map_err(|e| anyhow!("Invalid certificate: {e}"))?;
    let (_, cert) = X509Certificate::from_der(&block.contents).map_err(|e| anyhow!("Invalid certificate: {e}"))?;
    let issued = ROOT.authorities.iter().any(|ca| {
        X509Certificate::from_der(ca)
            .ok()
            .is_some_and(|(_, ca)| ca.subject() == cert.issuer() && cert.verify_signature(Some(ca.public_key())).is_ok())
    });
    ensure!(issued, "The certificate was not issued by Sigstore's Fulcio");
    let code_signing = cert
        .extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|eku| eku.value.code_signing || eku.value.other.iter().any(|o| o.to_id_string() == OID_CODE_SIGNING));
    ensure!(code_signing, "The certificate is not for code signing");
    let key = PublicKey::from_spki(cert.public_key())?;
    ensure!(key.verify(&signed.payload, &signed.signature), "The signature does not match its certificate");
    let bundle = signed.bundle.as_ref().context("The keyless signature has no Rekor bundle, so when it was made is unknown")?;
    let logged = check_bundle(bundle, &signed.signature, &signed.payload, pem)?;
    let validity = cert.validity();
    ensure!(
        validity.not_before.timestamp() <= logged && logged <= validity.not_after.timestamp(),
        "The signature was logged outside the certificate's lifetime"
    );
    let (identity, issuer) = identity(&cert);
    Ok(match signers.iter().find(|s| s.keyless() && s.matches(&identity, &issuer)) {
        Some(signer) => Finding::Verified { signer: signer.name.clone(), issuer, method: "keyless", logged },
        None => Finding::Signed {
            signer: identity,
            issuer,
            method: "keyless",
            logged,
            detail: "A valid keyless signature, logged in Rekor. Trust this identity to count it as verified.".into(),
        },
    })
}

fn check(signed: &Signed, digest: &str, signers: &[&TrustedSigner]) -> Finding {
    if let Err(e) = check_payload(&signed.payload, digest) {
        return Finding::Invalid(e.to_string());
    }
    if let Some(pem) = &signed.certificate {
        return keyless(signed, pem, signers).unwrap_or_else(|e| Finding::Invalid(e.to_string()));
    }
    for signer in signers.iter().filter(|s| !s.keyless()) {
        if public_key(&signer.public_key).is_ok_and(|key| key.verify(&signed.payload, &signed.signature)) {
            return Finding::Verified { signer: signer.name.clone(), issuer: String::new(), method: "key", logged: 0 };
        }
    }
    Finding::Signed {
        signer: String::new(),
        issuer: String::new(),
        method: "key",
        logged: 0,
        detail: "Signed with a key, but no trusted signer's public key matches. Add the signer's cosign.pub to verify it.".into(),
    }
}

/// The best of several findings: a verified signature wins over a valid untrusted one, which wins over invalid ones.
pub(crate) fn best(findings: Vec<Finding>) -> (SignatureState, Finding) {
    let rank = |f: &Finding| match f {
        Finding::Verified { .. } => 0,
        Finding::Signed { .. } => 1,
        Finding::Invalid(_) => 2,
    };
    let best = findings.into_iter().min_by_key(rank).unwrap_or(Finding::Invalid("No signatures".into()));
    let state = match best {
        Finding::Verified { .. } => SignatureState::Verified,
        Finding::Signed { .. } => SignatureState::Signed,
        Finding::Invalid(_) => SignatureState::Invalid,
    };
    (state, best)
}

impl Registry {
    /// The signatures of the legacy `.sig` tag, or `None` when the image has none.
    async fn signatures(&self, repo: &str, digest: &str) -> Result<Option<Vec<Signed>>> {
        let scope = format!("repository:{repo}:pull");
        let tag = format!("{}.sig", digest.replace(':', "-"));
        let path = format!("v2/{repo}/manifests/{tag}");
        // A HEAD first: Docker Hub counts manifest GETs (even missing ones) against the pull limit, HEADs not.
        let head = self.authorized(reqwest::Method::HEAD, &path, &scope).await?;
        if head.status().as_u16() == 404 {
            return Ok(None);
        }
        let response = self.get(&path, &scope).await?;
        if response.status().as_u16() == 404 {
            return Ok(None);
        }
        let manifest = json(response).await?;
        let layers = manifest["layers"].as_array().context("The signature manifest has no layers")?;
        let mut found = Vec::new();
        for layer in layers.iter().take(MAX_SIGNATURES) {
            let annotations = &layer["annotations"];
            let Some(signature) = annotations[SIGNATURE].as_str() else { continue };
            let blob = layer["digest"].as_str().context("A signature layer has no digest")?;
            found.push(Signed {
                signature: b64(signature)?,
                payload: self.blob(repo, blob, PAYLOAD_LIMIT).await?,
                certificate: annotations[CERTIFICATE].as_str().filter(|c| !c.trim().is_empty()).map(str::to_string),
                bundle: annotations[BUNDLE].as_str().and_then(|b| serde_json::from_str(b).ok()),
            });
        }
        Ok(Some(found))
    }

    /// Whether the image has Sigstore bundles as OCI referrers, which this app recognises but does not verify.
    async fn has_bundles(&self, repo: &str, digest: &str) -> bool {
        let scope = format!("repository:{repo}:pull");
        let Ok(response) = self.get(&format!("v2/{repo}/referrers/{digest}"), &scope).await else { return false };
        if !response.status().is_success() {
            return false;
        }
        let Ok(index) = body(response, METADATA).await.and_then(|b| serde_json::from_slice::<Value>(&b).map_err(Into::into)) else {
            return false;
        };
        index["manifests"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|m| m["artifactType"].as_str().is_some_and(|t| t.starts_with("application/vnd.dev.sigstore.bundle")))
    }

    /// Verifies the image `digest` of `repo` against the trusted signers that cover `qualified` (the repository with its
    /// registry).
    pub(super) async fn verify(&self, repo: &str, qualified: &str, digest: &str, signers: &[TrustedSigner]) -> Result<(SignatureState, Finding)> {
        let signers: Vec<&TrustedSigner> = signers.iter().filter(|s| s.covers(qualified)).collect();
        match self.signatures(repo, digest).await? {
            Some(found) if !found.is_empty() => Ok(best(found.iter().map(|s| check(s, digest, &signers)).collect())),
            Some(_) => Ok((SignatureState::Invalid, Finding::Invalid("The signature tag holds no Cosign signatures".into()))),
            None if self.has_bundles(repo, digest).await => Ok((
                SignatureState::Unsupported,
                Finding::Invalid("Signed with Sigstore bundles attached as OCI referrers, which this version does not verify".into()),
            )),
            None => Ok((SignatureState::Unsigned, Finding::Invalid("No Cosign signature found for this digest".into()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_trusted_root_has_fulcio_and_rekor() {
        assert!(ROOT.authorities.len() >= 2);
        for ca in &ROOT.authorities {
            let (_, cert) = X509Certificate::from_der(ca).unwrap();
            assert!(cert.subject().to_string().contains("sigstore"), "{}", cert.subject());
        }
        // rekor.sigstore.dev, whose log ID cosign writes into every bundle.
        assert!(ROOT.logs.iter().any(|(id, _)| id == "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"));
        for (_, key) in &ROOT.logs {
            assert!(key_from_der(key).is_ok());
        }
    }

    #[test]
    fn key_signatures_verify_only_with_the_matching_key() {
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        // SubjectPublicKeyInfo for a P-256 key: the fixed prefix, then the uncompressed point.
        let mut spki = hex_decode("3059301306072a8648ce3d020106082a8648ce3d030107034200");
        spki.extend_from_slice(pair.public_key().as_ref());
        let b64 = base64::engine::general_purpose::STANDARD.encode(&spki);
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n");
        let digest = format!("sha256:{}", "a".repeat(64));
        let payload = format!(r#"{{"critical":{{"identity":{{"docker-reference":"ghcr.io/acme/app"}},"image":{{"docker-manifest-digest":"{digest}"}},"type":"cosign container image signature"}},"optional":null}}"#).into_bytes();
        let signature = pair.sign(&rng, &payload).unwrap().as_ref().to_vec();
        let signed = Signed { signature, payload, certificate: None, bundle: None };

        let ours = TrustedSigner { name: "Acme".into(), scope: "ghcr.io/acme/".into(), public_key: pem, ..Default::default() };
        assert!(matches!(check(&signed, &digest, &[&ours]), Finding::Verified { ref signer, method: "key", .. } if signer == "Acme"));
        assert!(matches!(check(&signed, &digest, &[]), Finding::Signed { method: "key", .. }));
        let other = format!("sha256:{}", "b".repeat(64));
        assert!(matches!(check(&signed, &other, &[&ours]), Finding::Invalid(ref e) if e.contains("another image")));
        let mut tampered = Signed { payload: signed.payload.clone(), signature: signed.signature.clone(), certificate: None, bundle: None };
        tampered.payload.push(b' ');
        assert!(matches!(check(&tampered, &digest, &[&ours]), Finding::Signed { .. }));
    }

    #[test]
    fn a_certificate_from_elsewhere_is_not_keyless_proof() {
        // Any self-made certificate fails at the first step: it is not issued by Fulcio.
        let pem = "-----BEGIN CERTIFICATE-----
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
        let digest = format!("sha256:{}", "a".repeat(64));
        let payload = format!(r#"{{"critical":{{"image":{{"docker-manifest-digest":"{digest}"}}}}}}"#).into_bytes();
        let signed = Signed { signature: vec![1, 2, 3], payload, certificate: Some(pem.into()), bundle: None };
        assert!(matches!(check(&signed, &digest, &[]), Finding::Invalid(ref e) if e.contains("Fulcio")));
    }

    #[test]
    fn the_best_finding_wins() {
        let (state, _) = best(vec![Finding::Invalid("x".into()), Finding::Verified { signer: "a".into(), issuer: String::new(), method: "key", logged: 0 }]);
        assert_eq!(state, SignatureState::Verified);
        let (state, _) = best(vec![Finding::Invalid("x".into())]);
        assert_eq!(state, SignatureState::Invalid);
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
