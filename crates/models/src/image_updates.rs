//! Image update awareness: whether a tag moved in its registry, who signed an image, and the previous image of a tag
//! kept for a week after each pull that replaced it.

use serde::{Deserialize, Serialize};

/// How long the image a pull replaced stays available to roll back to.
pub const ROLLBACK_DAYS: i64 = 7;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// Not checked, or no registry digest to compare (built or loaded locally).
    #[default]
    Unknown,
    /// The tag still points at the local image.
    Current,
    /// The registry has a newer image under this tag.
    Available,
    /// The registry could not be asked.
    Failed,
}

/// One local tag compared with its registry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub struct ImageUpdate {
    pub image_id: String,
    /// The tag as the engine lists it, such as `postgres:17-alpine`.
    pub reference: String,
    pub state: UpdateState,
    /// What the local image was pulled as, from its repo digests.
    pub local_digest: Option<String>,
    /// What the tag points at in the registry now.
    pub remote_digest: Option<String>,
    /// Unix seconds.
    pub checked: i64,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    #[default]
    Unknown,
    /// A valid signature of a trusted signer.
    Verified,
    /// A valid keyless signature, logged in Rekor, whose identity is not trusted yet; or a key signature without a
    /// matching trusted key.
    Signed,
    /// No Cosign signature found.
    Unsigned,
    /// Signatures exist but none is valid for this image.
    Invalid,
    /// Only signature formats this app does not verify, such as Sigstore bundles attached as OCI referrers.
    Unsupported,
    /// The registry could not be asked.
    Failed,
}

/// The result of verifying one image digest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SignatureCheck {
    pub reference: String,
    pub digest: String,
    pub state: SignatureState,
    /// The trusted signer's name, or the certificate identity of a keyless signature.
    pub signer: String,
    /// The OIDC issuer of a keyless signature.
    pub issuer: String,
    /// `key` or `keyless`.
    pub method: String,
    /// Unix seconds when Rekor logged a keyless signature.
    #[serde(default)]
    pub logged: i64,
    pub detail: String,
    /// Unix seconds.
    pub checked: i64,
}

/// Whose signatures count as verified, for which repositories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct TrustedSigner {
    pub name: String,
    /// Repository prefix, such as `ghcr.io/acme/` or `docker.io/library/`. Empty covers every repository.
    pub scope: String,
    /// A PEM public key (`cosign.pub`) for key-based signatures. Empty for keyless.
    #[serde(default)]
    pub public_key: String,
    /// Keyless: the certificate identity, an e-mail address or a URI. A trailing `*` matches a prefix.
    #[serde(default)]
    pub identity: String,
    /// Keyless: the OIDC issuer, such as `https://token.actions.githubusercontent.com`.
    #[serde(default)]
    pub issuer: String,
}

impl TrustedSigner {
    pub fn keyless(&self) -> bool {
        self.public_key.trim().is_empty()
    }

    /// Whether this signer covers `repository` (`host/path`, with `docker.io/library/` for official images).
    pub fn covers(&self, repository: &str) -> bool {
        let scope = self.scope.trim().trim_end_matches('/');
        self.scope.trim().is_empty() || repository == scope || repository.strip_prefix(scope).is_some_and(|s| s.starts_with('/'))
    }

    /// Whether a keyless certificate's identity and issuer belong to this signer.
    pub fn matches(&self, identity: &str, issuer: &str) -> bool {
        if self.identity.is_empty() || self.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return false;
        }
        match self.identity.strip_suffix('*') {
            Some(prefix) => identity.starts_with(prefix),
            None => identity == self.identity,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Give the signer a name".into());
        }
        let key = !self.public_key.trim().is_empty();
        let keyless = !self.identity.trim().is_empty() || !self.issuer.trim().is_empty();
        match (key, keyless) {
            (true, true) => Err("Use either a public key or a keyless identity, not both".into()),
            (false, false) => Err("Add a public key, or a keyless identity and issuer".into()),
            (true, false) if !self.public_key.contains("-----BEGIN PUBLIC KEY-----") => {
                Err("Paste the PEM public key, starting with -----BEGIN PUBLIC KEY-----".into())
            }
            (false, true) if self.identity.trim().is_empty() || !self.issuer.trim().starts_with("https://") => {
                Err("A keyless signer needs an identity and an https:// issuer".into())
            }
            _ => Ok(()),
        }
    }
}

/// The image a pull replaced under a tag. Rolling back tags it again; rolling back twice returns to the newer one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RollbackPoint {
    pub reference: String,
    /// The image the tag pointed at before the pull, kept until `expires`.
    pub previous_id: String,
    /// The image the tag points at after the pull.
    pub current_id: String,
    /// Unix seconds.
    pub created: i64,
    pub expires: i64,
    /// The tag points at `previous_id` again.
    #[serde(default)]
    pub rolled_back: bool,
}

/// The repository of a reference the way signers scope it: `docker.io/library/nginx` for `nginx`.
pub fn qualified_repository(reference: &str) -> String {
    let (name, _) = crate::split_image(reference);
    match name.split_once('/') {
        Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => name,
        Some(_) => format!("docker.io/{name}"),
        None => format!("docker.io/library/{name}"),
    }
}

/// Signatures and trusted signer policies are repository-specific, even for identical manifests.
pub fn signature_key(reference: &str, digest: &str) -> String {
    format!("{}@{digest}", qualified_repository(reference))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signers_cover_their_repositories_and_identities() {
        let signer = TrustedSigner {
            name: "Distroless".into(),
            scope: "gcr.io/distroless/".into(),
            identity: "keyless@distroless.iam.gserviceaccount.com".into(),
            issuer: "https://accounts.google.com".into(),
            ..Default::default()
        };
        assert!(signer.validate().is_ok());
        assert!(signer.keyless());
        assert!(signer.covers("gcr.io/distroless/static-debian12"));
        assert!(!signer.covers("gcr.io/other/static"));
        assert!(signer.matches("keyless@distroless.iam.gserviceaccount.com", "https://accounts.google.com/"));
        assert!(!signer.matches("keyless@distroless.iam.gserviceaccount.com", "https://github.com/login/oauth"));
        let actions = TrustedSigner {
            name: "Our CI".into(),
            identity: "https://github.com/acme/app/.github/workflows/*".into(),
            issuer: "https://token.actions.githubusercontent.com".into(),
            ..Default::default()
        };
        assert!(actions.covers("docker.io/library/nginx"));
        assert!(actions.matches("https://github.com/acme/app/.github/workflows/release.yml@refs/tags/v1", "https://token.actions.githubusercontent.com"));
        assert!(!actions.matches("https://github.com/evil/app/.github/workflows/x.yml", "https://token.actions.githubusercontent.com"));
        assert!(TrustedSigner { name: "x".into(), ..Default::default() }.validate().is_err());
    }

    #[test]
    fn same_digest_shares_a_check_only_within_the_same_repository() {
        let key = signature_key("nginx:1", "sha256:abc");
        assert_eq!(key, signature_key("docker.io/library/nginx:2", "sha256:abc"));
        assert_ne!(key, signature_key("mirror.test/library/nginx:1", "sha256:abc"));
        let signer = TrustedSigner { scope: "ghcr.io/acme".into(), ..Default::default() };
        assert!(signer.covers("ghcr.io/acme/app"));
        assert!(!signer.covers("ghcr.io/acme-other/app"));
    }

    #[test]
    fn references_are_qualified_like_docker_does() {
        assert_eq!(qualified_repository("nginx:1.27"), "docker.io/library/nginx");
        assert_eq!(qualified_repository("grafana/grafana:11"), "docker.io/grafana/grafana");
        assert_eq!(qualified_repository("ghcr.io/acme/web:2"), "ghcr.io/acme/web");
        assert_eq!(qualified_repository("localhost:5000/app"), "localhost:5000/app");
    }
}
