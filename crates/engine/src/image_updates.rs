//! Image update awareness on the engine's side: the tags that can be compared with a registry, the image a pull
//! replaced (kept for [`ROLLBACK_DAYS`] so the tag can be moved back), and whose signatures count as verified.
//!
//! Rollback points are kept per engine, by image ID, in one small JSON file next to the pins; trusted signers in
//! another, for every engine.

use crate::client::Engine;
use crate::create::said;
use anyhow::{anyhow, Context, Result};
use bollard::query_parameters as qp;
use cd_models::{normalize_image_id, RollbackPoint, TrustedSigner, ROLLBACK_DAYS};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const VERSION: u32 = 1;
const DAY: i64 = 86_400;

/// The files are read, changed and written back as a whole, so changes from different commands queue up.
static WRITING: Mutex<()> = Mutex::new(());

/// A missing file is empty; a damaged one is an error and is left alone, so it can never make a prune delete an image
/// that should be kept.
fn read<T: DeserializeOwned + Default>(path: &Path, what: &str) -> Result<T> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(anyhow!("The {what} {} could not be read: {e}", path.display())),
    };
    #[derive(Deserialize)]
    struct Versioned {
        #[serde(default)]
        version: u32,
    }
    if serde_json::from_slice::<Versioned>(&bytes).is_ok_and(|v| v.version > VERSION) {
        return Err(anyhow!("The {what} {} was written by a newer version of the app.", path.display()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| anyhow!("The {what} {} is damaged ({e}). Nothing was changed; fix or remove the file.", path.display()))
}

fn write<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("Could not create {}", dir.display()))?;
    }
    let mut temp = path.to_path_buf().into_os_string();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    std::fs::write(&temp, serde_json::to_vec_pretty(value)?).with_context(|| format!("Could not write {}", temp.display()))?;
    std::fs::rename(&temp, path).with_context(|| format!("Could not replace {}", path.display()))
}

#[derive(Serialize, Deserialize, Default)]
struct RollbackFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    engines: BTreeMap<String, Vec<RollbackPoint>>,
}

pub struct RollbackStore {
    path: PathBuf,
}

impl RollbackStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn change<R>(&self, engine: &str, f: impl FnOnce(&mut Vec<RollbackPoint>) -> Result<R>) -> Result<(R, Vec<RollbackPoint>)> {
        let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let mut file: RollbackFile = read(&self.path, "rollback list")?;
        let points = file.engines.entry(engine.to_string()).or_default();
        let before = points.clone();
        let result = f(points)?;
        let after = points.clone();
        if after != before {
            file.version = VERSION;
            file.engines.retain(|_, points| !points.is_empty());
            write(&self.path, &file)?;
        }
        Ok((result, after))
    }

    /// Remembers that a pull moved `reference` from `previous` to `current`. A newer pull of the same tag replaces the
    /// point, as only the image right before the last pull is kept.
    pub fn record(&self, engine: &str, reference: &str, previous: &str, current: &str, now: i64) -> Result<Vec<RollbackPoint>> {
        let (previous, current) = (normalize_image_id(previous), normalize_image_id(current));
        if previous.is_empty() || previous == current {
            return self.list(engine, now);
        }
        Ok(self
            .change(engine, |points| {
                points.retain(|p| p.reference != reference);
                points.push(RollbackPoint {
                    reference: reference.to_string(),
                    previous_id: previous,
                    current_id: current,
                    created: now,
                    expires: now + ROLLBACK_DAYS * DAY,
                    rolled_back: false,
                });
                Ok(())
            })?
            .1)
    }

    /// The points that have not expired.
    pub fn list(&self, engine: &str, now: i64) -> Result<Vec<RollbackPoint>> {
        let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let mut file: RollbackFile = read(&self.path, "rollback list")?;
        let mut points = file.engines.remove(engine).unwrap_or_default();
        points.retain(|p| p.expires > now);
        Ok(points)
    }

    /// The images to keep out of a prune: both sides of every point that has not expired.
    pub fn ids(&self, engine: &str, now: i64) -> Result<HashSet<String>> {
        Ok(self.list(engine, now)?.into_iter().flat_map(|p| [p.previous_id, p.current_id]).collect())
    }

    /// Drops expired points and those whose images the engine no longer has. `present` must come from a successful
    /// listing of the engine's images.
    pub fn tidy(&self, engine: &str, present: &HashSet<String>, now: i64) -> Result<Vec<RollbackPoint>> {
        Ok(self
            .change(engine, |points| {
                points.retain(|p| p.expires > now && present.contains(&p.previous_id) && present.contains(&p.current_id));
                Ok(())
            })?
            .1)
    }

    /// Swaps the two images of a point, after the engine moved the tag.
    pub fn swap(&self, engine: &str, reference: &str, now: i64) -> Result<RollbackPoint> {
        self.change(engine, |points| {
            let point = points
                .iter_mut()
                .find(|p| p.reference == reference && p.expires > now)
                .with_context(|| format!("There is nothing to roll back for {reference}."))?;
            std::mem::swap(&mut point.previous_id, &mut point.current_id);
            point.rolled_back = !point.rolled_back;
            Ok(point.clone())
        })
        .map(|(point, _)| point)
    }

    pub fn point(&self, engine: &str, reference: &str, now: i64) -> Result<RollbackPoint> {
        self.list(engine, now)?
            .into_iter()
            .find(|p| p.reference == reference)
            .with_context(|| format!("There is nothing to roll back for {reference}, or its week is over."))
    }
}

#[derive(Serialize, Deserialize, Default)]
struct SignerFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    signers: Vec<TrustedSigner>,
}

pub struct SignerStore {
    path: PathBuf,
}

impl SignerStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn list(&self) -> Result<Vec<TrustedSigner>> {
        let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        Ok(read::<SignerFile>(&self.path, "trusted signers list")?.signers)
    }

    pub fn save(&self, signers: Vec<TrustedSigner>) -> Result<Vec<TrustedSigner>> {
        let mut clean = Vec::new();
        for mut signer in signers {
            signer.name = signer.name.trim().to_string();
            signer.scope = signer.scope.trim().to_string();
            signer.identity = signer.identity.trim().to_string();
            signer.issuer = signer.issuer.trim().to_string();
            signer.public_key = signer.public_key.trim().to_string();
            signer.validate().map_err(|e| anyhow!("{}: {e}", if signer.name.is_empty() { "Signer" } else { &signer.name }))?;
            if !signer.public_key.is_empty() {
                crate::registry::public_key(&signer.public_key).with_context(|| format!("{}: the public key cannot be used", signer.name))?;
            }
            clean.push(signer);
        }
        let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        write(&self.path, &SignerFile { version: VERSION, signers: clean.clone() })?;
        Ok(clean)
    }
}

/// One tag of a local image, with the digests the engine recorded when it was pulled.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalTag {
    pub image_id: String,
    pub reference: String,
    pub repo_digests: Vec<String>,
}

/// The digest a tag's repository recorded, from entries like `nginx@sha256:…` or `docker.io/library/nginx@sha256:…`.
pub fn recorded_digest(reference: &str, repo_digests: &[String]) -> Option<String> {
    let wanted = cd_models::qualified_repository(reference);
    repo_digests.iter().find_map(|entry| {
        let (name, digest) = entry.split_once('@')?;
        (cd_models::qualified_repository(name) == wanted && cd_models::registry::valid_digest(digest)).then(|| digest.to_string())
    })
}

impl Engine {
    /// Every tag of every local image, skipping `<none>`.
    pub async fn local_tags(&self) -> Result<Vec<LocalTag>> {
        let options = qp::ListImagesOptionsBuilder::default().all(false).build();
        let images = self.docker().list_images(Some(options)).await.map_err(said)?;
        let mut tags = Vec::new();
        for image in images {
            for reference in image.repo_tags.iter().filter(|t| !t.starts_with("<none>")) {
                tags.push(LocalTag {
                    image_id: normalize_image_id(&image.id),
                    reference: reference.clone(),
                    repo_digests: image.repo_digests.iter().filter(|d| !d.starts_with("<none>")).cloned().collect(),
                });
            }
        }
        tags.sort_by(|a, b| a.reference.cmp(&b.reference));
        Ok(tags)
    }

    /// The ID the engine has for `reference`, or `None` when it has no such image.
    pub async fn image_id_of(&self, reference: &str) -> Result<Option<String>> {
        match self.docker().inspect_image(reference).await {
            Ok(image) => Ok(image.id.map(|id| normalize_image_id(&id))),
            Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => Ok(None),
            Err(e) => Err(said(e)),
        }
    }

    /// Points `reference` at `id` again, which must be a local image.
    pub async fn move_tag(&self, id: &str, reference: &str) -> Result<()> {
        let (repository, tag) = cd_models::tag_target(reference).map_err(|e| anyhow!(e))?;
        let options = qp::TagImageOptionsBuilder::default().repo(&repository).tag(&tag).build();
        self.docker().tag_image(id, Some(options)).await.map_err(said)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cd-updates-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_pull_keeps_the_previous_image_for_a_week_and_rolls_back_both_ways() {
        let dir = dir("rollback");
        let store = RollbackStore::new(dir.join("image-rollbacks.json"));
        let now = 1_000_000;
        assert!(store.record("e", "nginx:1.27", "sha256:aaaa", "sha256:aaaa", now).unwrap().is_empty(), "an unchanged pull keeps nothing");
        store.record("e", "nginx:1.27", "sha256:aaaa", "sha256:bbbb", now).unwrap();
        store.record("other", "nginx:1.27", "sha256:cccc", "sha256:dddd", now).unwrap();
        let points = store.list("e", now).unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].expires, now + 7 * DAY);
        assert_eq!(store.ids("e", now).unwrap(), HashSet::from(["sha256:aaaa".to_string(), "sha256:bbbb".to_string()]));

        let back = store.swap("e", "nginx:1.27", now + 10).unwrap();
        assert!(back.rolled_back && back.current_id == "sha256:aaaa" && back.previous_id == "sha256:bbbb");
        let forward = store.swap("e", "nginx:1.27", now + 20).unwrap();
        assert!(!forward.rolled_back && forward.current_id == "sha256:bbbb");

        assert!(store.list("e", now + 7 * DAY).unwrap().is_empty(), "the week is over");
        assert!(store.swap("e", "nginx:1.27", now + 8 * DAY).is_err());
        let present = HashSet::from(["sha256:bbbb".to_string()]);
        assert!(store.tidy("e", &present, now).unwrap().is_empty(), "an image that is gone ends the point");
        assert_eq!(store.list("other", now).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_damaged_rollback_list_is_an_error_and_is_left_alone() {
        let dir = dir("damaged");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image-rollbacks.json");
        std::fs::write(&path, b"{ nope").unwrap();
        let store = RollbackStore::new(&path);
        assert!(store.ids("e", 0).unwrap_err().to_string().contains("damaged"));
        assert!(store.record("e", "a:b", "sha256:1", "sha256:2", 0).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{ nope");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn signers_are_validated_before_they_are_saved() {
        let dir = dir("signers");
        let store = SignerStore::new(dir.join("trusted-signers.json"));
        assert!(store.list().unwrap().is_empty());
        let keyless = TrustedSigner {
            name: " Distroless ".into(),
            scope: "gcr.io/distroless/".into(),
            identity: "keyless@distroless.iam.gserviceaccount.com".into(),
            issuer: "https://accounts.google.com".into(),
            ..Default::default()
        };
        let saved = store.save(vec![keyless]).unwrap();
        assert_eq!(saved[0].name, "Distroless");
        assert_eq!(store.list().unwrap(), saved);
        let broken = TrustedSigner { name: "Key".into(), public_key: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----".into(), ..Default::default() };
        assert!(store.save(vec![broken]).is_err());
        assert_eq!(store.list().unwrap(), saved, "a refused save changes nothing");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_recorded_digest_belongs_to_the_tags_repository() {
        let d1 = format!("sha256:{}", "1".repeat(64));
        let d2 = format!("sha256:{}", "2".repeat(64));
        let digests = vec![format!("ghcr.io/acme/web@{d1}"), format!("nginx@{d2}")];
        assert_eq!(recorded_digest("nginx:1.27", &digests), Some(d2.clone()));
        assert_eq!(recorded_digest("docker.io/library/nginx:latest", &digests), Some(d2));
        assert_eq!(recorded_digest("ghcr.io/acme/web:2", &digests), Some(d1));
        assert_eq!(recorded_digest("redis:7", &digests), None);
    }
}
