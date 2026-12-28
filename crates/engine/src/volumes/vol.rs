//! Engine volume operations the other volume modules build on.

use crate::client::Engine;
use anyhow::{anyhow, Result};
use bollard::errors::Error as DockerError;
use bollard::models as bm;
use std::collections::HashMap;

/// Set on every volume this app creates for a job. The engine hands back an existing volume when asked to create one
/// that exists, so reading this label back proves the volume is new.
pub const CREATED_BY: &str = "dev.containerdesktop.created-by";

pub async fn inspect(engine: &Engine, name: &str) -> Result<Option<bm::Volume>> {
    match engine.docker().inspect_volume(name).await {
        Ok(volume) => Ok(Some(volume)),
        Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => Ok(None),
        Err(e) => Err(anyhow!("{e}")),
    }
}

pub async fn exists(engine: &Engine, name: &str) -> Result<bool> {
    Ok(inspect(engine, name).await?.is_some())
}

pub async fn require(engine: &Engine, name: &str) -> Result<bm::Volume> {
    inspect(engine, name).await?.ok_or_else(|| anyhow!("The volume {name} does not exist."))
}

pub async fn list_all(engine: &Engine) -> Result<Vec<bm::Volume>> {
    let listed = engine.docker().list_volumes(None::<bollard::query_parameters::ListVolumesOptions>).await.map_err(|e| anyhow!("{e}"))?;
    Ok(listed.volumes.unwrap_or_default())
}

/// Creates a volume that must not exist yet. Nothing is created, and nothing existing is touched, when the name is taken.
pub async fn create_new(engine: &Engine, name: &str, mut labels: HashMap<String, String>, job: &str) -> Result<()> {
    if exists(engine, name).await? {
        return Err(anyhow!("A volume named {name} already exists. Nothing was changed."));
    }
    labels.insert(CREATED_BY.to_string(), job.to_string());
    let body = bm::VolumeCreateOptions { name: Some(name.to_string()), driver: Some("local".to_string()), driver_opts: None, labels: Some(labels), cluster_volume_spec: None };
    let created = engine.docker().create_volume(body).await.map_err(|e| anyhow!("could not create the volume {name}: {e}"))?;
    if created.labels.get(CREATED_BY).map(String::as_str) != Some(job) {
        return Err(anyhow!("A volume named {name} appeared while the operation started. It was left untouched."));
    }
    Ok(())
}

/// Removes a volume this code created itself; failures are not interesting.
pub async fn remove_created(engine: &Engine, name: &str) {
    crate::fs::drop_volume_helper(engine, name).await;
    let options = bollard::query_parameters::RemoveVolumeOptionsBuilder::default().force(false).build();
    let _ = engine.docker().remove_volume(name, Some(options)).await;
}
