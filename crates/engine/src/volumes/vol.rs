//! Engine volume operations the other volume modules build on.

use crate::client::Engine;
use anyhow::{anyhow, ensure, Result};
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
    ensure!(cd_models::valid_object_name(name), "Invalid volume name: {name}");
    let volume = inspect(engine, name).await?.ok_or_else(|| anyhow!("The volume {name} does not exist."))?;
    ensure!(volume.name == name, "Docker did not return the requested volume {name}.");
    Ok(volume)
}

/// Docker resolves a named mount at container creation and can silently create a missing volume.
pub(crate) async fn recheck(engine: &Engine, expected: &bm::Volume) -> Result<()> {
    let found = require(engine, &expected.name).await?;
    ensure!(
        found.created_at == expected.created_at && found.driver == expected.driver && found.mountpoint == expected.mountpoint
            && found.labels == expected.labels && found.options == expected.options,
        "The volume {} changed during the operation. Check it before trying again.", expected.name
    );
    Ok(())
}

pub async fn list_all(engine: &Engine) -> Result<Vec<bm::Volume>> {
    let listed = engine.docker().list_volumes(None::<bollard::query_parameters::ListVolumesOptions>).await.map_err(|e| anyhow!("{e}"))?;
    Ok(listed.volumes.unwrap_or_default())
}

/// Creates a volume that must not exist yet. Nothing is created, and nothing existing is touched, when the name is taken.
pub async fn create_new(engine: &Engine, name: &str, mut labels: HashMap<String, String>, job: &str) -> Result<bm::Volume> {
    if exists(engine, name).await? {
        return Err(anyhow!("A volume named {name} already exists. Nothing was changed."));
    }
    labels.insert(CREATED_BY.to_string(), job.to_string());
    let body = bm::VolumeCreateOptions { name: Some(name.to_string()), driver: Some("local".to_string()), driver_opts: None, labels: Some(labels), cluster_volume_spec: None };
    let created = engine.docker().create_volume(body).await.map_err(|e| anyhow!("could not create the volume {name}: {e}"))?;
    if created.name != name || created.labels.get(CREATED_BY).map(String::as_str) != Some(job) {
        return Err(anyhow!("A volume named {name} appeared while the operation started. It was left untouched."));
    }
    Ok(created)
}

/// Never remove a volume that has been recreated under the same name.
pub async fn remove_created(engine: &Engine, name: &str, job: &str) -> Result<()> {
    let Some(found) = inspect(engine, name).await? else { return Ok(()) };
    if found.labels.get(CREATED_BY).map(String::as_str) != Some(job) {
        return Err(anyhow!("The volume {name} is not owned by this operation. It was left untouched."));
    }
    let options = bollard::query_parameters::RemoveVolumeOptionsBuilder::default().force(false).build();
    engine.docker().remove_volume(name, Some(options)).await?;
    Ok(())
}
