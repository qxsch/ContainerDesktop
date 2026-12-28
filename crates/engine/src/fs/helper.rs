//! Volumes cannot be read from the engine directly, so a tiny labelled helper container with the
//! volume mounted is used. Helpers are hidden from the UI, closed when the browser closes and
//! swept when idle.

use crate::client::Engine;
use anyhow::{anyhow, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const HELPER_LABEL: &str = "dev.containerdesktop.helper";
const VOLUME_LABEL: &str = "dev.containerdesktop.volume";
pub const MOUNT: &str = "/vol";
pub(crate) const IMAGE: &str = "busybox:latest";

fn last_used() -> &'static Mutex<HashMap<String, Instant>> {
    static MAP: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn helper_name(volume: &str) -> String {
    let safe: String = volume
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' { c } else { '_' })
        .take(80)
        .collect();
    format!("cd-fs-{safe}")
}

pub(crate) async fn ensure_image(engine: &Engine) -> Result<()> {
    let docker = engine.docker();
    if docker.inspect_image(IMAGE).await.is_ok() {
        return Ok(());
    }
    let opts = qp::CreateImageOptionsBuilder::default().from_image("busybox").tag("latest").build();
    let mut stream = docker.create_image(Some(opts), None, None);
    while let Some(item) = stream.next().await {
        item.map_err(|e| anyhow!("could not pull busybox for the file browser: {e}"))?;
    }
    Ok(())
}

/// Returns the id of a running helper that has the volume mounted at [`MOUNT`].
pub async fn ensure(engine: &Engine, volume: &str) -> Result<String> {
    let docker = engine.docker();
    let name = helper_name(volume);

    match docker.inspect_container(&name, None::<qp::InspectContainerOptions>).await {
        Ok(info) => {
            let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
            let id = info.id.unwrap_or(name.clone());
            if !running {
                docker.start_container(&id, None::<qp::StartContainerOptions>).await?;
            }
            touch(volume);
            return Ok(id);
        }
        Err(_) => {}
    }

    ensure_image(engine).await?;
    let mut labels = HashMap::new();
    labels.insert(HELPER_LABEL.to_string(), "fs".to_string());
    labels.insert(VOLUME_LABEL.to_string(), volume.to_string());
    let body = bm::ContainerCreateBody {
        image: Some(IMAGE.to_string()),
        cmd: Some(vec!["sleep".to_string(), "86400".to_string()]),
        labels: Some(labels),
        host_config: Some(bm::HostConfig {
            binds: Some(vec![format!("{volume}:{MOUNT}")]),
            network_mode: Some("none".to_string()),
            auto_remove: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    };
    let opts = qp::CreateContainerOptionsBuilder::default().name(&name).build();
    let created = docker.create_container(Some(opts), body).await?;
    docker.start_container(&created.id, None::<qp::StartContainerOptions>).await?;
    touch(volume);
    Ok(created.id)
}

pub fn touch(volume: &str) {
    last_used().lock().unwrap().insert(volume.to_string(), Instant::now());
}

/// Removes the helper of one volume, e.g. because the browser was closed or the volume is deleted.
pub async fn drop_volume(engine: &Engine, volume: &str) {
    let name = helper_name(volume);
    let opts = qp::RemoveContainerOptionsBuilder::default().force(true).build();
    let _ = engine.docker().remove_container(&name, Some(opts)).await;
    last_used().lock().unwrap().remove(volume);
}

/// With zero idle, include non-volume helpers such as the connections reader.
pub async fn sweep(engine: &Engine, idle: Duration, created_before: Option<i64>) {
    let docker = engine.docker();
    let mut filters: HashMap<String, Vec<String>> = HashMap::new();
    filters.insert("label".to_string(), vec![HELPER_LABEL.to_string()]);
    let opts = qp::ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
    let Ok(list) = docker.list_containers(Some(opts)).await else { return };
    for c in list {
        if created_before.is_some_and(|start| c.created.is_none_or(|created| created >= start)) {
            continue;
        }
        let labels = c.labels.clone().unwrap_or_default();
        let Some(kind) = labels.get(HELPER_LABEL) else { continue };
        if !idle.is_zero() && kind != "fs" {
            continue;
        }
        if kind == "debug" {
            let Some(target) = labels.get(cd_models::DEBUG_LABEL) else { continue };
            let prefix = format!("/cd-debug-{}-", cd_models::short_id(target));
            if !c.names.iter().flatten().any(|name| name.starts_with(&prefix)) {
                continue;
            }
        }
        let volume = labels.get(VOLUME_LABEL).cloned().unwrap_or_default();
        let stale = if idle.is_zero() {
            true
        } else {
            match last_used().lock().unwrap().get(&volume) {
                Some(at) => at.elapsed() > idle,
                None => true,
            }
        };
        if stale {
            if let Some(id) = c.id {
                let opts = qp::RemoveContainerOptionsBuilder::default().force(true).build();
                let _ = docker.remove_container(&id, Some(opts)).await;
            }
            last_used().lock().unwrap().remove(&volume);
        }
    }
}
