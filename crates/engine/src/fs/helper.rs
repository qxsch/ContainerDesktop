//! Volumes cannot be read from the engine directly, so a tiny labelled helper container with the
//! volume mounted is used. Helpers are hidden from the UI, closed when the browser closes and
//! swept when idle.

use crate::client::Engine;
use crate::volumes::{runner, util, vol};
use anyhow::{ensure, Context, Result};
use bollard::errors::Error as DockerError;
use bollard::models as bm;
use bollard::query_parameters as qp;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const HELPER_LABEL: &str = "dev.containerdesktop.helper";
const VOLUME_LABEL: &str = "dev.containerdesktop.volume";
pub const MOUNT: &str = "/vol";
pub(crate) const IMAGE: &str = "busybox:latest";

type LastUsed = Mutex<HashMap<(String, String), Instant>>;

fn last_used() -> &'static LastUsed {
    static MAP: OnceLock<LastUsed> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn helper_name(volume: &str) -> String {
    format!("cd-fs-{volume}")
}

pub(crate) async fn ensure_image(engine: &Engine) -> Result<()> {
    match engine.docker().inspect_image(IMAGE).await {
        Ok(_) => Ok(()),
        Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => {
            engine.pull_image(IMAGE, &|_| {}).await.context("Could not pull BusyBox for the helper")
        }
        Err(e) => Err(e.into()),
    }
}

fn matches(volume: &str, labels: Option<&HashMap<String, String>>, mounts: Option<&[bm::MountPoint]>) -> bool {
    labels.is_some_and(|l| l.get(HELPER_LABEL).is_some_and(|k| k == "fs") && l.get(VOLUME_LABEL).is_some_and(|v| v == volume))
        && mounts.is_some_and(|ms| ms.iter().any(|m| {
            m.typ == Some(bm::MountPointTypeEnum::VOLUME) && m.name.as_deref() == Some(volume) && m.destination.as_deref() == Some(MOUNT)
        }))
}

pub(crate) fn is_volume_helper(c: &bm::ContainerSummary, volume: &str) -> bool {
    matches(volume, c.labels.as_ref(), c.mounts.as_deref())
        && c.names.iter().flatten().any(|n| n.trim_start_matches('/') == helper_name(volume))
}

async fn inspect(engine: &Engine, volume: &str) -> Result<Option<bm::ContainerInspectResponse>> {
    ensure!(cd_models::valid_object_name(volume), "Invalid volume name: {volume}");
    match engine.docker().inspect_container(&helper_name(volume), None::<qp::InspectContainerOptions>).await {
        Ok(info) => Ok(Some(info)),
        Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn owned(info: &bm::ContainerInspectResponse, volume: &str) -> bool {
    matches(volume, info.config.as_ref().and_then(|c| c.labels.as_ref()), info.mounts.as_deref())
}

/// Returns the id of a running helper that has the volume mounted at [`MOUNT`].
pub async fn ensure(engine: &Engine, volume: &str) -> Result<String> {
    let docker = engine.docker();
    let name = helper_name(volume);

    if let Some(info) = inspect(engine, volume).await? {
        ensure!(owned(&info, volume), "Container {name} is not the file browser helper for {volume}. It was left untouched.");
        let id = info.id.context("Docker did not identify the file browser helper")?;
        if !info.state.and_then(|s| s.running).context("Unknown file browser helper state")? {
            docker.start_container(&id, None::<qp::StartContainerOptions>).await?;
        }
        touch(engine, &id);
        return Ok(id);
    }

    ensure_image(engine).await?;
    let expected = vol::require(engine, volume).await?;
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
    let start: Result<()> = async {
        vol::recheck(engine, &expected).await?;
        docker.start_container(&created.id, None::<qp::StartContainerOptions>).await?;
        Ok(())
    }.await;
    if let Err(e) = start {
        remove(engine, &created.id).await.with_context(|| format!("Could not clean up after failing to start {name}: {e:#}"))?;
        return Err(e);
    }
    touch(engine, &created.id);
    Ok(created.id)
}

fn touch(engine: &Engine, id: &str) {
    last_used().lock().unwrap().insert((engine.endpoint.clone(), id.to_string()), Instant::now());
}

async fn remove(engine: &Engine, id: &str) -> Result<()> {
    let opts = qp::RemoveContainerOptionsBuilder::default().force(true).build();
    match engine.docker().remove_container(id, Some(opts)).await {
        Ok(()) | Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => {}
        Err(e) => return Err(e.into()),
    }
    last_used().lock().unwrap().remove(&(engine.endpoint.clone(), id.to_string()));
    Ok(())
}

/// Names can be reused. Never remove a container solely because its name looks like a helper.
pub async fn drop_volume(engine: &Engine, volume: &str) -> Result<()> {
    if let Some(info) = inspect(engine, volume).await?.filter(|i| owned(i, volume)) {
        remove(engine, info.id.as_deref().context("Docker did not identify the file browser helper")?).await?;
    }
    Ok(())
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
        let Some(labels) = &c.labels else { continue };
        let Some(kind) = labels.get(HELPER_LABEL) else { continue };
        if !idle.is_zero() && kind != "fs" {
            continue;
        }
        if kind == "fs" {
            if !labels.get(VOLUME_LABEL).is_some_and(|v| is_volume_helper(&c, v)) {
                continue;
            }
        } else if kind == runner::JOB_KIND {
            if !labels.get(runner::JOB_LABEL).is_some_and(|id| util::is_id(id)) {
                continue;
            }
        } else if kind == "debug" {
            let Some(target) = labels.get(cd_models::DEBUG_LABEL) else { continue };
            let prefix = format!("/cd-debug-{}-", cd_models::short_id(target));
            if !c.names.iter().flatten().any(|name| name.starts_with(&prefix)) {
                continue;
            }
        } else if kind != "connections" && kind != crate::gpu::HELPER_KIND {
            continue;
        }
        let Some(id) = c.id else { continue };
        let key = (engine.endpoint.clone(), id.clone());
        let stale = idle.is_zero() || last_used().lock().unwrap().get(&key).is_none_or(|at| at.elapsed() > idle);
        if stale {
            if let Err(e) = remove(engine, &id).await {
                eprintln!("Could not remove idle helper {id}: {e:#}");
            }
        }
    }
}
