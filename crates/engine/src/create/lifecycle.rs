//! Inspect-backed edits, duplication and snapshots on the selected engine.

use super::*;
use anyhow::{bail, ensure, Context};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

mod template;
#[cfg(test)]
mod tests;
use template::{body, check_managed, limits, template};

static EDIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

impl Engine {
    async fn original(&self, id: &str) -> Result<bm::ContainerInspectResponse> {
        ensure!(!id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()), "Expected a container ID.");
        let r = self.docker().inspect_container(id, None::<qp::InspectContainerOptions>).await.map_err(said)?;
        ensure!(r.id.as_deref() == Some(id), "Container changed. Refresh and try again.");
        let name = r.name.as_deref().context("Missing container name")?.trim_start_matches('/');
        check_managed(name, r.config.as_ref().context("Missing configuration")?.labels.iter().flat_map(|l| l.keys()))?;
        Ok(r)
    }

    pub async fn container_template(&self, id: &str) -> Result<m::ContainerTemplate> {
        template(&self.original(id).await?)
    }

    async fn rename(&self, id: &str, name: &str) -> Result<()> {
        self.docker().rename_container(id, qp::RenameContainerOptions { name: name.into() }).await.map_err(said)
    }

    async fn apply_live(&self, edit: &m::ContainerEdit, host: &bm::HostConfig) -> Result<()> {
        let id = &edit.source.id;
        let old = &edit.source.config;
        let new = &edit.config;
        let update = limits(host, old, new)?;
        let rename = old.name != new.name;
        if rename {
            self.rename(id, &new.name).await?;
        }
        if update != bm::ContainerUpdateBody::default() {
            if let Err(e) = self.docker().update_container(id, update).await {
                if rename {
                    if let Err(rollback) = self.rename(id, &old.name).await {
                        bail!("Update failed: {e}. Could not restore the name: {rollback}");
                    }
                }
                return Err(said(e));
            }
        }
        Ok(())
    }

    pub async fn edit_container(&self, edit: &m::ContainerEdit, report: impl Fn(m::PullProgress) + Send + Sync) -> Result<m::ContainerCreated> {
        let _lock = EDIT.lock().await;
        let id = &edit.source.id;
        let original = self.original(id).await?;
        ensure!(template(&original)? == edit.source, "Container settings changed. Reopen the editor.");
        let changes = edit.changes().map_err(|e| anyhow!(e))?;
        let new = &edit.config;
        check_managed(&new.name, new.labels.keys())?;
        let mut result = m::ContainerCreated { id: id.clone(), name: new.name.clone(), started: new.start, pulled: false };
        if !edit.duplicate && changes.recreate.is_empty() {
            self.apply_live(edit, original.host_config.as_ref().context("Missing host configuration")?).await?;
            return Ok(result);
        }

        edit.check_conflicts(&self.containers().await?).map_err(|e| anyhow!(e))?;
        let old = &edit.source.config;
        if old.gpus != new.gpus {
            if let Some(report) = crate::gpu::cached_report(self).filter(|r| r.ready()) {
                new.gpus.check_against(&report).map_err(|e| anyhow!(e))?;
            }
        }
        let mut body = body(&original, edit)?;
        let expected_gpus = crate::gpu::request_from_container(body.host_config.as_ref(), body.env.as_deref().unwrap_or_default());
        if old.network != new.network && !matches!(new.network.as_str(), "" | "none" | "bridge" | "host" | "default") {
            if let Some(dns) = self.s2s_dns(&new.network).await? {
                let host = body.host_config.as_mut().context("Missing host configuration")?;
                ensure!(host.dns.as_ref().is_none_or(Vec::is_empty), "Cannot replace custom DNS on this network.");
                host.dns = Some(vec![dns]);
            }
        }
        let pinned = old.image == new.image && !new.pull_always;
        if pinned {
            // Keep the human-readable reference unless it no longer identifies the original image.
            let id = original.image.as_ref().context("Missing original image ID")?;
            match self.docker().inspect_image(&new.image).await {
                Ok(image) if image.id.as_ref() == Some(id) => {}
                Ok(_) | Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => body.image = Some(id.clone()),
                Err(e) => return Err(said(e)),
            }
        } else {
            result.pulled = self.ensure_image(&new.image, new.pull_always, &report).await?;
        }
        let docker = self.docker();
        let options = (edit.duplicate || old.name != new.name).then(|| qp::CreateContainerOptionsBuilder::default().name(&new.name).build());
        let staged = docker.create_container(options, body).await.map_err(said).map_err(|e| gpu_error(new, e))?;
        ensure!(
            staged.id != *id && !staged.id.is_empty() && staged.id.bytes().all(|b| b.is_ascii_hexdigit()),
            "Docker returned an invalid replacement ID."
        );
        result.id = staged.id;
        let mut stopped = false;
        let mut parked = false;
        let backup = format!("{}-backup-{}", old.name, m::short_id(id));
        let attempt = async {
            ensure!(staged.warnings.is_empty(), "Docker could not apply all settings: {}", staged.warnings.join("; "));
            let candidate = self.original(&result.id).await?;
            ensure!(!pinned || candidate.image == original.image, "Image changed while preparing the replacement.");
            let configured = template(&candidate)?;
            ensure!(!configured.config.labels.keys().any(|k| k.starts_with("com.docker.compose.")), "The image adds Compose-managed labels.");
            for mount in &new.mounts {
                let mut expected = mount.clone();
                if expected.kind == m::MountKind::Bind {
                    expected.source = engine_path(&expected.source);
                }
                ensure!(configured.config.mounts.contains(&expected), "Docker did not attach {} as requested.", mount.target);
            }
            if old.gpus == new.gpus {
                ensure!(
                    candidate.host_config.as_ref().and_then(|h| h.device_requests.as_ref())
                        == original.host_config.as_ref().and_then(|h| h.device_requests.as_ref()),
                    "Device requests were not preserved."
                );
            } else {
                ensure!(configured.config.gpus == expected_gpus, "Docker did not apply the requested GPU settings.");
            }
            if !edit.duplicate {
                ensure!(self.container_template(id).await? == edit.source, "The original changed during preparation. Reopen the editor.");
                if old.start {
                    docker.stop_container(id, None::<qp::StopContainerOptions>).await.map_err(said)?;
                    stopped = true;
                }
                if old.name == new.name || !old.start {
                    self.rename(id, &backup).await?;
                    parked = true;
                }
                if old.name == new.name {
                    self.rename(&result.id, &new.name).await?;
                }
            }
            if new.start {
                docker.start_container(&result.id, None::<qp::StartContainerOptions>).await.map_err(said).map_err(|e| gpu_error(new, e))?;
                if !edit.duplicate {
                    self.wait_for_replacement(&result.id).await?;
                }
            } else if !edit.duplicate && !old.restart.is_empty() {
                // A stopped replacement hasn't proved it can start. Keep a non-restarting backup.
                let update = bm::ContainerUpdateBody { restart_policy: Some(restart_policy("no")), ..Default::default() };
                docker.update_container(id, update).await.map_err(said)?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(e) = attempt {
            let mut errors = vec![e.to_string()];
            let remove = qp::RemoveContainerOptionsBuilder::default().force(true).v(false).build();
            match docker.remove_container(&result.id, Some(remove)).await {
                Ok(()) | Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => {}
                Err(e) => {
                    bail!("{}. Could not remove candidate {}: {e}. Check original {id} before restarting; mounts may be shared.", errors[0], result.id)
                }
            }
            if parked {
                if let Err(e) = self.rename(id, &old.name).await {
                    errors.push(format!("Could not restore the name of {backup}: {e}"));
                }
            }
            if stopped {
                if let Err(e) = docker.start_container(id, None::<qp::StartContainerOptions>).await {
                    errors.push(format!("Could not restart original {id}: {e}"));
                }
            }
            bail!("{}", errors.join(". "));
        }
        if stopped {
            // Never remove volumes or force-remove an original restarted by another client.
            let remove = qp::RemoveContainerOptionsBuilder::default().force(false).v(false).build();
            if let Err(e) = docker.remove_container(id, Some(remove)).await {
                bail!("Replacement {} is running, but Docker could not remove original {id}: {e}", new.name);
            }
        }
        Ok(result)
    }

    async fn wait_for_replacement(&self, id: &str) -> Result<()> {
        let start = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            let r = self.original(id).await?;
            let state = r.state.context("Missing replacement state")?;
            ensure!(
                state.status == Some(bm::ContainerStateStatusEnum::RUNNING) && r.restart_count.unwrap_or_default() == 0,
                "Replacement exited or restarted during startup."
            );
            match state.health.and_then(|h| h.status) {
                Some(bm::HealthStatusEnum::UNHEALTHY) => bail!("Replacement failed its health check."),
                Some(bm::HealthStatusEnum::STARTING) => ensure!(start.elapsed() < Duration::from_secs(120), "Replacement health check timed out."),
                _ => return Ok(()),
            }
        }
    }

    pub async fn commit_container(&self, id: &str, reference: &str) -> Result<String> {
        let (repo, tag) = m::commit_target(reference).map_err(|e| anyhow!(e))?;
        self.original(id).await?;
        match self.docker().inspect_image(&format!("{repo}:{tag}")).await {
            Ok(_) => bail!("That image tag is already in use. Choose another tag."),
            Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => {}
            Err(e) => return Err(said(e)),
        }
        let options = qp::CommitContainerOptionsBuilder::default().container(id).repo(&repo).tag(&tag).pause(true).build();
        let image = self.docker().commit_container(options, bm::ContainerConfig::default()).await.map_err(said)?;
        Ok(image.id)
    }

    pub async fn export_container(&self, id: &str, dir: &Path) -> Result<PathBuf> {
        let r = self.original(id).await?;
        let name = r.name.context("Missing container name")?;
        let name = name.trim_start_matches('/');
        ensure!(m::valid_object_name(name), "Cannot use this container name for a download.");
        tokio::fs::create_dir_all(dir).await?;
        let mut path = dir.join(format!("{name}-filesystem.tar"));
        let mut n = 1;
        let mut file = loop {
            match tokio::fs::File::create_new(&path).await {
                Ok(f) => break f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    path = dir.join(format!("{name}-filesystem ({n}).tar"));
                    n += 1;
                }
                Err(e) => return Err(e.into()),
            }
        };
        let result = async {
            let mut stream = Box::pin(self.docker().export_container(id));
            while let Some(chunk) = stream.next().await {
                file.write_all(&chunk.map_err(said)?).await?;
            }
            file.flush().await?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        drop(file);
        if let Err(e) = result {
            if let Err(cleanup) = tokio::fs::remove_file(&path).await {
                bail!("{e}. Could not remove incomplete export {}: {cleanup}", path.display());
            }
            return Err(e);
        }
        Ok(path)
    }
}
