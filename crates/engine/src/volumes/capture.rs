//! Quiesce only until a stable source is available. On other engines the source remains the live volume.

use super::jobs::JobCtx;
use super::runner::{bind, snapshot_bind, Bind};
use super::{quiesce, util, vol, Env};
use crate::backend;
use anyhow::{ensure, Result};
use bollard::models::Volume;
use cd_models::{CaptureInfo, QuiesceSpec};

fn plain_local(volume: &Volume) -> bool {
    volume.driver == "local"
        && volume.options.is_empty()
        && cd_models::valid_object_name(&volume.name)
        && volume.mountpoint == format!("/var/lib/docker/volumes/{}/_data", volume.name)
}

enum Source<'a> {
    Volume(&'a Volume, quiesce::Quiesce),
    Snapshot { endpoint: &'a str, path: String },
}

#[must_use = "end the capture even if the transfer fails"]
pub(super) struct Capture<'a> {
    pub info: CaptureInfo,
    source: Source<'a>,
}

async fn cleanup(endpoint: &str, ctx: &JobCtx) {
    if let Err(e) = backend::snapshot_command(endpoint, &["delete", ctx.id()]).await {
        ctx.warn(&format!("Could not remove the temporary snapshot. The backend will retry at startup: {e:#}"));
    }
}

impl<'a> Capture<'a> {
    pub async fn begin(env: &'a Env, ctx: &JobCtx, volume: &'a Volume, spec: &QuiesceSpec) -> Result<Self> {
        let engine = &env.engine;
        let endpoint = &engine.endpoint;
        ctx.check()?;
        let identity = if plain_local(volume) && backend::owns(endpoint) {
            ensure!(util::is_id(ctx.id()), "Invalid snapshot job ID");
            let probe = backend::snapshot_command(endpoint, &["probe", ctx.id(), &volume.name]).await?;
            if probe == "unsupported" {
                None
            } else {
                ensure!(probe.split_once(':').is_some_and(|(dev, ino)| dev.parse::<u64>().is_ok() && ino.parse::<u64>().is_ok()), "Invalid snapshot source identity");
                vol::recheck(engine, volume).await?;
                Some(probe)
            }
        } else {
            None
        };
        let guard = quiesce::begin(engine, &env.journal(), ctx, &volume.name, spec).await?;
        let info = guard.capture.clone();
        let Some(identity) = identity else {
            return Ok(Self { info, source: Source::Volume(volume, guard) });
        };

        ctx.phase("Taking a read-only Btrfs snapshot");
        let snapshot = backend::snapshot_command(endpoint, &["create", ctx.id(), &volume.name, &identity]).await;
        guard.end(ctx).await;
        // A timeout can leave a snapshot in the guest. Never retry as a live copy after releasing writers.
        let ready = async {
            snapshot?;
            ctx.check()?;
            vol::recheck(engine, volume).await
        }.await;
        if let Err(e) = ready {
            cleanup(endpoint, ctx).await;
            return Err(e);
        }
        let path = format!("/var/lib/docker/.cd-snapshots/job-{}/{}/_data", ctx.id(), volume.name);
        Ok(Self { info, source: Source::Snapshot { endpoint, path } })
    }

    pub fn bind<'b>(&'b self, target: &'b str) -> Bind<'b> {
        match &self.source {
            Source::Volume(volume, _) => bind(volume, target, true),
            Source::Snapshot { path, .. } => snapshot_bind(path, target),
        }
    }

    pub fn is_snapshot(&self) -> bool {
        matches!(self.source, Source::Snapshot { .. })
    }

    pub async fn end(self, ctx: &JobCtx) -> CaptureInfo {
        match self.source {
            Source::Volume(_, guard) => guard.end(ctx).await,
            Source::Snapshot { endpoint, .. } => cleanup(endpoint, ctx).await,
        }
        self.info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_local_volumes_can_be_read_from_the_guest() {
        let mut volume = Volume {
            driver: "local".into(), name: "db.1".into(), mountpoint: "/var/lib/docker/volumes/db.1/_data".into(), ..Default::default()
        };
        assert!(plain_local(&volume));
        volume.options.insert("type".into(), "nfs".into());
        assert!(!plain_local(&volume));
        volume.options.clear();
        volume.driver = "plugin".into();
        assert!(!plain_local(&volume));
        volume.driver = "local".into();
        volume.mountpoint = "/other/db.1/_data".into();
        assert!(!plain_local(&volume));
        volume.name = "../other".into();
        volume.mountpoint = "/var/lib/docker/volumes/../other/_data".into();
        assert!(!plain_local(&volume));
    }
}
