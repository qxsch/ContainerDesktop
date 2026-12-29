//! Short-lived busybox containers that do the work on volumes: copying, wiping, and serving as the end of an archive
//! stream. They have no network, carry a label so a stale one is swept, and are always removed afterwards.

use super::jobs::{Cancelled, JobCtx};
use super::util::tail_lines;
use super::vol;
use crate::client::Engine;
use crate::fs::{ensure_busybox, BUSYBOX, HELPER_LABEL};
use anyhow::{anyhow, ensure, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use futures_util::StreamExt;
use std::collections::HashMap;

pub const JOB_LABEL: &str = "dev.containerdesktop.job";
/// The value of [`HELPER_LABEL`] on these containers; the file browser's helpers use `fs`, which idle sweeps limit
/// themselves to.
pub const JOB_KIND: &str = "volume-job";

enum Source<'a> {
    Volume(&'a bm::Volume, bool),
    Snapshot(&'a str),
}

pub struct Bind<'a> {
    source: Source<'a>,
    target: &'a str,
}

/// Keep the volume inspected before the job started, not just its reusable name.
pub fn bind<'a>(volume: &'a bm::Volume, target: &'a str, ro: bool) -> Bind<'a> {
    Bind { source: Source::Volume(volume, ro), target }
}

pub(super) fn snapshot_bind<'a>(path: &'a str, target: &'a str) -> Bind<'a> {
    Bind { source: Source::Snapshot(path), target }
}

fn host_config(binds: &[Bind<'_>]) -> bm::HostConfig {
    let mut config = bm::HostConfig { network_mode: Some("none".to_string()), ..Default::default() };
    for bind in binds {
        match bind.source {
            Source::Volume(volume, ro) => config.binds.get_or_insert_default().push(format!("{}:{}{}", volume.name, bind.target, if ro { ":ro" } else { "" })),
            // Unlike a -v bind, a structured mount fails rather than creating a missing snapshot directory.
            Source::Snapshot(path) => config.mounts.get_or_insert_default().push(bm::Mount {
                typ: Some(bm::MountTypeEnum::BIND),
                source: Some(path.to_string()),
                target: Some(bind.target.to_string()),
                read_only: Some(true),
                ..Default::default()
            }),
        }
    }
    config
}

/// A client for requests the engine answers only when a long transfer is done (uploads, imports, waiting for a copy);
/// the shared client gives up after two minutes.
pub fn patient(engine: &Engine) -> bollard::Docker {
    engine.docker().clone().with_timeout(std::time::Duration::from_secs(7 * 24 * 3600))
}

async fn create(engine: &Engine, ctx: &JobCtx, binds: &[Bind<'_>], cmd: Vec<String>) -> Result<String> {
    ensure_busybox(engine).await?;
    for bind in binds {
        match bind.source {
            Source::Volume(volume, _) => vol::recheck(engine, volume).await?,
            Source::Snapshot(_) => ensure!(crate::backend::owns(&engine.endpoint), "The built-in engine is no longer running"),
        }
    }
    ctx.check()?;
    let mut labels = HashMap::new();
    labels.insert(HELPER_LABEL.to_string(), JOB_KIND.to_string());
    labels.insert(JOB_LABEL.to_string(), ctx.id().to_string());
    let body = bm::ContainerCreateBody {
        image: Some(BUSYBOX.to_string()),
        cmd: Some(cmd),
        labels: Some(labels),
        host_config: Some(host_config(binds)),
        ..Default::default()
    };
    let id = engine.docker().create_container(None::<qp::CreateContainerOptions>, body).await.map_err(|e| anyhow!("could not create the helper container: {e}"))?.id;
    // Now that Docker holds the mounts, check once more before a helper can change any files.
    for bind in binds {
        let Source::Volume(volume, _) = bind.source else { continue };
        if let Err(e) = vol::recheck(engine, volume).await {
            remove(engine, ctx, &id).await;
            return Err(e);
        }
    }
    Ok(id)
}

async fn remove(engine: &Engine, ctx: &JobCtx, id: &str) {
    let opts = qp::RemoveContainerOptionsBuilder::default().force(true).v(false).build();
    match engine.docker().remove_container(id, Some(opts)).await {
        Ok(()) | Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => {}
        Err(e) => ctx.warn(&format!("Could not remove the volume helper {id}: {e}")),
    }
}

async fn output(engine: &Engine, id: &str) -> String {
    let opts = qp::LogsOptionsBuilder::default().stdout(true).stderr(true).follow(false).tail("40").build();
    let mut stream = engine.docker().logs(id, Some(opts));
    let mut text = String::new();
    while let Some(Ok(chunk)) = stream.next().await {
        text.push_str(&String::from_utf8_lossy(chunk.as_ref()));
        if text.len() > 64 * 1024 {
            break;
        }
    }
    text
}

async fn exit_code(engine: &Engine, id: &str) -> Result<i64> {
    let docker = patient(engine);
    let opts = qp::WaitContainerOptionsBuilder::default().condition("not-running").build();
    let mut stream = docker.wait_container(id, Some(opts));
    let mut code = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(done) => code = Some(done.status_code),
            Err(bollard::errors::Error::DockerContainerWaitError { code: c, .. }) => code = Some(c),
            Err(e) => return Err(anyhow!("{e}")),
        }
    }
    code.ok_or_else(|| anyhow!("Docker did not report the copy helper's exit status."))
}

/// Runs `script` (as `sh -c script sh args…`) with the binds mounted and waits for it. Cancelling the job kills it.
pub async fn run_script(engine: &Engine, ctx: &JobCtx, binds: &[Bind<'_>], script: &str, args: &[&str]) -> Result<()> {
    ctx.check()?;
    let mut cmd: Vec<String> = vec!["sh".into(), "-c".into(), script.into(), "sh".into()];
    cmd.extend(args.iter().map(|a| a.to_string()));
    let id = create(engine, ctx, binds, cmd).await?;
    let result = async {
        engine.docker().start_container(&id, None::<qp::StartContainerOptions>).await.map_err(|e| anyhow!("could not start the helper container: {e}"))?;
        let code = tokio::select! {
            code = exit_code(engine, &id) => code?,
            _ = ctx.cancelled() => {
                let _ = engine.docker().kill_container(&id, None::<qp::KillContainerOptions>).await;
                return Err(Cancelled.into());
            }
        };
        if code != 0 {
            let text = output(engine, &id).await;
            let detail = tail_lines(&text, 4);
            return Err(anyhow!("the copy failed (exit code {code}){}", if detail.is_empty() { String::new() } else { format!(": {detail}") }));
        }
        Ok(())
    }
    .await;
    remove(engine, ctx, &id).await;
    result
}

/// A running container with volumes mounted, used as the end of an archive stream.
pub struct Helper {
    engine: Engine,
    id: String,
}

impl Helper {
    pub async fn start(engine: &Engine, ctx: &JobCtx, binds: &[Bind<'_>]) -> Result<Helper> {
        let id = create(engine, ctx, binds, vec!["sleep".into(), "86400".into()]).await?;
        if let Err(e) = engine.docker().start_container(&id, None::<qp::StartContainerOptions>).await {
            remove(engine, ctx, &id).await;
            return Err(anyhow!("could not start the helper container: {e}"));
        }
        Ok(Helper { engine: engine.clone(), id })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub async fn exec(&self, script: &str, args: &[&str]) -> Result<()> {
        let mut cmd: Vec<&str> = vec!["sh", "-c", script, "sh"];
        cmd.extend_from_slice(args);
        self.engine.exec_capture(&self.id, &cmd, None).await?.ok().map(|_| ())
    }

    pub async fn finish(self, ctx: &JobCtx) {
        remove(&self.engine, ctx, &self.id).await;
    }
}

/// Copies everything of `/from` into `/to` (both mounted by the caller), keeping modes, owners, links and times.
/// With `verify` the number of entries of both sides must match afterwards. A failing reader on the source side is
/// noticed even though it sits in a pipeline.
pub const COPY_SCRIPT: &str = r#"set -e
cd /from
if [ "$1" = snapshot ] && cp --reflink=auto /dev/null /tmp/cd-probe 2>/dev/null; then
  cp -a --reflink=auto . /to/
else
  rm -f /tmp/cd-source-failed
  { tar -cf - . || : > /tmp/cd-source-failed; } | (cd /to && tar -xpf -)
  if [ -e /tmp/cd-source-failed ]; then echo "reading the source failed" >&2; exit 42; fi
fi
if [ "$1" = verify ] || [ "$1" = snapshot ]; then
  a=$(cd /from && find . | wc -l)
  b=$(cd /to && find . | wc -l)
  if [ "$a" != "$b" ]; then echo "entry count differs: source $a, copy $b" >&2; exit 41; fi
fi
"#;

/// Removes everything inside `/to`, including hidden files, but not `/to` itself.
pub const WIPE_SCRIPT: &str = r#"set -e
cd /to
rm -rf -- ./* ./.[!.]* ./..?*
"#;

/// Wipes `/to`, then copies `/from` into it and checks the result.
pub const REPLACE_SCRIPT: &str = r#"set -e
rm -f /tmp/cd-source-failed
cd /to
rm -rf -- ./* ./.[!.]* ./..?*
cd /from
{ tar -cf - . || : > /tmp/cd-source-failed; } | (cd /to && tar -xpf -)
if [ -e /tmp/cd-source-failed ]; then echo "reading the source failed" >&2; exit 42; fi
a=$(cd /from && find . | wc -l)
b=$(cd /to && find . | wc -l)
if [ "$a" != "$b" ]; then echo "entry count differs: source $a, copy $b" >&2; exit 41; fi
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_mount_read_only_when_asked() {
        let volume = bm::Volume { name: "data".into(), ..Default::default() };
        let config = host_config(&[bind(&volume, "/from", true), bind(&volume, "/to", false)]);
        assert_eq!(config.binds.unwrap(), ["data:/from:ro", "data:/to"]);
        assert!(config.mounts.is_none());
    }

    #[test]
    fn snapshot_mount_is_read_only_and_cannot_create_an_empty_source() {
        let volume = bm::Volume { name: "copy".into(), ..Default::default() };
        let path = "/var/lib/docker/.cd-snapshots/job-0123456789abcdef/data/_data";
        let config = host_config(&[snapshot_bind(path, "/from"), bind(&volume, "/to", false)]);
        assert_eq!(config.binds.unwrap(), ["copy:/to"]);
        let mounts = config.mounts.unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].typ, Some(bm::MountTypeEnum::BIND));
        assert_eq!(mounts[0].source.as_deref(), Some(path));
        assert_eq!(mounts[0].read_only, Some(true));
        assert!(mounts[0].bind_options.is_none());
    }

    #[test]
    fn scripts_never_touch_anything_outside_the_mounts() {
        for script in [COPY_SCRIPT, WIPE_SCRIPT, REPLACE_SCRIPT] {
            assert!(script.starts_with("set -e"), "a failing step must stop the script");
            assert!(!script.contains("rm -rf /"), "{script}");
        }
        assert!(WIPE_SCRIPT.contains("cd /to") && REPLACE_SCRIPT.find("cd /to").unwrap() < REPLACE_SCRIPT.find("rm -rf").unwrap());
    }
}
