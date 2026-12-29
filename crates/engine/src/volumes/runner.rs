//! Short-lived busybox containers that do the work on volumes: copying, wiping, and serving as the end of an archive
//! stream. They have no network, carry a label so a stale one is swept, and are always removed afterwards.

use super::jobs::{Cancelled, JobCtx};
use super::util::tail_lines;
use super::vol;
use crate::client::Engine;
use crate::fs::{ensure_busybox, BUSYBOX, HELPER_LABEL};
use anyhow::{anyhow, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use futures_util::StreamExt;
use std::collections::HashMap;

pub const JOB_LABEL: &str = "dev.containerdesktop.job";
/// The value of [`HELPER_LABEL`] on these containers; the file browser's helpers use `fs`, which idle sweeps limit
/// themselves to.
pub const JOB_KIND: &str = "volume-job";

pub struct Bind<'a> {
    volume: &'a bm::Volume,
    spec: String,
}

/// Keep the volume inspected before the job started, not just its reusable name.
pub fn bind<'a>(volume: &'a bm::Volume, path: &str, ro: bool) -> Bind<'a> {
    Bind { volume, spec: format!("{}:{path}{}", volume.name, if ro { ":ro" } else { "" }) }
}

/// A client for requests the engine answers only when a long transfer is done (uploads, imports, waiting for a copy);
/// the shared client gives up after two minutes.
pub fn patient(engine: &Engine) -> bollard::Docker {
    engine.docker().clone().with_timeout(std::time::Duration::from_secs(7 * 24 * 3600))
}

async fn create(engine: &Engine, ctx: &JobCtx, binds: &[Bind<'_>], cmd: Vec<String>) -> Result<String> {
    ensure_busybox(engine).await?;
    for bind in binds {
        vol::recheck(engine, bind.volume).await?;
    }
    ctx.check()?;
    let mut labels = HashMap::new();
    labels.insert(HELPER_LABEL.to_string(), JOB_KIND.to_string());
    labels.insert(JOB_LABEL.to_string(), ctx.id().to_string());
    let body = bm::ContainerCreateBody {
        image: Some(BUSYBOX.to_string()),
        cmd: Some(cmd),
        labels: Some(labels),
        host_config: Some(bm::HostConfig { binds: Some(binds.iter().map(|b| b.spec.clone()).collect()), network_mode: Some("none".to_string()), ..Default::default() }),
        ..Default::default()
    };
    let id = engine.docker().create_container(None::<qp::CreateContainerOptions>, body).await.map_err(|e| anyhow!("could not create the helper container: {e}"))?.id;
    // Now that Docker holds the mounts, check once more before a helper can change any files.
    for bind in binds {
        if let Err(e) = vol::recheck(engine, bind.volume).await {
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
rm -f /tmp/cd-source-failed
cd /from
{ tar -cf - . || : > /tmp/cd-source-failed; } | (cd /to && tar -xpf -)
if [ -e /tmp/cd-source-failed ]; then echo "reading the source failed" >&2; exit 42; fi
if [ "$1" = verify ]; then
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
        assert_eq!(bind(&volume, "/from", true).spec, "data:/from:ro");
        assert_eq!(bind(&volume, "/to", false).spec, "data:/to");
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
