//! Flush, pause or stop the writers of a volume for a copy. The journal records each intended change before Docker
//! receives it, so recovery can also handle interrupted requests and interrupted recovery attempts.

use super::{jobs::JobCtx, util};
use crate::client::Engine;
use crate::fs::is_volume_helper;
use anyhow::{anyhow, bail, Context, Result};
use bollard::models::MountPoint;
use bollard::query_parameters as qp;
use cd_models::{CaptureInfo, Consistency, QuiesceMode, QuiesceSpec, VolumeUser};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HOOK_TIMEOUT: Duration = Duration::from_secs(120);
const STOP_SECONDS: i32 = 30;

fn read_only(mounts: &[MountPoint], volume: &str) -> Option<bool> {
    mounts.iter().filter(|m| m.name.as_deref() == Some(volume)).map(|m| m.rw == Some(false)).reduce(|a, b| a && b)
}

/// Only the file browser's helper is excluded from the users of a volume.
pub async fn users(engine: &Engine, volume: &str) -> Result<Vec<VolumeUser>> {
    let mut filters: HashMap<&str, Vec<&str>> = HashMap::new();
    filters.insert("volume", vec![volume]);
    let opts = qp::ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
    let list = engine.docker().list_containers(Some(opts)).await?;
    let mut users = Vec::new();
    for c in list {
        if is_volume_helper(&c, volume) {
            continue;
        }
        let Some(read_only) = c.mounts.as_deref().and_then(|mounts| read_only(mounts, volume)) else { continue };
        let state = c.state.context("Docker did not report a volume user's state")?.to_string();
        users.push(VolumeUser {
            id: c.id.context("Docker did not identify a container using the volume")?,
            name: c.names.as_ref().and_then(|n| n.first()).map(|n| n.trim_start_matches('/').to_string()).unwrap_or_default(),
            image: c.image.unwrap_or_default(),
            running: state == "running",
            read_only,
            state,
        });
    }
    users.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(users)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
struct Entry {
    job: String,
    volume: String,
    #[serde(default)]
    paused: Vec<String>,
    #[serde(default)]
    stopped: Vec<String>,
}

impl Entry {
    fn contains(&self, id: &String) -> bool {
        self.paused.contains(id) || self.stopped.contains(id)
    }

    fn empty(&self) -> bool {
        self.paused.is_empty() && self.stopped.is_empty()
    }
}

#[derive(Clone)]
pub struct Journal(Arc<Mutex<PathBuf>>);

impl Journal {
    pub fn new(path: PathBuf) -> Self {
        Journal(Arc::new(Mutex::new(path)))
    }

    fn entries(&self) -> Result<Vec<Entry>> {
        util::read_json(&self.0.lock().unwrap())
    }

    /// An empty entry releases only this job, leaving concurrent jobs' recovery data intact.
    fn save(&self, entry: &Entry) -> Result<()> {
        let path = self.0.lock().unwrap();
        let mut entries: Vec<Entry> = util::read_json(&path)?;
        entries.retain(|e| e.job != entry.job);
        for id in entry.paused.iter().chain(&entry.stopped) {
            if entries.iter().any(|e| e.contains(id)) {
                bail!("A container using {} is already being handled by another volume operation.", entry.volume);
            }
        }
        if !entry.empty() {
            entries.push(entry.clone());
        }
        util::write_json(&path, &entries).context("Cannot update the volume recovery journal")
    }
}

pub struct Quiesce {
    engine: Engine,
    journal: Journal,
    entry: Entry,
    after: Vec<(String, String)>,
    pub capture: CaptureInfo,
}

async fn run_hook(engine: &Engine, container: &str, command: &str) -> Result<()> {
    let result = tokio::time::timeout(HOOK_TIMEOUT, engine.exec_capture(container, &["sh", "-c", command], None))
        .await
        .map_err(|_| anyhow!("it did not finish within {} seconds", HOOK_TIMEOUT.as_secs()))??;
    result.ok().map(|_| ())
}

fn find<'a>(users: &'a [VolumeUser], reference: &str) -> Option<&'a VolumeUser> {
    let reference = reference.trim().trim_start_matches('/');
    if let Some(user) = users.iter().find(|u| u.name == reference) {
        return Some(user);
    }
    let mut matches = users.iter().filter(|u| reference.len() >= 4 && u.id.starts_with(reference));
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
}

fn capture(users: &[VolumeUser], spec: &QuiesceSpec) -> CaptureInfo {
    let writers: Vec<_> = users.iter().filter(|u| u.writer()).collect();
    let consistency = match spec.mode {
        _ if writers.is_empty() => Consistency::Idle,
        QuiesceMode::None if writers.iter().any(|u| u.state != "paused") => Consistency::Live,
        QuiesceMode::Stop => Consistency::Stopped,
        _ => Consistency::Paused,
    };
    let flushed = !writers.is_empty() && writers.iter().all(|u| {
        spec.hooks.iter().any(|hook| !hook.before.trim().is_empty() && find(users, &hook.container).is_some_and(|v| v.id == u.id))
    });
    let containers = writers.into_iter().map(|u| u.name.clone()).collect();
    CaptureInfo { consistency, flushed, containers }
}

pub async fn begin(engine: &Engine, journal: &Journal, ctx: &JobCtx, volume: &str, spec: &QuiesceSpec) -> Result<Quiesce> {
    spec.validate().map_err(|e| anyhow!(e))?;
    let users = users(engine, volume).await?;
    let mut hooks = Vec::new();
    for hook in &spec.hooks {
        let user = find(&users, &hook.container).ok_or_else(|| anyhow!("{} does not uniquely identify a container with {volume} mounted.", hook.container))?;
        if !user.running {
            bail!("{} is not running, so it cannot flush {volume}.", user.name);
        }
        hooks.push((user, hook));
    }
    // A writer stopped for another volume must not be mistaken for an idle application.
    for other in journal.entries()?.iter().filter(|e| e.job != ctx.id()) {
        if users.iter().any(|u| !u.read_only && other.contains(&u.id)) {
            bail!("A writer of {volume} is still being handled by an operation on {}.", other.volume);
        }
    }
    let mut targets = Vec::new();
    for user in users.iter().filter(|u| u.writer()) {
        if spec.mode == QuiesceMode::None || (spec.mode == QuiesceMode::Pause && user.state == "paused") {
            continue;
        }
        if !user.running {
            bail!("{} is {}. Stop it manually before continuing.", user.name, user.state);
        }
        if spec.mode == QuiesceMode::Stop {
            let info = engine.docker().inspect_container(&user.id, None::<qp::InspectContainerOptions>).await?;
            if info.host_config.and_then(|h| h.auto_remove) != Some(false) {
                bail!("{} may be removed automatically on stop. Stop it manually or choose Pause for a copy.", user.name);
            }
        }
        targets.push(user);
    }
    let mut quiesce = Quiesce {
        engine: engine.clone(),
        journal: journal.clone(),
        entry: Entry { job: ctx.id().to_string(), volume: volume.to_string(), ..Default::default() },
        after: Vec::new(),
        capture: capture(&users, spec),
    };
    let result: Result<()> = async {
        for (user, hook) in hooks {
            ctx.check()?;
            if !hook.before.trim().is_empty() {
                ctx.phase(&format!("Flushing {} before the copy", user.name));
                run_hook(engine, &user.id, hook.before.trim()).await.with_context(|| format!("The flush command in {} failed; the copy was cancelled", user.name))?;
            }
            if !hook.after.trim().is_empty() {
                quiesce.after.push((user.id.clone(), hook.after.trim().to_string()));
            }
        }
        for user in targets {
            ctx.check()?;
            let mut next = quiesce.entry.clone();
            if spec.mode == QuiesceMode::Pause {
                next.paused.push(user.id.clone());
            } else {
                next.stopped.push(user.id.clone());
            }
            journal.save(&next)?;
            quiesce.entry = next;
            match spec.mode {
                QuiesceMode::Pause => {
                    ctx.phase(&format!("Pausing {}", user.name));
                    engine.docker().pause_container(&user.id).await.with_context(|| format!("Could not pause {}", user.name))?;
                }
                QuiesceMode::Stop => {
                    ctx.phase(&format!("Stopping {}", user.name));
                    let opts = qp::StopContainerOptionsBuilder::default().t(STOP_SECONDS).build();
                    engine.docker().stop_container(&user.id, Some(opts)).await.with_context(|| format!("Could not stop {}", user.name))?;
                }
                QuiesceMode::None => {}
            }
        }
        ctx.check()
    }.await;
    if let Err(e) = result {
        quiesce.end(ctx).await;
        return Err(e);
    }
    Ok(quiesce)
}

impl Quiesce {
    pub async fn end(self, ctx: &JobCtx) {
        if !self.entry.empty() {
            ctx.phase("Resuming containers");
            if let Err(e) = restore_state(&self.engine, &self.journal, self.entry).await {
                ctx.warn(&format!("Container recovery needs attention: {e:#}"));
            }
        }
        for (id, command) in self.after {
            if let Err(e) = run_hook(&self.engine, &id, &command).await {
                ctx.warn(&format!("The command run after the copy failed: {e}"));
            }
        }
    }
}

async fn resume(engine: &Engine, id: &str, paused: bool) -> Result<bool> {
    let docker = engine.docker();
    let info = match docker.inspect_container(id, None::<qp::InspectContainerOptions>).await {
        Ok(info) => info,
        Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let state = info.state.context("Docker returned no container state")?;
    if paused && state.paused.context("Unknown pause state")? {
        docker.unpause_container(id).await?;
    } else if !paused && !state.running.context("Unknown running state")? {
        docker.start_container(id, None::<qp::StartContainerOptions>).await?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

async fn restore_state(engine: &Engine, journal: &Journal, mut entry: Entry) -> Result<usize> {
    let mut done = 0;
    let mut errors = Vec::new();
    for (ids, paused) in [(&mut entry.paused, true), (&mut entry.stopped, false)] {
        for id in std::mem::take(ids) {
            match resume(engine, &id, paused).await {
                Ok(changed) => done += usize::from(changed),
                Err(e) => {
                    errors.push(format!("Could not resume {id} for {}: {e:#}", entry.volume));
                    ids.push(id);
                }
            }
        }
    }
    journal.save(&entry)?;
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(done)
}

/// A second interruption during recovery must leave the unfinished work in the journal.
pub async fn recover(engine: &Engine, journal: &Journal) -> Result<usize> {
    let mut done = 0;
    let mut errors = Vec::new();
    for entry in journal.entries()? {
        match restore_state(engine, journal, entry).await {
            Ok(n) => done += n,
            Err(e) => errors.push(format!("{e:#}")),
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, state: &str, read_only: bool) -> VolumeUser {
        VolumeUser { id: format!("{name}0123456789ab"), name: name.to_string(), image: "img".into(), state: state.to_string(), running: state == "running", read_only }
    }

    #[test]
    fn one_writable_mount_is_enough_and_all_writers_need_a_flush() {
        let mount = |rw| MountPoint { name: Some("data".into()), rw, ..Default::default() };
        assert_eq!(read_only(&[mount(Some(false)), mount(Some(true))], "data"), Some(false));
        assert_eq!(read_only(&[mount(None)], "data"), Some(false));
        let users = [user("db", "running", false), user("worker", "running", false), user("web", "running", true)];
        let flush = |name: &str| cd_models::QuiesceHook { container: name.into(), before: "sync".into(), ..Default::default() };
        let mut spec = QuiesceSpec { mode: QuiesceMode::Pause, hooks: vec![flush("db")] };
        assert!(!capture(&users, &spec).flushed);
        spec.hooks.push(flush("worker"));
        assert!(capture(&users, &spec).flushed);
        assert_eq!(capture(&[user("db", "paused", false)], &QuiesceSpec::default()).consistency, Consistency::Paused);
    }

    #[test]
    fn hooks_find_containers_by_name_or_id_prefix() {
        let users = vec![user("db", "running", false), user("web", "running", true)];
        assert_eq!(find(&users, "/db").map(|u| u.name.as_str()), Some("db"));
        assert_eq!(find(&users, "web0123").map(|u| u.name.as_str()), Some("web"));
        assert!(find(&users, "we").is_none(), "a short prefix is not an id");
        assert!(find(&users, "cache").is_none());
    }

    #[test]
    fn the_journal_remembers_and_forgets_runs() {
        let dir = std::env::temp_dir().join(format!("cd-journal-{}", util::new_id()));
        let path = dir.join("journal.json");
        let journal = Journal::new(path.clone());
        let mut a = Entry { job: "a".into(), volume: "v".into(), paused: vec!["c1".into()], stopped: vec![] };
        let mut b = Entry { job: "b".into(), volume: "w".into(), paused: vec![], stopped: vec!["c2".into()] };
        journal.save(&a).unwrap();
        journal.save(&b).unwrap();
        assert!(journal.save(&Entry { job: "other".into(), ..a.clone() }).is_err());
        a.paused.clear();
        journal.save(&a).unwrap();
        let left = journal.entries().unwrap();
        assert_eq!(left.iter().map(|e| e.job.as_str()).collect::<Vec<_>>(), ["b"]);
        assert_eq!(journal.entries().unwrap(), left);
        b.stopped.clear();
        journal.save(&b).unwrap();
        assert!(journal.entries().unwrap().is_empty());
        std::fs::write(&path, b"broken").unwrap();
        assert!(journal.save(&a).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"broken");
        assert!(Journal::new(path.join("child")).save(&a).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
