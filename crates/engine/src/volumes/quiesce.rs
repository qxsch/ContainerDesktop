//! Making a copy of a volume trustworthy: finding the containers that write to it, running the user's flush commands,
//! then pausing or stopping those containers while the copy is made, and putting everything back afterwards. A journal
//! on disk remembers what was changed so an interrupted run can be undone the next time the app starts.

use super::jobs::JobCtx;
use crate::client::Engine;
use crate::fs::HELPER_LABEL;
use anyhow::{anyhow, Result};
use bollard::query_parameters as qp;
use cd_models::{CaptureInfo, Consistency, QuiesceMode, QuiesceSpec, VolumeUser};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HOOK_TIMEOUT: Duration = Duration::from_secs(120);
const STOP_SECONDS: i32 = 30;

/// Containers that have the volume mounted. The app's own helpers are not listed.
pub async fn users(engine: &Engine, volume: &str) -> Result<Vec<VolumeUser>> {
    let mut filters: HashMap<&str, Vec<&str>> = HashMap::new();
    filters.insert("volume", vec![volume]);
    let opts = qp::ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
    let list = engine.docker().list_containers(Some(opts)).await.map_err(|e| anyhow!("{e}"))?;
    let mut users = Vec::new();
    for c in list {
        if c.labels.as_ref().is_some_and(|l| l.contains_key(HELPER_LABEL)) {
            continue;
        }
        let Some(mount) = c.mounts.as_ref().and_then(|m| m.iter().find(|m| m.name.as_deref() == Some(volume))) else { continue };
        let state = c.state.map(|s| s.to_string()).unwrap_or_default();
        users.push(VolumeUser {
            id: c.id.unwrap_or_default(),
            name: c.names.as_ref().and_then(|n| n.first()).map(|n| n.trim_start_matches('/').to_string()).unwrap_or_default(),
            image: c.image.unwrap_or_default(),
            running: state == "running",
            read_only: !mount.rw.unwrap_or(true),
            state,
        });
    }
    users.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(users)
}

/// Whether the container may change the volume's files right now.
pub fn writes(user: &VolumeUser) -> bool {
    !user.read_only && matches!(user.state.as_str(), "running" | "restarting")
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

/// What has been paused or stopped on this engine and not yet put back.
#[derive(Clone)]
pub struct Journal(Arc<JournalInner>);

struct JournalInner {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Journal {
    pub fn new(path: PathBuf) -> Self {
        Journal(Arc::new(JournalInner { path, lock: Mutex::new(()) }))
    }

    fn read(&self) -> Vec<Entry> {
        std::fs::read(&self.0.path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn write(&self, entries: &[Entry]) {
        if entries.is_empty() {
            let _ = std::fs::remove_file(&self.0.path);
            return;
        }
        if let Some(dir) = self.0.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(bytes) = serde_json::to_vec(entries) {
            let tmp = self.0.path.with_extension("tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &self.0.path);
            }
        }
    }

    fn put(&self, entry: Entry) {
        let _guard = self.0.lock.lock().unwrap();
        let mut entries = self.read();
        entries.retain(|e| e.job != entry.job);
        entries.push(entry);
        self.write(&entries);
    }

    fn remove(&self, job: &str) {
        let _guard = self.0.lock.lock().unwrap();
        let mut entries = self.read();
        entries.retain(|e| e.job != job);
        self.write(&entries);
    }

    fn take_all(&self) -> Vec<Entry> {
        let _guard = self.0.lock.lock().unwrap();
        let entries = self.read();
        self.write(&[]);
        entries
    }
}

/// What a quiesce did, so [`Quiesce::end`] can undo exactly that.
pub struct Quiesce {
    engine: Engine,
    journal: Journal,
    job: String,
    paused: Vec<(String, String)>,
    stopped: Vec<(String, String)>,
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
    users.iter().find(|u| u.name == reference || (reference.len() >= 4 && u.id.starts_with(reference)))
}

/// Runs the flush commands, then pauses or stops the writers according to `spec`.
pub async fn begin(engine: &Engine, journal: &Journal, ctx: &JobCtx, volume: &str, spec: &QuiesceSpec) -> Result<Quiesce> {
    spec.validate().map_err(|e| anyhow!(e))?;
    let users = users(engine, volume).await?;
    let mut quiesce = Quiesce {
        engine: engine.clone(),
        journal: journal.clone(),
        job: ctx.id().to_string(),
        paused: Vec::new(),
        stopped: Vec::new(),
        after: Vec::new(),
        capture: CaptureInfo::default(),
    };

    // Flush before anything is frozen; a failure here changes nothing.
    let mut flushed = false;
    for hook in &spec.hooks {
        let user = find(&users, &hook.container).ok_or_else(|| anyhow!("{} does not have {volume} mounted.", hook.container))?;
        if !user.running {
            return Err(anyhow!("{} is not running, so it cannot flush {volume}.", user.name));
        }
        if !hook.before.trim().is_empty() {
            ctx.phase(&format!("Flushing {} before the copy", user.name));
            run_hook(engine, &user.id, hook.before.trim()).await.map_err(|e| anyhow!("The flush command in {} failed, nothing was changed: {e}", user.name))?;
            flushed = true;
        }
        if !hook.after.trim().is_empty() {
            quiesce.after.push((user.id.clone(), hook.after.trim().to_string()));
        }
    }
    ctx.check()?;

    let mut targets: Vec<&VolumeUser> = match spec.mode {
        QuiesceMode::None => Vec::new(),
        QuiesceMode::Pause => users.iter().filter(|u| writes(u)).collect(),
        QuiesceMode::Stop => users.iter().filter(|u| writes(u) || (u.state == "paused" && !u.read_only)).collect(),
    };
    targets.sort_by(|a, b| a.name.cmp(&b.name));
    let still_writing = users.iter().any(writes);

    if !targets.is_empty() {
        quiesce.journal.put(Entry {
            job: quiesce.job.clone(),
            volume: volume.to_string(),
            paused: if spec.mode == QuiesceMode::Pause { targets.iter().map(|u| u.id.clone()).collect() } else { Vec::new() },
            stopped: if spec.mode == QuiesceMode::Stop { targets.iter().map(|u| u.id.clone()).collect() } else { Vec::new() },
        });
    }
    for user in targets {
        let step: Result<()> = async {
            match spec.mode {
                QuiesceMode::Pause => {
                    ctx.phase(&format!("Pausing {}", user.name));
                    engine.docker().pause_container(&user.id).await.map_err(|e| anyhow!("{e}"))?;
                    quiesce.paused.push((user.id.clone(), user.name.clone()));
                }
                QuiesceMode::Stop => {
                    ctx.phase(&format!("Stopping {}", user.name));
                    if user.state == "paused" {
                        engine.docker().unpause_container(&user.id).await.map_err(|e| anyhow!("{e}"))?;
                    }
                    let opts = qp::StopContainerOptionsBuilder::default().t(STOP_SECONDS).build();
                    engine.docker().stop_container(&user.id, Some(opts)).await.map_err(|e| anyhow!("{e}"))?;
                    quiesce.stopped.push((user.id.clone(), user.name.clone()));
                }
                QuiesceMode::None => {}
            }
            Ok(())
        }
        .await;
        if let Err(e) = step {
            let name = user.name.clone();
            quiesce.end_silently().await;
            return Err(anyhow!("Could not {} {name}: {e}", if spec.mode == QuiesceMode::Pause { "pause" } else { "stop" }));
        }
        if ctx.check().is_err() {
            quiesce.end_silently().await;
            return Err(super::jobs::Cancelled.into());
        }
    }

    let touched: Vec<String> = quiesce.paused.iter().chain(quiesce.stopped.iter()).map(|(_, name)| name.clone()).collect();
    quiesce.capture = CaptureInfo {
        consistency: match spec.mode {
            QuiesceMode::Pause if !touched.is_empty() => Consistency::Paused,
            QuiesceMode::Stop if !touched.is_empty() => Consistency::Stopped,
            // Nothing was frozen: the copy is only as good as the absence of writers.
            _ if still_writing && touched.is_empty() => Consistency::Live,
            _ => Consistency::Idle,
        },
        flushed,
        containers: touched,
    };
    Ok(quiesce)
}

impl Quiesce {
    async fn restore_state(&mut self) -> Vec<String> {
        let docker = self.engine.docker();
        let mut problems = Vec::new();
        for (id, name) in std::mem::take(&mut self.paused) {
            if let Err(e) = docker.unpause_container(&id).await {
                if !e.to_string().contains("not paused") {
                    problems.push(format!("{name} could not be resumed: {e}"));
                }
            }
        }
        for (id, name) in std::mem::take(&mut self.stopped) {
            if let Err(e) = docker.start_container(&id, None::<qp::StartContainerOptions>).await {
                if !e.to_string().contains("already") && !e.to_string().contains("304") {
                    problems.push(format!("{name} could not be started again: {e}"));
                }
            }
        }
        problems
    }

    async fn end_silently(&mut self) {
        let problems = self.restore_state().await;
        if problems.is_empty() {
            self.journal.remove(&self.job);
        }
    }

    /// Resumes what was paused, starts what was stopped, then runs the "after" commands. Problems become warnings of
    /// the job; the journal entry is only dropped when everything was put back.
    pub async fn end(mut self, ctx: &JobCtx) {
        ctx.phase("Resuming containers");
        let problems = self.restore_state().await;
        for problem in &problems {
            ctx.warn(problem);
        }
        if problems.is_empty() {
            self.journal.remove(&self.job);
        }
        for (id, command) in std::mem::take(&mut self.after) {
            if let Err(e) = run_hook(&self.engine, &id, &command).await {
                ctx.warn(&format!("The command run after the copy failed: {e}"));
            }
        }
    }
}

/// Puts containers back that an interrupted run left paused or stopped. Returns what it did. What could not be handled
/// because the engine did not answer stays in the journal for the next start.
pub async fn recover(engine: &Engine, journal: &Journal) -> Vec<String> {
    let missing = |e: &bollard::errors::Error| matches!(e, bollard::errors::Error::DockerResponseServerError { status_code: 404, .. });
    let mut done = Vec::new();
    let mut retry = Vec::new();
    for entry in journal.take_all() {
        let mut again = Entry { paused: Vec::new(), stopped: Vec::new(), ..entry.clone() };
        for id in &entry.paused {
            match engine.docker().inspect_container(id, None::<qp::InspectContainerOptions>).await {
                Ok(info) => {
                    if info.state.as_ref().and_then(|s| s.paused).unwrap_or(false) {
                        match engine.docker().unpause_container(id).await {
                            Ok(()) => done.push(format!("Resumed {} that an interrupted operation on {} had left paused.", info.name.unwrap_or_default().trim_start_matches('/'), entry.volume)),
                            Err(e) => {
                                done.push(format!("Could not resume a container paused for {}: {e}", entry.volume));
                                again.paused.push(id.clone());
                            }
                        }
                    }
                }
                Err(e) if missing(&e) => {}
                Err(_) => again.paused.push(id.clone()),
            }
        }
        for id in &entry.stopped {
            match engine.docker().inspect_container(id, None::<qp::InspectContainerOptions>).await {
                Ok(info) => {
                    if !info.state.as_ref().and_then(|s| s.running).unwrap_or(false) {
                        match engine.docker().start_container(id, None::<qp::StartContainerOptions>).await {
                            Ok(()) => done.push(format!("Started {} again; an interrupted operation on {} had stopped it.", info.name.unwrap_or_default().trim_start_matches('/'), entry.volume)),
                            Err(e) => {
                                done.push(format!("Could not start a container stopped for {}: {e}", entry.volume));
                                again.stopped.push(id.clone());
                            }
                        }
                    }
                }
                Err(e) if missing(&e) => {}
                Err(_) => again.stopped.push(id.clone()),
            }
        }
        if !again.paused.is_empty() || !again.stopped.is_empty() {
            retry.push(again);
        }
    }
    for entry in retry {
        journal.put(entry);
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, state: &str, read_only: bool) -> VolumeUser {
        VolumeUser { id: format!("{name}0123456789ab"), name: name.to_string(), image: "img".into(), state: state.to_string(), running: state == "running", read_only }
    }

    #[test]
    fn only_running_writers_count_as_writing() {
        assert!(writes(&user("db", "running", false)));
        assert!(writes(&user("db", "restarting", false)));
        assert!(!writes(&user("db", "running", true)), "a read-only mount cannot change the volume");
        assert!(!writes(&user("db", "paused", false)));
        assert!(!writes(&user("db", "exited", false)));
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
        let dir = std::env::temp_dir().join(format!("cd-journal-{}", super::super::util::new_id()));
        let journal = Journal::new(dir.join("journal.json"));
        journal.put(Entry { job: "a".into(), volume: "v".into(), paused: vec!["c1".into()], stopped: vec![] });
        journal.put(Entry { job: "b".into(), volume: "w".into(), paused: vec![], stopped: vec!["c2".into()] });
        journal.remove("a");
        let left = journal.take_all();
        assert_eq!(left.iter().map(|e| e.job.as_str()).collect::<Vec<_>>(), ["b"]);
        assert!(journal.take_all().is_empty());
        assert!(!dir.join("journal.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
