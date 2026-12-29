//! The registry of volume jobs: one entry per operation, per-volume locks and cancellation. Jobs live in the backend
//! process, so they go on when the window navigates away; every change is pushed through the `emit` callback.

use super::util::now_ms;
use anyhow::{anyhow, Result};
use cd_models::{VolumeJob, VolumeJobKind, VolumeJobState};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type Emit = Arc<dyn Fn(&str, &VolumeJob) + Send + Sync>;

const KEEP_FINISHED: usize = 40;
const LOG_LINES: usize = 40;
const WARNINGS: usize = 20;
const EMIT_EVERY: Duration = Duration::from_millis(250);

/// The error a job ends with when the user cancelled it.
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

pub fn is_cancelled(error: &anyhow::Error) -> bool {
    error.chain().any(|e| e.downcast_ref::<Cancelled>().is_some())
}

struct Entry {
    scope: String,
    job: VolumeJob,
    cancel: Arc<AtomicBool>,
    locks: Vec<String>,
    last_emit: Instant,
}

#[derive(Default)]
struct State {
    /// Newest first.
    entries: Vec<Entry>,
    locks: HashSet<(String, String)>,
}

#[derive(Clone)]
pub struct Jobs {
    state: Arc<Mutex<State>>,
    emit: Emit,
}

/// File operations, deletion and retention share the background jobs' locks.
#[must_use]
pub(crate) struct Reservation {
    state: Arc<Mutex<State>>,
    key: (String, String),
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.state.lock().unwrap().locks.remove(&self.key);
    }
}

impl Jobs {
    pub fn new(emit: Emit) -> Self {
        Jobs { state: Arc::new(Mutex::new(State::default())), emit }
    }

    pub(crate) fn reserve(&self, scope: &str, name: &str) -> Result<Reservation> {
        let key = (scope.to_string(), name.to_string());
        if !self.state.lock().unwrap().locks.insert(key.clone()) {
            return Err(anyhow!("{name} is busy. Wait for its volume operation to finish."));
        }
        Ok(Reservation { state: self.state.clone(), key })
    }

    pub(crate) fn locked(&self, scope: &str, name: &str) -> bool {
        self.state.lock().unwrap().locks.contains(&(scope.to_string(), name.to_string()))
    }

    /// Registers a running job and takes the lock of every volume it touches. Fails while another job holds one.
    pub fn start(&self, scope: &str, kind: VolumeJobKind, volume: &str, title: &str, scheduled: bool, lock: &[&str]) -> Result<JobCtx> {
        let id = super::util::new_id();
        let cancel = Arc::new(AtomicBool::new(false));
        let snapshot = {
            let mut state = self.state.lock().unwrap();
            for name in lock {
                if state.locks.contains(&(scope.to_string(), name.to_string())) {
                    let holder = state.entries.iter().find(|e| e.scope == scope && e.job.running() && e.locks.iter().any(|l| l == name)).map(|e| e.job.title.clone());
                    return Err(anyhow!(
                        "Another volume operation is running on {name}{}. Wait for it to finish or cancel it first.",
                        holder.map(|h| format!(" ({h})")).unwrap_or_default()
                    ));
                }
            }
            for name in lock {
                state.locks.insert((scope.to_string(), name.to_string()));
            }
            let job = VolumeJob {
                id: id.clone(),
                kind,
                volume: volume.to_string(),
                title: title.to_string(),
                state: VolumeJobState::Running,
                phase: "Starting".to_string(),
                started_ms: now_ms(),
                scheduled,
                cancellable: true,
                ..Default::default()
            };
            let snapshot = job.clone();
            state.entries.insert(0, Entry { scope: scope.to_string(), job, cancel: cancel.clone(), locks: lock.iter().map(|l| l.to_string()).collect(), last_emit: Instant::now() });
            snapshot
        };
        (self.emit)(scope, &snapshot);
        Ok(JobCtx(Arc::new(CtxInner { jobs: self.clone(), id, cancel, finished: AtomicBool::new(false) })))
    }

    pub fn list(&self, scope: &str) -> Vec<VolumeJob> {
        self.state.lock().unwrap().entries.iter().filter(|e| e.scope == scope).map(|e| e.job.clone()).collect()
    }

    /// The running job that holds the volume, if any.
    pub fn busy(&self, scope: &str, volume: &str) -> Option<VolumeJob> {
        let state = self.state.lock().unwrap();
        if !state.locks.contains(&(scope.to_string(), volume.to_string())) {
            return None;
        }
        state.entries.iter().find(|e| e.scope == scope && e.job.running() && e.locks.iter().any(|l| l == volume)).map(|e| e.job.clone())
    }

    pub fn cancel(&self, scope: &str, id: &str) -> Result<()> {
        let state = self.state.lock().unwrap();
        let entry = state.entries.iter().find(|e| e.scope == scope && e.job.id == id).ok_or_else(|| anyhow!("That operation is no longer listed."))?;
        if !entry.job.running() {
            return Ok(());
        }
        if !entry.job.cancellable {
            return Err(anyhow!("This step cannot be cancelled any more: it protects your data."));
        }
        entry.cancel.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Asks every running job that can still be cancelled to stop; returns how many jobs are running.
    pub fn cancel_all(&self) -> usize {
        let state = self.state.lock().unwrap();
        let mut running = 0;
        for entry in state.entries.iter().filter(|e| e.job.running()) {
            running += 1;
            if entry.job.cancellable {
                entry.cancel.store(true, Ordering::SeqCst);
            }
        }
        running
    }

    pub fn running_count(&self) -> usize {
        self.state.lock().unwrap().entries.iter().filter(|e| e.job.running()).count()
    }

    pub(crate) fn running_ids(&self) -> Vec<String> {
        self.state.lock().unwrap().entries.iter().filter(|e| e.job.running()).map(|e| e.job.id.clone()).collect()
    }

    pub fn dismiss(&self, scope: &str, id: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        match state.entries.iter().position(|e| e.scope == scope && e.job.id == id) {
            Some(i) if state.entries[i].job.running() => Err(anyhow!("A running operation cannot be dismissed.")),
            Some(i) => {
                state.entries.remove(i);
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn update(&self, id: &str, force: bool, change: impl FnOnce(&mut Entry)) {
        let (scope, snapshot) = {
            let mut state = self.state.lock().unwrap();
            let Some(entry) = state.entries.iter_mut().find(|e| e.job.id == id) else { return };
            change(entry);
            if !force && entry.last_emit.elapsed() < EMIT_EVERY {
                return;
            }
            entry.last_emit = Instant::now();
            (entry.scope.clone(), entry.job.clone())
        };
        (self.emit)(&scope, &snapshot);
    }

    fn release(&self, id: &str, finished: impl FnOnce(&mut VolumeJob)) {
        let (scope, snapshot) = {
            let mut state = self.state.lock().unwrap();
            let Some(index) = state.entries.iter().position(|e| e.job.id == id) else { return };
            let scope = state.entries[index].scope.clone();
            for name in std::mem::take(&mut state.entries[index].locks) {
                state.locks.remove(&(scope.clone(), name));
            }
            let entry = &mut state.entries[index];
            finished(&mut entry.job);
            entry.job.cancellable = false;
            entry.job.finished_ms = Some(now_ms());
            let snapshot = entry.job.clone();
            // Finished jobs of an engine are kept for a while; the oldest go first.
            let mut kept = 0;
            let mut index = 0;
            while index < state.entries.len() {
                let e = &state.entries[index];
                if e.scope == scope && !e.job.running() {
                    kept += 1;
                    if kept > KEEP_FINISHED {
                        state.entries.remove(index);
                        continue;
                    }
                }
                index += 1;
            }
            (scope, snapshot)
        };
        (self.emit)(&scope, &snapshot);
    }
}

struct CtxInner {
    jobs: Jobs,
    id: String,
    cancel: Arc<AtomicBool>,
    finished: AtomicBool,
}

impl Drop for CtxInner {
    fn drop(&mut self) {
        if !self.finished.swap(true, Ordering::SeqCst) {
            self.jobs.release(&self.id, |job| {
                job.state = VolumeJobState::Failed;
                job.error = "The operation was interrupted.".to_string();
            });
        }
    }
}

/// The handle a running job reports through. Cheap to clone; the job is marked failed if every clone is dropped without
/// `finish`.
#[derive(Clone)]
pub struct JobCtx(Arc<CtxInner>);

impl std::fmt::Debug for JobCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JobCtx({})", self.0.id)
    }
}

impl JobCtx {
    pub fn id(&self) -> &str {
        &self.0.id
    }

    pub fn phase(&self, text: &str) {
        self.0.jobs.update(&self.0.id, true, |e| {
            e.job.phase = text.to_string();
            push_log(&mut e.job, text);
        });
    }

    pub fn warn(&self, text: &str) {
        self.0.jobs.update(&self.0.id, true, |e| {
            if e.job.warnings.len() < WARNINGS {
                e.job.warnings.push(text.to_string());
            }
            push_log(&mut e.job, &format!("Warning: {text}"));
        });
    }

    pub fn note(&self, text: &str) {
        self.0.jobs.update(&self.0.id, true, |e| push_log(&mut e.job, text));
    }

    pub fn add_bytes(&self, count: u64) {
        self.0.jobs.update(&self.0.id, false, |e| e.job.bytes += count);
    }

    pub fn reset_bytes(&self, total: Option<u64>) {
        self.0.jobs.update(&self.0.id, true, |e| {
            e.job.bytes = 0;
            e.job.total = total;
        });
    }

    pub fn set_cancellable(&self, value: bool) {
        self.0.jobs.update(&self.0.id, true, |e| e.job.cancellable = value);
    }

    pub fn set_volume(&self, volume: &str) {
        self.0.jobs.update(&self.0.id, true, |e| e.job.volume = volume.to_string());
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.cancel.load(Ordering::SeqCst)
    }

    /// Forgets a cancel request. Used before steps that must run to completion to protect data, such as a rollback.
    pub fn clear_cancel(&self) {
        self.0.cancel.store(false, Ordering::SeqCst);
    }

    /// The flag blocking threads poll.
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        self.0.cancel.clone()
    }

    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(Cancelled.into())
        } else {
            Ok(())
        }
    }

    /// Completes when the user asks to cancel.
    pub async fn cancelled(&self) {
        while !self.is_cancelled() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    pub fn finish(&self, outcome: Result<String>) {
        if self.0.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        self.0.jobs.release(&self.0.id, |job| match outcome {
            Ok(result) => {
                job.state = VolumeJobState::Succeeded;
                job.phase = "Done".to_string();
                job.result = result;
            }
            Err(error) if is_cancelled(&error) => {
                job.state = VolumeJobState::Cancelled;
                job.phase = "Cancelled".to_string();
            }
            Err(error) => {
                job.state = VolumeJobState::Failed;
                job.phase = "Failed".to_string();
                job.error = format!("{error:#}");
                let line = format!("Failed: {}", job.error);
                push_log(job, &line);
            }
        });
    }
}

fn push_log(job: &mut VolumeJob, line: &str) {
    job.log.push(line.chars().take(400).collect());
    if job.log.len() > LOG_LINES {
        job.log.remove(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jobs() -> (Jobs, Arc<Mutex<Vec<VolumeJob>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        (Jobs::new(Arc::new(move |_, job| sink.lock().unwrap().push(job.clone()))), seen)
    }

    #[test]
    fn a_volume_runs_one_job_at_a_time_per_engine() {
        let (jobs, _) = jobs();
        let first = jobs.start("e1", VolumeJobKind::Backup, "data", "Backup", false, &["data"]).unwrap();
        let busy = jobs.start("e1", VolumeJobKind::Restore, "data", "Restore", false, &["data"]).unwrap_err().to_string();
        assert!(busy.contains("data") && busy.contains("Backup"), "{busy}");
        assert!(jobs.start("e2", VolumeJobKind::Restore, "data", "Restore", false, &["data"]).is_ok(), "another engine has its own volumes");
        assert!(jobs.busy("e1", "data").is_some());
        first.finish(Ok("done".into()));
        assert!(jobs.busy("e1", "data").is_none());
        assert!(jobs.start("e1", VolumeJobKind::Restore, "data", "Restore", false, &["data", "other"]).is_ok());
    }

    #[test]
    fn a_file_change_holds_the_lock_even_after_its_save_point_finishes() {
        let (jobs, _) = jobs();
        let edit = jobs.reserve("e1", "data").unwrap();
        jobs.start("e1", VolumeJobKind::SavePoint, "data", "Before edit", false, &[]).unwrap().finish(Ok(String::new()));
        let start = || jobs.start("e1", VolumeJobKind::Restore, "data", "Restore", false, &["data"]);
        assert!(start().is_err());
        assert!(jobs.reserve("e2", "data").is_ok());
        drop(edit);
        let restore = start().unwrap();
        assert!(jobs.reserve("e1", "data").is_err());
        restore.finish(Ok(String::new()));
        assert!(jobs.reserve("e1", "data").is_ok());
    }

    #[test]
    fn jobs_end_as_succeeded_failed_or_cancelled_and_report_why() {
        let (jobs, seen) = jobs();
        let ok = jobs.start("e", VolumeJobKind::Clone, "a", "Clone", false, &["a"]).unwrap();
        ok.finish(Ok("b".into()));
        let failed = jobs.start("e", VolumeJobKind::Clone, "a", "Clone", false, &["a"]).unwrap();
        failed.finish(Err(anyhow!("disk full").context("copying")));
        let stopped = jobs.start("e", VolumeJobKind::Clone, "a", "Clone", false, &["a"]).unwrap();
        stopped.finish(Err(Cancelled.into()));
        let states: Vec<_> = jobs.list("e").iter().map(|j| (j.state, j.error.clone(), j.result.clone())).collect();
        assert_eq!(
            states,
            [(VolumeJobState::Cancelled, String::new(), String::new()), (VolumeJobState::Failed, "copying: disk full".to_string(), String::new()), (VolumeJobState::Succeeded, String::new(), "b".to_string())]
        );
        assert!(seen.lock().unwrap().iter().any(|j| j.state == VolumeJobState::Failed));
    }

    #[test]
    fn cancel_sets_the_flag_unless_the_step_protects_data() {
        let (jobs, _) = jobs();
        let ctx = jobs.start("e", VolumeJobKind::Restore, "a", "Restore", false, &["a"]).unwrap();
        ctx.set_cancellable(false);
        assert!(jobs.cancel("e", ctx.id()).unwrap_err().to_string().contains("protects your data"));
        ctx.set_cancellable(true);
        jobs.cancel("e", ctx.id()).unwrap();
        assert!(ctx.is_cancelled() && crate::volumes::jobs::is_cancelled(&ctx.check().unwrap_err()));
        assert!(jobs.dismiss("e", ctx.id()).is_err(), "running jobs stay listed");
    }

    #[test]
    fn quitting_cancels_what_can_be_cancelled_and_counts_everything_running() {
        let (jobs, _) = jobs();
        let free = jobs.start("e", VolumeJobKind::Backup, "a", "Backup", false, &["a"]).unwrap();
        let guarded = jobs.start("e", VolumeJobKind::Restore, "b", "Restore", false, &["b"]).unwrap();
        guarded.set_cancellable(false);
        assert_eq!(jobs.cancel_all(), 2);
        assert!(free.is_cancelled() && !guarded.is_cancelled(), "a step that protects data is left to finish");
        assert_eq!(jobs.running_count(), 2);
        free.finish(Err(Cancelled.into()));
        guarded.finish(Ok(String::new()));
        assert_eq!((jobs.running_count(), jobs.cancel_all()), (0, 0));
    }

    #[test]
    fn a_dropped_job_is_marked_failed_and_frees_its_volume() {
        let (jobs, _) = jobs();
        drop(jobs.start("e", VolumeJobKind::Backup, "a", "Backup", false, &["a"]).unwrap());
        assert!(jobs.busy("e", "a").is_none());
        assert_eq!(jobs.list("e")[0].state, VolumeJobState::Failed);
    }

    #[test]
    fn only_the_newest_finished_jobs_are_kept() {
        let (jobs, _) = jobs();
        for _ in 0..KEEP_FINISHED + 5 {
            jobs.start("e", VolumeJobKind::SavePoint, "a", "Save point", false, &["a"]).unwrap().finish(Ok(String::new()));
        }
        assert_eq!(jobs.list("e").len(), KEEP_FINISHED);
    }
}
