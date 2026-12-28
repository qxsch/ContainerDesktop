//! The demo job runner: a job walks through its phases a few times a second, then applies its effect to the demo state.

use super::{hex, now_ms, state, State};
use crate::demo::{emit, Demo, DemoEngine};
use cd_models::*;

const STEP_MS: i32 = 350;
const LOG_LIMIT: usize = 40;

/// What the volume operation hands back when it works.
struct Done {
    result: String,
    warnings: Vec<String>,
}

type Finish = Box<dyn FnOnce(&mut Demo) -> Result<String, String>>;
type OnEnd = Box<dyn FnOnce(&mut State, &Result<String, String>)>;

pub(super) struct Job {
    kind: VolumeJobKind,
    volume: String,
    title: String,
    total: u64,
    scheduled: bool,
    on_end: Option<OnEnd>,
}

impl Job {
    pub fn new(kind: VolumeJobKind, volume: &str, title: impl Into<String>, total: u64) -> Job {
        Job { kind, volume: volume.to_string(), title: title.into(), total, scheduled: false, on_end: None }
    }

    pub fn scheduled(mut self) -> Job {
        self.scheduled = true;
        self
    }

    /// Runs after the job ended, whichever way, before its final state is published.
    pub fn on_end(mut self, f: impl FnOnce(&mut State, &Result<String, String>) + 'static) -> Job {
        self.on_end = Some(Box::new(f));
        self
    }

    /// Starts the job: the quiesce steps around `work`, then `finish`, which applies the effect and returns what the job
    /// produced. A flush command that fails ends the job early without calling `finish`.
    pub fn run(self, q: Quiesce, work: Vec<String>, finish: impl FnOnce(&mut Demo) -> Result<String, String> + 'static) -> String {
        let Quiesce { before, after, warnings, doomed } = q;
        let phases = if doomed.is_some() { before } else { [before, work, after].concat() };
        let on_end = self.on_end;
        let finish: Finish = Box::new(move |demo| match doomed {
            Some(why) => Err(why),
            None => finish(demo),
        });
        start(Plan { kind: self.kind, volume: self.volume, title: self.title, total: self.total, scheduled: self.scheduled, phases, warnings, finish, on_end })
    }
}

struct Plan {
    kind: VolumeJobKind,
    volume: String,
    title: String,
    total: u64,
    scheduled: bool,
    phases: Vec<String>,
    warnings: Vec<String>,
    finish: Finish,
    on_end: Option<OnEnd>,
}

fn start(plan: Plan) -> String {
    let id = format!("job-{}", hex(8));
    let job = VolumeJob {
        id: id.clone(),
        kind: plan.kind,
        volume: plan.volume.clone(),
        title: plan.title.clone(),
        phase: plan.phases.first().cloned().unwrap_or_else(|| "Starting".to_string()),
        total: Some(plan.total).filter(|t| *t > 0),
        started_ms: now_ms(),
        scheduled: plan.scheduled,
        cancellable: true,
        ..Default::default()
    };
    let engine = DemoEngine::current();
    state(|s| s.jobs.push(job.clone()));
    emit(events::VOLUME_JOB, &(engine.context().endpoint, &job));
    leptos::task::spawn_local(run(engine, id.clone(), plan));
    id
}

/// Changes a job and tells the UI. The state borrow ends before anything listens.
fn update(engine: DemoEngine, id: &str, change: impl FnOnce(&mut VolumeJob)) {
    let job = engine.with(|d| {
        let job = d.recovery.jobs.iter_mut().find(|j| j.id == id)?;
        change(job);
        if job.log.len() > LOG_LIMIT {
            let extra = job.log.len() - LOG_LIMIT;
            job.log.drain(..extra);
        }
        Some(job.clone())
    });
    if let Some(job) = job {
        emit(events::VOLUME_JOB, &(engine.context().endpoint, &job));
    }
}

async fn run(engine: DemoEngine, id: String, plan: Plan) {
    let Plan { total, phases, warnings, finish, on_end, .. } = plan;
    let steps = phases.len().max(1) as u64;
    for (i, phase) in phases.iter().enumerate() {
        crate::demo_create::sleep(STEP_MS).await;
        if engine.with(|d| d.recovery.cancelled.remove(&id)) {
            if let Some(end) = on_end {
                engine.with(|d| end(&mut d.recovery, &Err("Cancelled".into())));
            }
            update(engine, &id, |j| {
                j.state = VolumeJobState::Cancelled;
                j.cancellable = false;
                j.phase = "Cancelled".to_string();
                j.finished_ms = Some(now_ms());
                j.log.push("Cancelled; nothing was changed".to_string());
            });
            return;
        }
        let next = phases.get(i + 1).cloned().unwrap_or_else(|| "Finishing".to_string());
        let phase = phase.clone();
        update(engine, &id, |j| {
            j.bytes = total * (i as u64 + 1) / steps;
            j.phase = next;
            j.log.push(phase);
        });
    }
    update(engine, &id, |j| j.cancellable = false);
    let outcome = engine.with(|d| {
        let result = finish(d);
        if let Some(end) = on_end {
            end(&mut d.recovery, &result);
        }
        result.map(|result| Done { result, warnings })
    });
    update(engine, &id, |j| {
        j.finished_ms = Some(now_ms());
        match outcome {
            Ok(done) => {
                j.state = VolumeJobState::Succeeded;
                j.phase = "Done".to_string();
                j.bytes = total;
                j.result = done.result;
                j.warnings = done.warnings;
                j.log.push("Finished".to_string());
            }
            Err(why) => {
                j.state = VolumeJobState::Failed;
                j.phase = "Failed".to_string();
                j.log.push(format!("Failed: {why}"));
                j.error = why;
            }
        }
    });
    if engine == DemoEngine::current() {
        emit(events::CHANGED, &());
    }
}

// ---------------------------------------------------------------- quiesce steps

/// The steps a quiesce adds before and after the copy, what can go wrong with them, and whether it stops the job.
#[derive(Default)]
pub(super) struct Quiesce {
    pub before: Vec<String>,
    pub after: Vec<String>,
    pub warnings: Vec<String>,
    pub doomed: Option<String>,
}

/// `writers` are the running containers that can write to the volume.
pub(super) fn quiesce(spec: &QuiesceSpec, writers: &[String]) -> Quiesce {
    let mut q = Quiesce::default();
    let names = writers.join(", ");
    for hook in spec.hooks.iter().filter(|h| !h.before.trim().is_empty()) {
        q.before.push(format!("Flushing {}", hook.container));
        let command = hook.before.trim();
        if q.doomed.is_none() && (command == "false" || command.contains("exit 1")) {
            q.doomed = Some(format!("The command before the copy failed in {} (exit status 1). Nothing was copied and no container was touched.", hook.container));
        }
    }
    if !writers.is_empty() {
        match spec.mode {
            QuiesceMode::None => {}
            QuiesceMode::Pause => {
                q.before.push(format!("Pausing {names}"));
                q.after.push(format!("Resuming {names}"));
            }
            QuiesceMode::Stop => {
                q.before.push(format!("Stopping {names}"));
                q.after.push(format!("Starting {names}"));
                q.warnings.push(format!("{} was started again; it may need a moment to become healthy.", writers[0]));
            }
        }
    }
    if let Some(hook) = spec.hooks.iter().find(|h| !h.after.trim().is_empty()) {
        q.after.push(format!("Running the command after the copy in {}", hook.container));
        q.warnings.push(format!("The command after the copy failed in {}: exit status 1", hook.container));
    }
    q
}

/// `n` identical steps for the part of a job that takes the time.
pub(super) fn steps(label: &str, n: usize) -> Vec<String> {
    vec![label.to_string(); n]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(mode: QuiesceMode, before: &str, after: &str) -> QuiesceSpec {
        QuiesceSpec { mode, hooks: vec![QuiesceHook { container: "db".into(), before: before.into(), after: after.into() }] }
    }

    #[test]
    fn a_pause_flushes_then_pauses_and_resumes() {
        let q = quiesce(&spec(QuiesceMode::Pause, "sync", ""), &["db".to_string()]);
        assert_eq!(q.before, ["Flushing db", "Pausing db"]);
        assert_eq!(q.after, ["Resuming db"]);
        assert!(q.warnings.is_empty() && q.doomed.is_none());
    }

    #[test]
    fn a_stop_warns_and_a_failing_hook_dooms_the_job() {
        let q = quiesce(&spec(QuiesceMode::Stop, "", "echo done"), &["db".to_string()]);
        assert_eq!(q.warnings.len(), 2);
        assert!(quiesce(&spec(QuiesceMode::None, "exit 1", ""), &[]).doomed.is_some());
    }

    #[test]
    fn nothing_to_pause_adds_no_steps() {
        let q = quiesce(&QuiesceSpec { mode: QuiesceMode::Pause, hooks: Vec::new() }, &[]);
        assert!(q.before.is_empty() && q.after.is_empty());
    }
}
