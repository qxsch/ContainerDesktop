//! The volume jobs the store keeps, how snapshots from the backend are merged into them and how they are shown.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

const MAX_JOBS: usize = 60;

/// Puts a snapshot into the list: the entry with the same id is replaced, a new job goes in newest first. Returns the
/// state the job had before, when the list already knew it. Finished jobs make room for new ones; running ones stay.
pub fn merge_job(list: &mut Vec<VolumeJob>, job: VolumeJob) -> Option<VolumeJobState> {
    if let Some(slot) = list.iter_mut().find(|j| j.id == job.id) {
        let before = slot.state;
        if slot.running() {
            *slot = job;
        }
        return Some(before);
    }
    let at = list.iter().position(|j| j.started_ms < job.started_ms).unwrap_or(list.len());
    list.insert(at, job);
    while list.len() > MAX_JOBS {
        match list.iter().rposition(|j| !j.running()) {
            Some(i) => {
                list.remove(i);
            }
            None => break,
        }
    }
    None
}

/// Adds the jobs the backend listed without overwriting snapshots that arrived while the list was loading.
pub fn merge_loaded(list: &mut Vec<VolumeJob>, loaded: Vec<VolumeJob>) {
    for job in loaded {
        if !list.iter().any(|j| j.id == job.id) {
            merge_job(list, job);
        }
    }
}

/// A job of `volume` is running, so another one must not be started for it.
pub fn busy_volume(jobs: &[VolumeJob], volume: &str) -> bool {
    jobs.iter().any(|j| j.running() && j.volume == volume)
}

/// Running jobs stay on screen, and so do finished ones the user has to look at until they dismiss them.
pub fn needs_attention(job: &VolumeJob) -> bool {
    match job.state {
        VolumeJobState::Running | VolumeJobState::Failed | VolumeJobState::Cancelled => true,
        VolumeJobState::Succeeded => !job.warnings.is_empty() || (job.kind == VolumeJobKind::Export && !job.result.is_empty()),
    }
}

/// The toast for a job that just finished. Quiet successes of schedules and cleanups say nothing.
pub fn finish_toast(job: &VolumeJob) -> Option<(ToastKind, String)> {
    match job.state {
        VolumeJobState::Running => None,
        VolumeJobState::Failed => Some((ToastKind::Bad, format!("{} failed: {}", job.title, job.error))),
        VolumeJobState::Cancelled => Some((ToastKind::Info, format!("{} was cancelled", job.title))),
        VolumeJobState::Succeeded if !job.warnings.is_empty() => {
            Some((ToastKind::Info, format!("{} finished with {}", job.title, fmt::count(job.warnings.len() as u64, "warning"))))
        }
        VolumeJobState::Succeeded if job.scheduled || job.kind == VolumeJobKind::Cleanup => None,
        VolumeJobState::Succeeded => Some((ToastKind::Ok, format!("{} finished", job.title))),
    }
}

/// Takes a snapshot from `events::VOLUME_JOB`.
pub fn on_job(store: Store, job: VolumeJob) {
    let finished = !job.running();
    let toast = finish_toast(&job);
    let before = store.volume_jobs.try_update(|list| merge_job(list, job)).flatten();
    if finished && before.is_none_or(|state| state == VolumeJobState::Running) {
        if let Some((kind, text)) = toast {
            store.toast(kind, text);
        }
        store.volume_rev.update(|n| *n += 1);
        leptos::task::spawn_local(refresh_savepoints(store));
        store.reload();
    }
}

/// Reads the jobs the backend still knows, such as those that ran while the window was closed.
pub async fn load_jobs(store: Store) {
    let scope = store.engine_scope();
    let result = api::volume_jobs().await;
    if store.engine_scope() == scope && store.status.with_untracked(|s| s.connected) {
        match result {
            Ok(list) => store.volume_jobs.update(|jobs| merge_loaded(jobs, list)),
            Err(e) => store.toast(ToastKind::Bad, format!("Cannot load volume jobs: {e}")),
        }
    }
}

pub async fn refresh_savepoints(store: Store) {
    let scope = store.engine_scope();
    let rev = store.volume_rev.get_untracked();
    let result = api::volume_savepoints().await;
    if store.engine_scope() == scope && store.volume_rev.get_untracked() == rev && store.volume_savepoints.with_untracked(|s| s.as_ref() != Some(&result)) {
        store.volume_savepoints.set(Some(result));
    }
}

/// The running and failed jobs, for one volume or (without `volume`) for all of them.
#[component]
pub fn JobList(#[prop(optional, into)] volume: Option<String>) -> impl IntoView {
    let store = expect_context::<Store>();
    let ids = Memo::new(move |_| {
        store.volume_jobs.with(|jobs| {
            jobs.iter().filter(|j| needs_attention(j) && volume.as_ref().is_none_or(|v| &j.volume == v)).map(|j| j.id.clone()).collect::<Vec<_>>()
        })
    });
    view! {
        <Show when=move || !ids.with(|i| i.is_empty())>
            <div class="job-list">
                <For each=move || ids.get() key=|id| id.clone() children=move |id| view! { <JobCard id=id/> }/>
            </div>
        </Show>
    }
}

#[component]
fn JobCard(id: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let job = Memo::new(move |_| store.volume_jobs.with(|jobs| jobs.iter().find(|j| j.id == id).cloned()));
    move || job.get().map(|j| view! { <JobBody job=j/> })
}

#[component]
fn JobBody(job: VolumeJob) -> impl IntoView {
    let store = expect_context::<Store>();
    let running = job.running();
    let warned = job.state == VolumeJobState::Succeeded && !job.warnings.is_empty();
    let tone = match job.state {
        VolumeJobState::Running => "running",
        VolumeJobState::Failed => "bad",
        VolumeJobState::Cancelled => "muted",
        VolumeJobState::Succeeded if warned => "warn",
        VolumeJobState::Succeeded => "ok",
    };
    let icon = match job.state {
        VolumeJobState::Failed => "x-circle",
        VolumeJobState::Cancelled => "stop",
        VolumeJobState::Succeeded if warned => "alert",
        _ => "check-circle",
    };
    let percent = job.total.filter(|t| *t > 0).map(|t| (job.bytes as f64 / t as f64 * 100.0).clamp(0.0, 100.0));
    let sizes = match job.total {
        Some(total) if total > 0 => format!("{} of {}", fmt::bytes_si(job.bytes as f64), fmt::bytes_si(total as f64)),
        _ if job.bytes > 0 => fmt::bytes_si(job.bytes as f64),
        _ => String::new(),
    };
    let mut sub = vec![job.kind.label().to_string()];
    if !job.volume.is_empty() {
        sub.push(job.volume.clone());
    }
    if job.scheduled {
        sub.push("scheduled".to_string());
    }
    if let Some(ms) = job.finished_ms {
        sub.push(fmt::ago_ms(ms as f64));
    }
    let reveal = (job.kind == VolumeJobKind::Export && job.state == VolumeJobState::Succeeded && !job.result.is_empty()).then(|| job.result.clone());
    let result_note = (job.state == VolumeJobState::Succeeded && !job.result.is_empty() && reveal.is_none()).then(|| job.result.clone());

    let cancel = {
        let id = job.id.clone();
        move |_| {
            let id = id.clone();
            leptos::task::spawn_local(async move {
                if let Err(e) = api::volume_job_cancel(&id).await {
                    store.toast(ToastKind::Bad, e);
                }
            });
        }
    };
    let dismiss = {
        let id = job.id.clone();
        move |_| {
            let id = id.clone();
            leptos::task::spawn_local(async move {
                match api::volume_job_dismiss(&id).await {
                    Ok(()) => store.volume_jobs.update(|jobs| jobs.retain(|j| j.id != id)),
                    Err(e) => store.toast(ToastKind::Bad, e),
                }
            });
        }
    };
    let show_in_folder = reveal.map(|path| {
        view! {
            <button class="btn sm" on:click=move |_| {
                let path = path.clone();
                leptos::task::spawn_local(async move {
                    if let Err(e) = api::reveal_path(&path).await {
                        store.toast(ToastKind::Bad, e);
                    }
                });
            }>
                <Icon name="folder" size=14/>
                "Show in folder"
            </button>
        }
    });
    let log = (!running && !job.log.is_empty()).then(|| {
        let text = job.log.join("\n");
        view! {
            <details class="job-log">
                <summary>"Details"</summary>
                <pre>{text}</pre>
            </details>
        }
    });

    view! {
        <div class=format!("job {tone}")>
            <div class="job-head">
                <span class="job-icon">
                    {if running { view! { <span class="spin-dot"></span> }.into_any() } else { view! { <Icon name=icon size=16/> }.into_any() }}
                </span>
                <div class="job-title">
                    <strong>{job.title.clone()}</strong>
                    <span class="faint">{sub.join(" · ")}</span>
                </div>
                <span class="job-actions">
                    {show_in_folder}
                    {(running && job.cancellable).then(|| view! { <button class="btn sm" on:click=cancel>"Cancel"</button> })}
                    {(!running).then(|| view! { <button class="btn sm ghost" on:click=dismiss>"Dismiss"</button> })}
                </span>
            </div>
            {running.then(|| view! {
                <div class="job-progress">
                    <div class="job-phase"><span>{job.phase.clone()}</span><span class="faint num">{sizes}</span></div>
                    {match percent {
                        Some(p) => view! { <div class="bar"><i style=format!("width:{p:.1}%")></i></div> }.into_any(),
                        None => view! { <div class="bar wait"><i></i></div> }.into_any(),
                    }}
                </div>
            })}
            {(job.state == VolumeJobState::Failed && !job.error.is_empty()).then(|| view! { <div class="form-error">{job.error.clone()}</div> })}
            {(!job.warnings.is_empty()).then(|| view! {
                <ul class="job-warnings">
                    {job.warnings.iter().map(|w| view! { <li>{w.clone()}</li> }).collect_view()}
                </ul>
            })}
            {result_note.map(|r| view! { <div class="job-result faint">{r}</div> })}
            {log}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: &str, started_ms: i64, state: VolumeJobState) -> VolumeJob {
        VolumeJob { id: id.to_string(), volume: "data".to_string(), title: format!("Job {id}"), started_ms, state, ..Default::default() }
    }

    fn ids(list: &[VolumeJob]) -> Vec<&str> {
        list.iter().map(|j| j.id.as_str()).collect()
    }

    #[test]
    fn new_jobs_go_in_newest_first() {
        let mut list = Vec::new();
        assert_eq!(merge_job(&mut list, job("a", 100, VolumeJobState::Running)), None);
        merge_job(&mut list, job("c", 300, VolumeJobState::Running));
        merge_job(&mut list, job("b", 200, VolumeJobState::Running));
        assert_eq!(ids(&list), ["c", "b", "a"]);
    }

    #[test]
    fn a_snapshot_replaces_the_job_and_reports_what_it_was() {
        let mut list = vec![job("b", 200, VolumeJobState::Running), job("a", 100, VolumeJobState::Running)];
        let mut done = job("a", 100, VolumeJobState::Failed);
        done.error = "disk full".to_string();
        assert_eq!(merge_job(&mut list, done), Some(VolumeJobState::Running));
        assert_eq!(ids(&list), ["b", "a"]);
        assert_eq!(list[1].error, "disk full");
        merge_job(&mut list, job("a", 100, VolumeJobState::Running));
        assert!(!list[1].running(), "late progress must not reopen a failed job");
    }

    #[test]
    fn a_full_list_drops_the_oldest_finished_job_and_never_a_running_one() {
        let mut list = Vec::new();
        merge_job(&mut list, job("running-old", 1, VolumeJobState::Running));
        for n in 0..MAX_JOBS {
            merge_job(&mut list, job(&format!("done-{n}"), 1000 + n as i64, VolumeJobState::Succeeded));
        }
        assert_eq!(list.len(), MAX_JOBS);
        assert!(list.iter().any(|j| j.id == "running-old"));
        assert!(!list.iter().any(|j| j.id == "done-0"));
    }

    #[test]
    fn the_loaded_list_does_not_overwrite_newer_snapshots() {
        let mut list = vec![job("a", 100, VolumeJobState::Succeeded)];
        merge_loaded(&mut list, vec![job("a", 100, VolumeJobState::Running), job("z", 50, VolumeJobState::Failed)]);
        assert_eq!(ids(&list), ["a", "z"]);
        assert_eq!(list[0].state, VolumeJobState::Succeeded);
    }

    #[test]
    fn only_a_running_job_of_the_volume_makes_it_busy() {
        let list = vec![job("a", 1, VolumeJobState::Succeeded), job("b", 2, VolumeJobState::Running)];
        assert!(busy_volume(&list, "data"));
        assert!(!busy_volume(&list, "other"));
        assert!(!busy_volume(&list[..1], "data"));
    }

    #[test]
    fn failures_and_warnings_stay_on_screen_until_dismissed() {
        assert!(needs_attention(&job("a", 1, VolumeJobState::Running)));
        assert!(needs_attention(&job("a", 1, VolumeJobState::Failed)));
        assert!(!needs_attention(&job("a", 1, VolumeJobState::Succeeded)));
        let mut warned = job("a", 1, VolumeJobState::Succeeded);
        warned.warnings.push("web did not start".to_string());
        assert!(needs_attention(&warned));
        let mut export = job("a", 1, VolumeJobState::Succeeded);
        export.kind = VolumeJobKind::Export;
        export.result = "C:\\Downloads\\data.tar.gz".to_string();
        assert!(needs_attention(&export));
    }

    #[test]
    fn toasts_tell_failures_and_stay_quiet_about_routine_successes() {
        let mut failed = job("a", 1, VolumeJobState::Failed);
        failed.error = "wrong passphrase".to_string();
        assert_eq!(finish_toast(&failed), Some((ToastKind::Bad, "Job a failed: wrong passphrase".to_string())));
        assert!(matches!(finish_toast(&job("a", 1, VolumeJobState::Succeeded)), Some((ToastKind::Ok, _))));
        let mut scheduled = job("a", 1, VolumeJobState::Succeeded);
        scheduled.scheduled = true;
        assert_eq!(finish_toast(&scheduled), None);
        scheduled.warnings.push("x".to_string());
        assert!(matches!(finish_toast(&scheduled), Some((ToastKind::Info, text)) if text.contains("1 warning")));
        assert_eq!(finish_toast(&job("a", 1, VolumeJobState::Running)), None);
    }
}
