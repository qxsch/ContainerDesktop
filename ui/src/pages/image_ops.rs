//! Local image operations in the window: the state that the Pull and Retag dialogs, the job dock and the row menu
//! share, and the plain helpers behind them. The work itself (pulls, archives, pins) lives in the backend and goes on
//! while the window shows other pages; this side only follows the jobs it reports and asks for new ones.

use crate::api;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::cell::Cell;
use std::collections::HashSet;
use std::time::Duration;

/// How long a finished job stays in the dock before it is taken off again. A failure stays until it is dismissed.
const DONE_LINGER: Duration = Duration::from_secs(14);
const CANCELLED_LINGER: Duration = Duration::from_secs(6);

/// The Pull image dialog: what it opened with, and the pull it follows once one was started.
#[derive(Clone, PartialEq, Default)]
pub struct PullDialog {
    pub initial: String,
    pub job: Option<String>,
    /// A pull was asked for and the backend has not answered yet.
    pub starting: bool,
    pub error: Option<String>,
}

/// Where the row menu opens, and for which image.
#[derive(Clone, PartialEq)]
pub struct RowMenu {
    pub image: String,
    pub position: String,
}

#[derive(Clone, Copy)]
pub struct ImageOps {
    pub jobs: RwSignal<Vec<ImageJob>>,
    pub pins: RwSignal<Vec<ImagePin>>,
    /// Why the pins could not be read, when they could not. A prune stops in that case rather than risk a pinned image.
    pub pins_error: RwSignal<Option<String>>,
    pub pull: RwSignal<Option<PullDialog>>,
    pub retag: RwSignal<Option<ImageSummary>>,
    pub menu: RwSignal<Option<RowMenu>>,
}

thread_local! {
    static CURRENT: Cell<Option<ImageOps>> = const { Cell::new(None) };
}

/// The shared state, for code that runs outside a component (event handlers).
pub fn current() -> Option<ImageOps> {
    CURRENT.with(|c| c.get())
}

/// Creates the state, follows the backend's jobs and keeps the pins in step with the engine. Called once from the app root.
pub fn init(store: Store) -> ImageOps {
    let ops = ImageOps {
        jobs: RwSignal::new(Vec::new()),
        pins: RwSignal::new(Vec::new()),
        pins_error: RwSignal::new(None),
        pull: RwSignal::new(None),
        retag: RwSignal::new(None),
        menu: RwSignal::new(None),
    };
    provide_context(ops);
    CURRENT.with(|c| c.set(Some(ops)));
    api::listen::<ImageJob>(events::IMAGE_JOB, move |job| ops.apply_job(store, job));
    // Jobs that started or ended before this window was listening, such as after a reload of the window.
    leptos::task::spawn_local(async move {
        if let Ok(list) = api::image_jobs().await {
            ops.jobs.update(|jobs| {
                for job in list {
                    if !jobs.iter().any(|j| j.id == job.id) {
                        jobs.push(job);
                    }
                }
            });
        }
    });
    // Pins belong to one engine, so they are read again whenever the engine or its connection changes.
    let engine = Memo::new(move |_| store.status.with(|s| (s.connected, s.endpoint.clone())));
    Effect::new(move |_| {
        engine.track();
        ops.refresh_pins(store);
    });
    ops
}

impl ImageOps {
    pub fn clear_engine_views(self) {
        self.menu.set(None);
        self.retag.set(None);
        self.pull.set(None);
        self.pins.set(Vec::new());
        self.pins_error.set(None);
    }

    pub fn refresh_pins(self, store: Store) {
        if !store.status.with_untracked(|s| s.connected) {
            return;
        }
        let source = store.engine_scope();
        leptos::task::spawn_local(async move {
            let result = api::image_pins().await;
            if store.engine_scope() != source {
                return;
            }
            match result {
                Ok(pins) => {
                    self.pins.set(pins);
                    self.pins_error.set(None);
                }
                Err(e) => self.pins_error.set(Some(e)),
            }
        });
    }

    pub fn is_pinned(self, id: &str) -> bool {
        self.pins.with(|p| is_pinned(p, id))
    }

    /// Takes in what the backend says about a job, and tells the user how it ended when no dialog is showing it.
    fn apply_job(self, store: Store, job: ImageJob) {
        let before = self.jobs.with_untracked(|l| l.iter().find(|j| j.id == job.id).cloned());
        self.jobs.update(|l| upsert(l, job.clone()));
        let ended_now = !job.running() && before.as_ref().is_none_or(|b| b.running());
        if !ended_now {
            return;
        }
        let shown = self.dialog_shows(&job);
        if !shown {
            if let Some((kind, text)) = finished_notice(&job) {
                store.toast(kind, text);
            }
        }
        if !shown && job.state != ImageJobState::Failed {
            let linger = if job.state == ImageJobState::Done { DONE_LINGER } else { CANCELLED_LINGER };
            let id = job.id.clone();
            set_timeout(move || self.dismiss(&id), linger);
        }
    }

    /// The Pull dialog follows this job (or is about to start the pull that creates it), so no other place reports on it.
    pub fn dialog_shows(self, job: &ImageJob) -> bool {
        self.pull.with_untracked(|p| dialog_follows(p, job))
    }

    pub fn dismiss(self, id: &str) {
        let known = self.jobs.with_untracked(|l| l.iter().any(|j| j.id == id && !j.running()));
        if !known {
            return;
        }
        self.jobs.update(|l| l.retain(|j| j.id != id));
        let id = id.to_string();
        leptos::task::spawn_local(async move {
            let _ = api::image_job_dismiss(&id).await;
        });
    }

    pub fn cancel(self, id: &str) {
        let id = id.to_string();
        leptos::task::spawn_local(async move {
            let _ = api::image_job_cancel(&id).await;
        });
    }

    /// Opens the Pull image dialog, ready to type a name (or with one filled in).
    pub fn open_pull(self, reference: &str) {
        self.menu.set(None);
        self.pull.set(Some(PullDialog { initial: reference.to_string(), ..Default::default() }));
    }

    /// Starts a pull and shows it in the dialog, opening the dialog when needed.
    pub fn start_pull(self, store: Store, reference: String) {
        self.menu.set(None);
        let source = store.engine_scope();
        self.pull.set(Some(PullDialog { initial: reference.clone(), starting: true, ..Default::default() }));
        leptos::task::spawn_local(async move {
            let result = api::image_pull(&reference).await;
            let waiting = store.engine_scope() == source && self.pull.with_untracked(|p| {
                p.as_ref().is_some_and(|d| d.starting && d.initial == reference)
            });
            match result {
                Ok(job) => {
                    let id = job.id.clone();
                    self.jobs.update(|l| {
                        if !l.iter().any(|j| j.id == id) {
                            l.push(job);
                        }
                    });
                    if waiting {
                        self.pull.set(Some(PullDialog { initial: reference, job: Some(id), ..Default::default() }));
                    }
                }
                Err(e) => {
                    if waiting {
                        self.pull.set(Some(PullDialog { initial: reference, error: Some(e), ..Default::default() }));
                    } else {
                        store.toast(ToastKind::Bad, e);
                    }
                }
            }
        });
    }

    /// Closes the Pull dialog. A pull that is still running goes on in the dock; one that ended and was seen is cleared.
    pub fn close_pull(self) {
        let watched = self.pull.with_untracked(|p| p.as_ref().and_then(|d| d.job.clone()));
        self.pull.set(None);
        if let Some(id) = watched {
            self.dismiss(&id);
        }
    }

    /// Asks where to save the images (in a native dialog) and starts writing the archive in the background.
    pub fn save(self, store: Store, images: Vec<String>) {
        self.menu.set(None);
        leptos::task::spawn_local(async move {
            match api::image_save(&images).await {
                Ok(Some(job)) => self.jobs.update(|l| upsert(l, job)),
                Ok(None) => {}
                Err(e) => store.toast(ToastKind::Bad, format!("Could not save the images: {e}")),
            }
        });
    }

    /// Asks which archive to load (in a native dialog) and starts importing it in the background.
    pub fn load(self, store: Store) {
        self.menu.set(None);
        leptos::task::spawn_local(async move {
            match api::image_load().await {
                Ok(Some(job)) => self.jobs.update(|l| upsert(l, job)),
                Ok(None) => {}
                Err(e) => store.toast(ToastKind::Bad, format!("Could not load the archive: {e}")),
            }
        });
    }

    /// Pins or unpins images so the app's prune leaves them alone (or takes them in again).
    pub fn set_pinned(self, store: Store, images: Vec<ImageSummary>, pinned: bool) {
        self.menu.set(None);
        if images.is_empty() {
            return;
        }
        let source = store.engine_scope();
        leptos::task::spawn_local(async move {
            let mut done = Vec::new();
            let mut failure = None;
            for image in &images {
                if store.engine_scope() != source {
                    return store.toast(ToastKind::Info, "Engine changed. Remaining pin changes skipped.");
                }
                match api::image_pin(&image.id, pinned).await {
                    Ok(pins) => {
                        if store.engine_scope() == source {
                            self.pins.set(pins);
                            self.pins_error.set(None);
                        }
                        done.push(crate::pages::images::image_label(image));
                    }
                    Err(e) => {
                        failure = Some((crate::pages::images::image_label(image), e));
                        break;
                    }
                }
            }
            if let Some((name, e)) = failure {
                store.toast(ToastKind::Bad, format!("Could not {} {name}: {e}", if pinned { "pin" } else { "unpin" }));
            } else {
                store.toast(ToastKind::Ok, pin_notice(&done, pinned));
            }
        });
    }

    /// Closes the topmost thing of this feature that is open. Returns whether there was one.
    pub fn close_top(self) -> bool {
        if self.menu.with_untracked(|m| m.is_some()) {
            self.menu.set(None);
        } else if self.retag.with_untracked(|r| r.is_some()) {
            self.retag.set(None);
        } else if self.pull.with_untracked(|p| p.is_some()) {
            self.close_pull();
        } else {
            return false;
        }
        true
    }
}

// ---------- Plain helpers ----------

/// Whether the Pull dialog follows `job`: it is the pull the dialog started, or the dialog is still waiting for the
/// backend to name its pull.
pub fn dialog_follows(pull: &Option<PullDialog>, job: &ImageJob) -> bool {
    job.kind == ImageJobKind::Pull && pull.as_ref().is_some_and(|d| {
        d.job.as_deref() == Some(job.id.as_str()) || (d.starting && d.job.is_none() && d.initial == job.subject)
    })
}

/// Adds a job to the list, or replaces the one with the same ID. A job that ended is never put back to running by a
/// snapshot that was already on its way.
pub fn upsert(jobs: &mut Vec<ImageJob>, job: ImageJob) {
    match jobs.iter_mut().find(|j| j.id == job.id) {
        Some(slot) => {
            if slot.running() || !job.running() {
                *slot = job;
            }
        }
        None => jobs.push(job),
    }
}

pub fn is_pinned(pins: &[ImagePin], id: &str) -> bool {
    let id = normalize_image_id(id);
    pins.iter().any(|p| normalize_image_id(&p.id) == id)
}

/// The pinned images among `images`.
pub fn pinned_among<'a>(images: &'a [ImageSummary], pins: &[ImagePin]) -> Vec<&'a ImageSummary> {
    let ids: HashSet<String> = pins.iter().map(|p| normalize_image_id(&p.id)).collect();
    images.iter().filter(|i| ids.contains(&normalize_image_id(&i.id))).collect()
}

/// The pinned images a prune would have removed: no container uses them, and they are dangling or all unused are asked for.
pub fn held_by_pins<'a>(images: &'a [ImageSummary], pins: &[ImagePin], all_unused: bool) -> Vec<&'a ImageSummary> {
    pinned_among(images, pins).into_iter().filter(|i| i.in_use == 0 && (all_unused || i.dangling)).collect()
}

fn names_list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, rest @ ..] => format!("{a}, {b} and {} more", rest.len()),
    }
}

pub fn pin_notice(names: &[String], pinned: bool) -> String {
    if pinned {
        format!("Pinned {}. The app's prune leaves {} alone.", names_list(names), if names.len() == 1 { "it" } else { "them" })
    } else {
        format!("Unpinned {}. A prune can remove {} again.", names_list(names), if names.len() == 1 { "it" } else { "them" })
    }
}

/// What a prune did, in a line, and whether it all went well.
pub fn prune_report(prefix: &str, r: &ImagePrune) -> (ToastKind, String) {
    let about = if r.estimated { "about " } else { "" };
    let mut text = format!("{prefix}: removed {}, reclaimed {about}{}", fmt::count(u64::from(r.deleted), "item"), fmt::bytes_si(r.reclaimed as f64));
    if r.kept > 0 {
        text.push_str(&format!(", kept {} pinned", r.kept));
    }
    match r.failed.split_first() {
        None => (ToastKind::Ok, text),
        Some((first, rest)) => {
            let more = if rest.is_empty() { String::new() } else { format!(" ({} more)", rest.len()) };
            (ToastKind::Bad, format!("{text}. Could not remove {first}{more}"))
        }
    }
}

/// The names a load reported, one per line in the job's detail.
pub fn loaded_names(detail: &str) -> Vec<String> {
    detail.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

pub fn job_title(job: &ImageJob) -> String {
    let file = |path: &str, fallback: &str| if path.is_empty() { fallback.to_string() } else { path.to_string() };
    match (job.kind, job.state) {
        (ImageJobKind::Pull, ImageJobState::Running) => format!("Pulling {}", job.subject),
        (ImageJobKind::Pull, ImageJobState::Done) => format!("Pulled {}", job.subject),
        (ImageJobKind::Pull, ImageJobState::Failed) => format!("Pull failed: {}", job.subject),
        (ImageJobKind::Pull, ImageJobState::Cancelled) => format!("Pull cancelled: {}", job.subject),
        (ImageJobKind::Save, ImageJobState::Running) => format!("Saving {}", file(&job.subject, "images")),
        (ImageJobKind::Save, ImageJobState::Done) => format!("Saved {}", file(&job.subject, "images")),
        (ImageJobKind::Save, ImageJobState::Failed) => format!("Save failed: {}", file(&job.subject, "images")),
        (ImageJobKind::Save, ImageJobState::Cancelled) => format!("Save cancelled: {}", file(&job.subject, "images")),
        (ImageJobKind::Load, ImageJobState::Running) => format!("Loading {}", file(&job.subject, "archive")),
        (ImageJobKind::Load, ImageJobState::Done) => format!("Loaded {}", file(&job.subject, "archive")),
        (ImageJobKind::Load, ImageJobState::Failed) => format!("Load failed: {}", file(&job.subject, "archive")),
        (ImageJobKind::Load, ImageJobState::Cancelled) => format!("Load cancelled: {}", file(&job.subject, "archive")),
    }
}

/// The line under a job's title: how far a running one is, or how a finished one ended.
pub fn job_detail(job: &ImageJob) -> String {
    match job.state {
        ImageJobState::Running => {
            let mut parts = vec![if job.status.is_empty() { "Working".to_string() } else { job.status.clone() }];
            match (job.kind, job.total) {
                (ImageJobKind::Save, _) if job.current > 0 => parts.push(format!("{} written", fmt::bytes_si(job.current as f64))),
                (_, total) if total > 0 => parts.push(format!("{} of {}", fmt::bytes_si(job.current as f64), fmt::bytes_si(total as f64))),
                _ => {}
            }
            if job.layers > 0 {
                parts.push(format!("{} of {} layers", job.layers_done, job.layers));
            }
            parts.join(" · ")
        }
        ImageJobState::Done => match job.kind {
            ImageJobKind::Pull if !job.error.is_empty() => job.error.clone(),
            ImageJobKind::Pull if job.status == "Up to date" => "Already up to date".to_string(),
            ImageJobKind::Pull => "Ready to use".to_string(),
            ImageJobKind::Save => job.detail.clone(),
            ImageJobKind::Load => names_list(&loaded_names(&job.detail)),
        },
        ImageJobState::Failed => job.error.clone(),
        ImageJobState::Cancelled => "Nothing was kept of it.".to_string(),
    }
}

/// The toast for a job that just ended, if it deserves one.
pub fn finished_notice(job: &ImageJob) -> Option<(ToastKind, String)> {
    match job.state {
        ImageJobState::Running => None,
        ImageJobState::Done if !job.error.is_empty() => Some((ToastKind::Bad, format!("{}: {}", job.subject, job.error))),
        ImageJobState::Done => Some((ToastKind::Ok, format!("{}{}", job_title(job), match job.kind {
            ImageJobKind::Save if !job.detail.is_empty() => format!(" to {}", job.detail),
            ImageJobKind::Load => {
                let names = loaded_names(&job.detail);
                if names.is_empty() { String::new() } else { format!(": {}", names_list(&names)) }
            }
            _ => String::new(),
        }))),
        ImageJobState::Failed => Some((ToastKind::Bad, format!("{}. {}", job_title(job), job.error))),
        ImageJobState::Cancelled => Some((ToastKind::Info, job_title(job))),
    }
}

/// What retagging an image to `target` will do, or why it cannot be done.
#[derive(Debug, Clone, PartialEq)]
pub struct RetagPlan {
    /// The tag as it will be written, `repository:tag`.
    pub reference: String,
    /// Another image has this tag now; it moves to this image, and that image is left without the name.
    pub takes_from: Option<String>,
}

pub fn retag_plan(images: &[ImageSummary], source: &ImageSummary, target: &str) -> Result<RetagPlan, String> {
    let reference = tag_reference(target)?;
    let same = |tag: &str| canonical_image(tag) == canonical_image(&reference);
    if source.repo_tags.iter().any(|t| same(t)) {
        return Err(format!("This image is already tagged {reference}."));
    }
    let takes_from = images
        .iter()
        .find(|i| normalize_image_id(&i.id) != normalize_image_id(&source.id) && i.repo_tags.iter().any(|t| same(t)))
        .map(|other| {
            let rest: Vec<String> = other.repo_tags.iter().filter(|t| !same(t)).cloned().collect();
            if rest.is_empty() { short_id(&other.id) } else { format!("{} ({})", short_id(&other.id), rest.join(", ")) }
        });
    Ok(RetagPlan { reference, takes_from })
}

/// Where a menu that belongs to a button opens: under it and lined up with its right edge, or above it when there is no
/// room below. Everything is in pixels of the window.
pub fn menu_position(button_top: f64, button_bottom: f64, button_right: f64, window_width: f64, window_height: f64, menu_height: f64) -> String {
    let right = (window_width - button_right).max(8.0);
    if button_bottom + 6.0 + menu_height > window_height - 40.0 && button_top - 6.0 - menu_height > 8.0 {
        format!("right:{right:.0}px;bottom:{:.0}px", window_height - button_top + 6.0)
    } else {
        format!("right:{right:.0}px;top:{:.0}px", button_bottom + 6.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(id: &str, tags: &[&str], in_use: u32) -> ImageSummary {
        ImageSummary { id: format!("sha256:{id}"), repo_tags: tags.iter().map(|t| t.to_string()).collect(), size: 1_000_000, created: 0, in_use, dangling: tags.is_empty() }
    }

    fn pin(id: &str) -> ImagePin {
        ImagePin { id: format!("sha256:{id}"), label: String::new(), pinned: 0 }
    }

    fn job(kind: ImageJobKind, state: ImageJobState) -> ImageJob {
        ImageJob { id: "j1".into(), kind, state, subject: "nginx:latest".into(), ..Default::default() }
    }

    #[test]
    fn a_snapshot_never_puts_an_ended_job_back_to_running() {
        let mut jobs = vec![];
        upsert(&mut jobs, job(ImageJobKind::Pull, ImageJobState::Running));
        upsert(&mut jobs, ImageJob { current: 5, ..job(ImageJobKind::Pull, ImageJobState::Running) });
        assert_eq!((jobs.len(), jobs[0].current), (1, 5));
        upsert(&mut jobs, job(ImageJobKind::Pull, ImageJobState::Failed));
        upsert(&mut jobs, job(ImageJobKind::Pull, ImageJobState::Running));
        assert_eq!(jobs[0].state, ImageJobState::Failed);
    }

    #[test]
    fn pins_hold_back_only_what_a_prune_would_have_removed() {
        let images = vec![image("a", &["app:1"], 0), image("b", &[], 0), image("c", &["db:1"], 2), image("d", &["tool:1"], 0)];
        let pins = vec![pin("a"), pin("b"), pin("c")];
        let ids = |all| held_by_pins(&images, &pins, all).iter().map(|i| i.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(false), ["sha256:b"], "tagged images are not part of a dangling prune");
        assert_eq!(ids(true), ["sha256:a", "sha256:b"], "an image in use was never going to go");
        assert_eq!(pinned_among(&images, &pins).len(), 3);
        assert!(is_pinned(&pins, "SHA256:A"));
        assert!(!is_pinned(&pins, "sha256:d"));
        assert!(held_by_pins(&images, &[], true).is_empty(), "without pins nothing is held back");
    }

    #[test]
    fn a_prune_is_reported_with_what_was_kept_and_what_failed() {
        let plain = ImagePrune { reclaimed: 2_000_000, deleted: 2, ..Default::default() };
        let (kind, text) = prune_report("Images", &plain);
        assert!(kind == ToastKind::Ok);
        assert_eq!(text, "Images: removed 2 items, reclaimed 2.00 MB");
        let pinned = ImagePrune { reclaimed: 5_000_000, deleted: 1, kept: 2, estimated: true, failed: vec![] };
        let (kind, text) = prune_report("Images", &pinned);
        assert!(kind == ToastKind::Ok);
        assert_eq!(text, "Images: removed 1 item, reclaimed about 5.00 MB, kept 2 pinned");
        let failing = ImagePrune { deleted: 0, failed: vec!["app:1: conflict".into(), "db:1: conflict".into()], ..Default::default() };
        let (kind, text) = prune_report("Images", &failing);
        assert!(kind == ToastKind::Bad);
        assert!(text.ends_with("Could not remove app:1: conflict (1 more)"), "{text}");
    }

    #[test]
    fn jobs_are_described_while_they_run_and_after() {
        let running = ImageJob { status: "Downloading".into(), current: 5_000_000, total: 20_000_000, layers: 4, layers_done: 1, ..job(ImageJobKind::Pull, ImageJobState::Running) };
        assert_eq!(job_title(&running), "Pulling nginx:latest");
        assert_eq!(job_detail(&running), "Downloading · 5.00 MB of 20.0 MB · 1 of 4 layers");
        let writing = ImageJob { status: "Writing".into(), current: 3_000_000, subject: "a.tar".into(), ..job(ImageJobKind::Save, ImageJobState::Running) };
        assert_eq!(job_detail(&writing), "Writing · 3.00 MB written");

        let failed = ImageJob { error: "pull access denied".into(), ..job(ImageJobKind::Pull, ImageJobState::Failed) };
        let (kind, text) = finished_notice(&failed).unwrap();
        assert!(kind == ToastKind::Bad);
        assert_eq!(text, "Pull failed: nginx:latest. pull access denied");
        let saved = ImageJob { subject: "a.tar".into(), detail: "C:\\out\\a.tar".into(), ..job(ImageJobKind::Save, ImageJobState::Done) };
        assert_eq!(finished_notice(&saved).unwrap().1, "Saved a.tar to C:\\out\\a.tar");
        let loaded = ImageJob { subject: "a.tar".into(), detail: "app:1\napp:2\nsha256:abc\n".into(), ..job(ImageJobKind::Load, ImageJobState::Done) };
        assert_eq!(job_detail(&loaded), "app:1, app:2 and 1 more");
        assert_eq!(finished_notice(&loaded).unwrap().1, "Loaded a.tar: app:1, app:2 and 1 more");
        assert!(finished_notice(&running).is_none());
        let mut pulled = job(ImageJobKind::Pull, ImageJobState::Done);
        pulled.error = "The pull succeeded, but rollback could not be recorded: disk full".into();
        assert_eq!(job_detail(&pulled), pulled.error);
        assert!(finished_notice(&pulled).unwrap().1.contains("disk full"));
    }

    #[test]
    fn a_retag_is_checked_against_the_names_in_use() {
        let images = vec![image("a", &["app:1", "app:latest"], 0), image("b", &["docker.io/library/nginx:1.27", "web:1"], 0), image("c", &["cache:2"], 0)];
        let source = &images[0];
        assert_eq!(retag_plan(&images, source, "app:2").unwrap(), RetagPlan { reference: "app:2".into(), takes_from: None });
        assert_eq!(retag_plan(&images, source, "team/app").unwrap().reference, "team/app:latest");
        assert!(retag_plan(&images, source, "app:1").unwrap_err().contains("already tagged"));
        assert!(retag_plan(&images, source, "App:1").is_err());
        assert!(retag_plan(&images, source, "").is_err());
        assert_eq!(retag_plan(&images, source, "nginx:1.27").unwrap().takes_from.as_deref(), Some("b (web:1)"));
        assert_eq!(retag_plan(&images, source, "cache:2").unwrap().takes_from.as_deref(), Some("c"));
    }

    #[test]
    fn a_menu_opens_below_its_button_unless_the_window_ends_first() {
        assert_eq!(menu_position(100.0, 130.0, 900.0, 1000.0, 800.0, 220.0), "right:100px;top:136px");
        assert_eq!(menu_position(700.0, 730.0, 900.0, 1000.0, 800.0, 220.0), "right:100px;bottom:106px");
        assert_eq!(menu_position(60.0, 90.0, 900.0, 1000.0, 300.0, 220.0), "right:100px;top:96px", "no room either way: stay below");
    }

    #[test]
    fn the_pull_dialog_reports_on_its_own_pull_only() {
        let dialog = PullDialog { job: Some("j1".into()), ..Default::default() };
        let other = ImageJob { id: "j2".into(), ..job(ImageJobKind::Pull, ImageJobState::Running) };
        assert!(dialog_follows(&Some(dialog.clone()), &job(ImageJobKind::Pull, ImageJobState::Running)));
        assert!(!dialog_follows(&Some(dialog), &other));
        let starting = PullDialog { initial: "nginx:latest".into(), starting: true, ..Default::default() };
        assert!(dialog_follows(&Some(starting.clone()), &other), "the pull it is starting has no ID yet");
        assert!(!dialog_follows(&Some(starting.clone()), &ImageJob { subject: "redis:7".into(), ..other.clone() }));
        assert!(!dialog_follows(&Some(starting), &job(ImageJobKind::Save, ImageJobState::Running)));
        assert!(!dialog_follows(&None, &other));
    }

    #[test]
    fn pin_notices_name_what_changed() {
        assert_eq!(pin_notice(&["app:1".into()], true), "Pinned app:1. The app's prune leaves it alone.");
        assert_eq!(pin_notice(&["a".into(), "b".into(), "c".into()], false), "Unpinned a, b and 1 more. A prune can remove them again.");
    }
}
