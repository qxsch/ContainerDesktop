//! Demo backend for the local image operations: pulls with progress (and the failures a registry gives), saving to and
//! loading from TAR archives, retagging, and pins that the prune honours. It plays the same jobs and events as the
//! real backend, so the window behaves the same without an engine.

use crate::demo::{arg_str, emit, ok, rnd, with, DemoEngine};
use crate::demo_create::sleep;
use cd_models::*;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashSet;

#[derive(Default)]
struct State {
    jobs: Vec<ImageJob>,
    cancelled: HashSet<String>,
    next: u64,
    loads: u32,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

/// A stable 64-digit hex string for a name, so pulling the same name again gives the same image.
pub(crate) fn hex_of(seed: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut out = String::new();
    for round in 0u64..8 {
        for b in seed.bytes().chain(round.to_le_bytes()) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        out.push_str(&format!("{h:016x}"));
    }
    out.chars().take(64).collect()
}

/// Drops the pin of an image that was removed.
pub(crate) fn forget(id: &str) {
    let id = normalize_image_id(id);
    with(|d| d.image_pins.retain(|p| normalize_image_id(&p.id) != id));
}

pub fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "image_jobs" => ok(state(|s| s.jobs.clone())),
        "image_job_cancel" => {
            let id = arg_str(args, "id");
            state(|s| {
                if s.jobs.iter().any(|j| j.id == id && j.running()) {
                    s.cancelled.insert(id);
                }
            });
            ok(())
        }
        "image_job_dismiss" => {
            let id = arg_str(args, "id");
            ok(state(|s| {
                let before = s.jobs.len();
                s.jobs.retain(|j| j.id != id || j.running());
                s.jobs.len() != before
            }))
        }
        "image_pull" => pull(&arg_str(args, "reference")),
        "image_save" => save(args),
        "image_load" => load(),
        "image_retag" => retag(args),
        "image_pins" => {
            let present: HashSet<String> = with(|d| d.images.iter().map(|i| normalize_image_id(&i.id)).collect());
            with(|d| d.image_pins.retain(|p| present.contains(&normalize_image_id(&p.id))));
            ok(with(|d| d.image_pins.clone()))
        }
        "image_pin" => pin(args),
        _ => Err(format!("demo: unknown command {cmd}")),
    }
}

// ---------- Jobs ----------

fn begin(kind: ImageJobKind, subject: &str, path: &str, status: &str) -> ImageJob {
    let context = DemoEngine::current().context();
    let job = state(|s| {
        s.next += 1;
        let prefix = match kind {
            ImageJobKind::Pull => "pull",
            ImageJobKind::Save => "save",
            ImageJobKind::Load => "load",
        };
        let job = ImageJob {
            id: format!("{prefix}-{}-{}", now(), s.next),
            context: context.name, endpoint: context.endpoint, kind,
            subject: subject.into(), path: path.into(), status: status.into(), started: now(), ..Default::default()
        };
        s.jobs.push(job.clone());
        job
    });
    emit(events::IMAGE_JOB, &job);
    job
}

/// Changes a job that is still running and tells the window.
fn update(id: &str, change: impl FnOnce(&mut ImageJob)) {
    let snapshot = state(|s| {
        let job = s.jobs.iter_mut().find(|j| j.id == id)?;
        if job.running() {
            change(job);
        }
        Some(job.clone())
    });
    if let Some(job) = snapshot {
        emit(events::IMAGE_JOB, &job);
    }
}

fn finish(id: &str, outcome: ImageJobState, error: &str, detail: &str) {
    update(id, |job| {
        job.finished = now();
        job.state = outcome;
        match outcome {
            ImageJobState::Done => {
                job.status = if job.status == "Up to date" { job.status.clone() } else { "Done".into() };
                if job.total == 0 {
                    job.total = job.current;
                }
                job.current = job.total;
                job.layers_done = job.layers;
                job.detail = detail.into();
            }
            ImageJobState::Failed => {
                job.status = "Failed".into();
                job.error = error.into();
            }
            _ => job.status = "Cancelled".into(),
        }
    });
    emit(events::CHANGED, &());
}

fn cancelled(id: &str) -> bool {
    state(|s| s.cancelled.remove(id))
}

// ---------- Pull ----------

fn pull(reference: &str) -> Result<String, String> {
    let reference = parse_reference(reference)?.reference();
    let engine = DemoEngine::current();
    let endpoint = engine.context().endpoint;
    if let Some(running) = state(|s| s.jobs.iter().find(|j| j.kind == ImageJobKind::Pull && j.running() && j.endpoint == endpoint && j.subject == reference).cloned()) {
        return ok(running);
    }
    let job = begin(ImageJobKind::Pull, &reference, "", "Starting");
    let id = job.id.clone();
    leptos::task::spawn_local(async move { run_pull(engine, id, reference).await });
    ok(job)
}

pub(crate) fn check_pull(repository: &str, tag: &str) -> Result<(), String> {
    if let Some((host, path)) = repository.split_once('/') {
        if host.starts_with("private.") && !crate::demo_registry::logged_in(host) {
            return Err(format!("Head \"https://{host}/v2/{path}/manifests/{tag}\": unauthorized: authentication required"));
        }
    }
    if repository.contains("no-such") || repository.contains("nonexistent") {
        return Err(format!("pull access denied for {repository}, repository does not exist or may require 'docker login'"));
    }
    if tag.contains("missing") {
        return Err(format!("manifest for {repository}:{tag} not found: manifest unknown"));
    }
    Ok(())
}

async fn run_pull(engine: DemoEngine, id: String, reference: String) {
    let (repository, tag) = split_image(&reference);
    let access = check_pull(&repository, &tag);
    sleep(450).await;
    if cancelled(&id) {
        return finish(&id, ImageJobState::Cancelled, "", "");
    }
    if let Err(why) = access {
        return finish(&id, ImageJobState::Failed, &why, "");
    }
    let wanted = canonical_image(&reference);
    // A tag whose registry has a newer build is downloaded again, even though the engine has the name.
    let newer = crate::demo_updates::pull_brings_update(&reference);
    let local = engine.with(|d| d.images.iter().find(|i| i.repo_tags.iter().any(|t| canonical_image(t) == wanted)).map(|i| i.id.clone()));
    if let Some(image_id) = local.filter(|_| !newer) {
        update(&id, |job| job.status = "Up to date".into());
        sleep(700).await;
        return finish(&id, ImageJobState::Done, "", &image_id);
    }

    let total = 24_000_000 + (rnd() * 90_000_000.0) as u64;
    let layers = 5 + (rnd() * 4.0) as u32;
    let steps = 26u32;
    for step in 1..=steps {
        let share = f64::from(step) / f64::from(steps);
        update(&id, |job| {
            job.total = total;
            job.layers = layers;
            if share <= 0.7 {
                job.status = "Downloading".into();
                job.current = (total as f64 * share / 0.7) as u64;
                job.layers_done = (f64::from(layers) * share * 0.3) as u32;
            } else {
                let unpacked = (share - 0.7) / 0.3;
                job.status = if unpacked < 0.9 { "Extracting" } else { "Finishing" }.into();
                job.current = total;
                job.layers_done = (f64::from(layers) * (0.3 + 0.7 * unpacked)) as u32;
            }
        });
        sleep(140).await;
        if cancelled(&id) {
            return finish(&id, ImageJobState::Cancelled, "", "");
        }
    }
    if newer {
        let image_id = format!("sha256:{}", hex_of(&format!("{wanted}@{}", now())));
        let size = total + (rnd() * 40_000_000.0) as u64;
        let moved = engine.with(|d| {
            let (previous, name) = d.images.iter_mut().find_map(|i| {
                let at = i.repo_tags.iter().position(|t| canonical_image(t) == wanted)?;
                let name = i.repo_tags.remove(at);
                i.dangling = i.repo_tags.is_empty();
                Some((i.id.clone(), name))
            })?;
            d.images.insert(0, ImageSummary { id: image_id.clone(), repo_tags: vec![name.clone()], size, created: now() - 3600 * 20, in_use: 0, dangling: false });
            Some((previous, name))
        });
        if let Some((previous, name)) = moved {
            crate::demo_updates::pulled(engine, &name, &previous, &image_id);
        }
        return finish(&id, ImageJobState::Done, "", &image_id);
    }
    let image_id = format!("sha256:{}", hex_of(&wanted));
    engine.with(|d| {
        if !d.images.iter().any(|i| i.id == image_id) {
            let name = if reference.contains('@') { reference } else { format!("{repository}:{tag}") };
            d.images.insert(0, ImageSummary { id: image_id.clone(), repo_tags: vec![name], size: total + (rnd() * 40_000_000.0) as u64, created: now() - 86_400 * 3, in_use: 0, dangling: false });
        }
    });
    finish(&id, ImageJobState::Done, "", &image_id);
}

// ---------- Save and load ----------

/// A file in the demo's Downloads folder.
fn download(name: &str) -> String {
    crate::demo_extra::on_mac("C:\\Users\\demo\\Downloads\\", "/Users/demo/Downloads/") + name
}

fn save(args: &Value) -> Result<String, String> {
    let wanted: Vec<String> = args.get("images").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|v| v.as_str().map(normalize_image_id)).collect()).unwrap_or_default();
    if wanted.is_empty() {
        return Err("Choose the images to save.".into());
    }
    let chosen: Vec<ImageSummary> = with(|d| wanted.iter().filter_map(|id| d.images.iter().find(|i| normalize_image_id(&i.id) == *id).cloned()).collect());
    if chosen.len() != wanted.len() {
        return Err("An image to save is no longer there.".into());
    }
    let labels: Vec<String> = chosen.iter().map(|i| i.repo_tags.first().cloned().unwrap_or_else(|| i.id.clone())).collect();
    let name = archive_name(&labels);
    let path = download(&name);
    let total: u64 = chosen.iter().map(|i| i.size).sum();
    let job = begin(ImageJobKind::Save, &name, &path, "Writing");
    let (id, done_path) = (job.id.clone(), path);
    leptos::task::spawn_local(async move {
        let steps = 22u32;
        for step in 1..steps {
            sleep(130).await;
            if cancelled(&id) {
                return finish(&id, ImageJobState::Cancelled, "", "");
            }
            update(&id, |job| job.current = (total as f64 * f64::from(step) / f64::from(steps)) as u64);
        }
        finish(&id, ImageJobState::Done, "", &done_path);
    });
    ok(Some(job))
}

/// Stands in for the native file dialog: it always "picks" a demo archive. Every second one is cut short, to show how
/// a failed load is reported.
fn load() -> Result<String, String> {
    let engine = DemoEngine::current();
    let n = state(|s| {
        s.loads += 1;
        s.loads
    });
    let truncated = n % 2 == 0;
    let name = if truncated { "backup-2024-truncated.tar" } else { "demo-images.tar" };
    let job = begin(ImageJobKind::Load, name, &download(name), "Sending");
    let id = job.id.clone();
    leptos::task::spawn_local(async move {
        let total = 96_000_000u64;
        let steps = 20u32;
        for step in 1..=steps {
            sleep(120).await;
            if cancelled(&id) {
                return finish(&id, ImageJobState::Cancelled, "", "");
            }
            let share = f64::from(step) / f64::from(steps);
            // The truncated archive ends at 60 percent.
            if truncated && share > 0.6 {
                return finish(&id, ImageJobState::Failed, "unexpected EOF", "");
            }
            update(&id, |job| {
                job.total = total;
                job.current = (total as f64 * share) as u64;
                job.status = "Sending".into();
            });
        }
        update(&id, |job| job.status = "Importing".into());
        sleep(700).await;
        if cancelled(&id) {
            return finish(&id, ImageJobState::Cancelled, "", "");
        }
        let loaded = [("registry.example.com/acme/worker:1.0", 214u64), ("busybox:1.37", 4)];
        for (tag, mb) in loaded {
            let wanted = canonical_image(tag);
            engine.with(|d| {
                if !d.images.iter().any(|i| i.repo_tags.iter().any(|t| canonical_image(t) == wanted)) {
                    d.images.insert(0, ImageSummary { id: format!("sha256:{}", hex_of(&wanted)), repo_tags: vec![tag.to_string()], size: mb * 1_000_000, created: now() - 86_400 * 11, in_use: 0, dangling: false });
                }
            });
        }
        finish(&id, ImageJobState::Done, "", &loaded.map(|(tag, _)| tag).join("\n"));
    });
    ok(Some(job))
}

// ---------- Retag and pins ----------

fn retag(args: &Value) -> Result<String, String> {
    let id = normalize_image_id(&arg_str(args, "id"));
    let reference = tag_reference(&arg_str(args, "target"))?;
    let old = Some(arg_str(args, "remove_old")).filter(|o| !o.trim().is_empty());
    let wanted = canonical_image(&reference);
    let outcome = with(|d| {
        let at = d.images.iter().position(|i| normalize_image_id(&i.id) == id).ok_or_else(|| "No such image.".to_string())?;
        if d.images[at].repo_tags.iter().any(|t| canonical_image(t) == wanted) {
            return Err(format!("The image already has the tag {reference}."));
        }
        // A name belongs to one image: it moves here from the image that had it.
        for (i, other) in d.images.iter_mut().enumerate() {
            if i != at {
                other.repo_tags.retain(|t| canonical_image(t) != wanted);
                other.dangling = other.repo_tags.is_empty();
            }
        }
        let image = &mut d.images[at];
        image.repo_tags.push(reference.clone());
        image.dangling = false;
        let mut outcome = Retagged { tagged: reference.clone(), ..Default::default() };
        if let Some(old) = old {
            if let Some(pos) = image.repo_tags.iter().position(|t| *t == old) {
                image.repo_tags.remove(pos);
                outcome.removed = Some(old);
            } else {
                outcome.warning = format!("The tag was added. {old} is not a tag of this image, so it was left alone.");
            }
        }
        Ok(outcome)
    })?;
    emit(events::CHANGED, &());
    ok(outcome)
}

fn pin(args: &Value) -> Result<String, String> {
    let id = normalize_image_id(&arg_str(args, "id"));
    let pinned = args.get("pinned").and_then(|v| v.as_bool()).unwrap_or(true);
    if !pinned {
        forget(&id);
        return ok(with(|d| d.image_pins.clone()));
    }
    let image = with(|d| d.images.iter().find(|i| normalize_image_id(&i.id) == id).cloned()).ok_or_else(|| "No such image.".to_string())?;
    let label = image.repo_tags.first().cloned().unwrap_or_else(|| short_id(&image.id));
    with(|d| {
        if !d.image_pins.iter().any(|p| normalize_image_id(&p.id) == id) {
            d.image_pins.push(ImagePin { id: image.id.clone(), label, pinned: now() });
        }
        ok(d.image_pins.clone())
    })
}

/// The prune of the demo engine: what no container uses goes, except what is pinned.
pub fn prune(args: &Value) -> Result<String, String> {
    let all = args.get("all_unused").and_then(|v| v.as_bool()).unwrap_or(false);
    let pins = with(|d| d.image_pins.clone());
    // Both images of a rollback point stay for their week, like pinned ones.
    let rollback = crate::demo_updates::rollback_ids();
    let (reclaimed, deleted, kept) = with(|d| {
        let pinned = |i: &ImageSummary| {
            pins.iter().any(|p| normalize_image_id(&p.id) == normalize_image_id(&i.id)) || rollback.contains(&normalize_image_id(&i.id))
        };
        let eligible = |i: &ImageSummary| i.in_use == 0 && (all || i.dangling);
        let kept = d.images.iter().filter(|i| eligible(i) && pinned(i)).count() as u32;
        let sizes: Vec<u64> = d.images.iter().filter(|i| eligible(i) && !pinned(i)).map(|i| i.size).collect();
        d.images.retain(|i| !(eligible(i) && !pinned(i)));
        (sizes.iter().sum::<u64>(), sizes.len() as u32, kept)
    });
    emit(events::CHANGED, &());
    ok(ImagePrune { reclaimed, deleted, kept, estimated: !pins.is_empty(), failed: vec![] })
}
