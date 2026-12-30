//! GPU state shared by the overview, the container stats and the create dialog: what the engine offers, the newest
//! measurement and a short history for the charts. It lives outside the app store so that the store stays as it is.

use crate::api;
use crate::fmt;
use crate::store::HISTORY_LEN;
use cd_models::*;
use leptos::prelude::*;
use serde::Serialize;
use std::cell::OnceCell;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

/// Seconds between two measurements; the backend samples at this pace.
pub const SAMPLE_SECS: usize = 2;
const BEAT_EVERY: Duration = Duration::from_secs(10);

#[derive(Serialize)]
struct Force {
    force: bool,
}

#[derive(Serialize)]
struct Id<'a> {
    id: &'a str,
}

/// What the engine can do about GPUs. `force` runs a short test container, which finds a GPU the engine does not list.
pub async fn report(force: bool) -> Result<GpuReport, String> {
    api::call("gpu_report", &Force { force }).await
}

/// The GPUs an existing container was given.
pub async fn container_gpu(id: &str) -> Result<GpuRequest, String> {
    api::call("container_gpu", &Id { id }).await
}

async fn watch() -> Result<Option<GpuSnapshot>, String> {
    api::call("gpu_watch", &api::NoArgs {}).await
}

/// The measurements of the last few minutes, per GPU.
#[derive(Clone, Default, PartialEq)]
pub struct GpuHistory {
    per: HashMap<u32, VecDeque<GpuSample>>,
}

impl GpuHistory {
    pub fn push(&mut self, snapshot: &GpuSnapshot) {
        if snapshot.devices.is_empty() {
            return;
        }
        self.per.retain(|index, _| snapshot.devices.iter().any(|d| d.index == *index));
        for device in &snapshot.devices {
            let queue = self.per.entry(device.index).or_default();
            // Another GPU under the same index: the engine was switched.
            if queue.back().is_some_and(|last| last.uuid != device.uuid) {
                queue.clear();
            }
            queue.push_back(device.clone());
            while queue.len() > HISTORY_LEN {
                queue.pop_front();
            }
        }
    }

    pub fn util(&self, index: u32) -> Vec<f64> {
        self.per.get(&index).map(|q| q.iter().map(|s| s.util_percent.unwrap_or(0.0)).collect()).unwrap_or_default()
    }

    pub fn mem(&self, index: u32) -> Vec<f64> {
        self.per.get(&index).map(|q| q.iter().map(|s| s.mem_used as f64).collect()).unwrap_or_default()
    }

    /// Whether any sample of the GPU measured utilization (some drivers report none).
    pub fn has_util(&self, index: u32) -> bool {
        self.per.get(&index).is_some_and(|q| q.iter().any(|s| s.util_percent.is_some()))
    }
}

#[derive(Clone)]
struct Shared {
    report: ArcRwSignal<Option<Result<GpuReport, String>>>,
    checking: ArcRwSignal<bool>,
    endpoint: ArcRwSignal<String>,
    generation: ArcRwSignal<u64>,
    snapshot: ArcRwSignal<Option<GpuSnapshot>>,
    history: ArcRwSignal<GpuHistory>,
}

thread_local! {
    static SHARED: OnceCell<Shared> = const { OnceCell::new() };
}

fn shared() -> Shared {
    SHARED.with(|cell| {
        cell.get_or_init(|| {
            let shared = Shared {
                report: ArcRwSignal::new(None),
                checking: ArcRwSignal::new(false),
                endpoint: ArcRwSignal::new(String::new()),
                generation: ArcRwSignal::new(0),
                snapshot: ArcRwSignal::new(None),
                history: ArcRwSignal::new(GpuHistory::default()),
            };
            let target = shared.clone();
            api::listen::<GpuSnapshot>(events::GPU, move |snapshot| apply(&target, snapshot));
            shared
        })
        .clone()
    })
}

fn apply(shared: &Shared, snapshot: GpuSnapshot) {
    if shared.endpoint.with_untracked(|endpoint| endpoint.is_empty() || *endpoint != snapshot.endpoint) {
        return;
    }
    if shared.snapshot.with_untracked(|now| now.as_ref().is_some_and(|now| now.ts_ms >= snapshot.ts_ms)) {
        return;
    }
    shared.history.update(|h| h.push(&snapshot));
    shared.snapshot.set(Some(snapshot));
}

/// The GPU state, as signals of the calling component.
#[derive(Clone, Copy)]
pub struct Gpu {
    /// `None` while the engine has not answered yet.
    pub report: RwSignal<Option<Result<GpuReport, String>>>,
    pub checking: RwSignal<bool>,
    pub snapshot: RwSignal<Option<GpuSnapshot>>,
    pub history: RwSignal<GpuHistory>,
}

pub fn use_gpu() -> Gpu {
    let s = shared();
    Gpu { report: s.report.into(), checking: s.checking.into(), snapshot: s.snapshot.into(), history: s.history.into() }
}

impl Gpu {
    /// Whether there is a GPU to measure, the Mac's own included.
    pub fn measurable(&self) -> bool {
        self.report.with(|r| r.as_ref().and_then(|r| r.as_ref().ok()).is_some_and(GpuReport::measurable))
    }

    /// The report when the engine has a GPU ready.
    pub fn ready(&self) -> Option<GpuReport> {
        self.report.with(|r| r.as_ref().and_then(|r| r.as_ref().ok()).filter(|r| r.ready()).cloned())
    }
}

/// Asks the engine about GPUs again, with a test container when `force` is set.
pub fn check(force: bool) {
    let s = shared();
    if s.checking.get_untracked() || s.endpoint.with_untracked(String::is_empty) {
        return;
    }
    let generation = s.generation.get_untracked();
    s.checking.set(true);
    leptos::task::spawn_local(async move {
        let result = report(force).await;
        if s.generation.get_untracked() != generation {
            return;
        }
        s.report.set(Some(result));
        s.checking.set(false);
    });
}

/// Loads the report of the engine that is connected, and again when another engine is selected.
pub fn sync_engine(connected: bool, endpoint: &str) {
    let endpoint = if connected { endpoint } else { "" };
    let s = shared();
    if s.endpoint.with_untracked(|current| current == endpoint) {
        return;
    }
    s.generation.update(|n| *n += 1);
    s.endpoint.set(endpoint.to_string());
    s.checking.set(false);
    s.report.set(None);
    s.snapshot.set(None);
    s.history.set(GpuHistory::default());
    check(false);
}

/// Keeps the measurements coming while the calling component is shown and `active` holds.
pub fn watch_while(active: impl Fn() -> bool + Copy + 'static) {
    let s = shared();
    let beat = move || {
        if !active() {
            return;
        }
        let s = s.clone();
        leptos::task::spawn_local(async move {
            if let Ok(Some(snapshot)) = watch().await {
                apply(&s, snapshot);
            }
        });
    };
    let first = beat.clone();
    Effect::new(move |_| {
        if active() {
            first();
        }
    });
    if let Ok(handle) = set_interval_with_handle(beat, BEAT_EVERY) {
        on_cleanup(move || handle.clear());
    }
}

// ----- wording -----

pub fn util_text(sample: &GpuSample) -> String {
    sample.util_percent.map(fmt::percent).unwrap_or_else(|| "n/a".to_string())
}

pub fn mem_text(sample: &GpuSample) -> String {
    format!("{} of {}", fmt::bytes_iec(sample.mem_used as f64), fmt::bytes_iec(sample.mem_total as f64))
}

/// Temperature and power, when the driver reports them.
pub fn extras_text(sample: &GpuSample) -> String {
    let mut parts = Vec::new();
    if let Some(t) = sample.temp_c {
        parts.push(format!("{t:.0} °C"));
    }
    if let Some(p) = sample.power_w {
        parts.push(match sample.power_limit_w {
            Some(limit) => format!("{p:.0} of {limit:.0} W"),
            None => format!("{p:.0} W"),
        });
    }
    parts.join(" · ")
}

/// What a device measurement covers.
pub fn hardware_note(wsl: bool, host: bool) -> &'static str {
    if host {
        "This Mac's whole GPU, shared by all its apps. Linux containers cannot use it. Run AI models on the Mac itself, for example with Ollama, and call them from containers through host.docker.internal."
    } else if wsl {
        "Whole GPU, shared with Windows. It includes Windows apps and every container, so no number belongs to one container."
    } else {
        "Whole GPU. It includes every container and anything else on this machine that uses it, so no number belongs to one container."
    }
}

/// Why a container's GPU has these numbers, or none.
pub fn scope_text(scope: &GpuDeviceScope, wsl: bool) -> String {
    match scope.scope {
        GpuScope::Exclusive if wsl => "Only this container was given this GPU. The numbers are the whole GPU, so they also include Windows apps that use it.".to_string(),
        GpuScope::Exclusive => "Only this container was given this GPU. The numbers are the whole GPU, so they also include anything else on this machine that uses it.".to_string(),
        GpuScope::Shared => format!(
            "{} may also use this GPU. A GPU's numbers cannot be split between containers, so none are shown for this one. See the whole GPU on the Overview.",
            list_names(&scope.others)
        ),
    }
}

fn list_names(names: &[String]) -> String {
    match names {
        [] => "Another container".to_string(),
        [one] => one.clone(),
        [first, second] => format!("{first} and {second}"),
        [first, second, rest @ ..] => format!("{first}, {second} and {} more", rest.len()),
    }
}

pub fn unknown_text(count: u32, devices: usize) -> String {
    format!(
        "This container asked for {} of the engine's {devices} GPU{}. The engine chooses which, and that choice is not visible, so no GPU numbers are shown for it. See the whole GPU on the Overview.",
        if count == 1 { "1".to_string() } else { count.to_string() },
        if devices == 1 { "" } else { "s" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(index: u32, uuid: &str, util: Option<f64>, used: u64) -> GpuSample {
        GpuSample { index, uuid: uuid.into(), name: "GPU".into(), util_percent: util, mem_used: used, mem_total: 8 << 30, ..Default::default() }
    }

    fn snapshot(ts: i64, devices: Vec<GpuSample>) -> GpuSnapshot {
        GpuSnapshot { ts_ms: ts, devices, ..Default::default() }
    }

    #[test]
    fn history_keeps_the_newest_samples_of_each_gpu() {
        let mut history = GpuHistory::default();
        for i in 0..(HISTORY_LEN as i64 + 20) {
            history.push(&snapshot(i, vec![sample(0, "a", Some(i as f64 % 100.0), 1 << 20), sample(1, "b", None, 2 << 20)]));
        }
        assert_eq!(history.util(0).len(), HISTORY_LEN);
        assert_eq!(history.mem(1).len(), HISTORY_LEN);
        assert!(history.has_util(0) && !history.has_util(1), "a GPU without utilization is not charted as idle");
        assert_eq!(history.util(0).last().copied(), Some((HISTORY_LEN as f64 + 19.0) % 100.0));
    }

    #[test]
    fn a_failed_snapshot_and_a_changed_gpu_do_not_mix_histories() {
        let mut history = GpuHistory::default();
        history.push(&snapshot(1, vec![sample(0, "a", Some(10.0), 1)]));
        history.push(&GpuSnapshot { ts_ms: 2, error: "nvidia-smi failed".into(), ..Default::default() });
        assert_eq!(history.util(0), vec![10.0], "an error is no measurement");
        history.push(&snapshot(3, vec![sample(0, "other", Some(70.0), 1)]));
        assert_eq!(history.util(0), vec![70.0], "another GPU under the same index starts a new history");
        history.push(&snapshot(4, vec![sample(1, "x", Some(5.0), 1)]));
        assert!(history.util(0).is_empty(), "a GPU that is gone leaves no history");
    }

    #[test]
    fn extras_only_say_what_the_driver_reported() {
        let mut s = sample(0, "a", Some(1.0), 1);
        assert_eq!(extras_text(&s), "");
        s.temp_c = Some(51.4);
        s.power_w = Some(78.4);
        s.power_limit_w = Some(450.0);
        assert_eq!(extras_text(&s), "51 °C · 78 of 450 W");
        s.power_limit_w = None;
        assert_eq!(extras_text(&s), "51 °C · 78 W");
        s.util_percent = None;
        assert_eq!(util_text(&s), "n/a");
    }

    #[test]
    fn the_scope_of_a_container_gpu_is_spelled_out() {
        let exclusive = GpuDeviceScope { index: 0, scope: GpuScope::Exclusive, others: vec![] };
        assert!(scope_text(&exclusive, true).contains("Windows apps"));
        assert!(scope_text(&exclusive, false).contains("whole GPU"));
        let shared = GpuDeviceScope { index: 0, scope: GpuScope::Shared, others: vec!["web".into(), "api".into(), "db".into(), "cache".into()] };
        let text = scope_text(&shared, false);
        assert!(text.starts_with("web, api and 2 more may also use"), "{text}");
        assert!(unknown_text(1, 2).contains("1 of the engine's 2 GPUs"));
        assert!(hardware_note(true, false).contains("Windows"));
    }
}
