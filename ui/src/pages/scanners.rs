//! Syft, Trivy and Grype on demand: what each tool is, where it comes from, and the download of the pinned release
//! the first time it is needed.

use crate::api;
use crate::components::Icon;
use crate::fmt;
use crate::store::{Page, ScanJob, Store, ToastKind};
use cd_models::*;
use leptos::prelude::*;

pub fn title(name: &str) -> &'static str {
    match name {
        "combined" => "Combined",
        "syft" => "Syft",
        "trivy" => "Trivy",
        "grype" => "Grype",
        "helm" => "Helm",
        _ => "Tool",
    }
}

pub fn fix_label(status: FixStatus) -> &'static str {
    match status {
        FixStatus::Distribution => "Distribution",
        FixStatus::Upstream => "Upstream",
        FixStatus::Unspecified => "Unspecified",
        FixStatus::Deferred => "Deferred",
        FixStatus::WontFix => "Won't fix",
        FixStatus::Unknown => "No known fix",
    }
}

/// The first meaningful line of `--version`: `Version: 0.77.0` or `syft 1.58.0` become `0.77.0` and `1.58.0`.
pub fn short_version(text: &str) -> String {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("Application")).unwrap_or_default();
    let line = line.strip_prefix("Version:").unwrap_or(line).trim();
    line.split_whitespace().last().unwrap_or(line).trim_start_matches('v').to_string()
}

pub fn status_line(s: &LocalToolStatus) -> String {
    let name = title(&s.name);
    match (s.installed, s.managed) {
        (true, true) if !s.managed_version.is_empty() => format!("{} installed · {} available", s.managed_version, s.pinned),
        (true, true) => format!("{} · installed by Container Desktop", s.pinned),
        (true, false) => format!("{} · from PATH", short_version(&s.version)),
        (false, _) if !s.pinned.is_empty() => format!("Downloads {name} {} on first use", s.pinned),
        _ => "Not installed".into(),
    }
}

/// Makes sure the tool can run: a copy on PATH or one installed earlier is used as it is, otherwise the pinned
/// release is downloaded.
pub async fn ensure(name: &str) -> Result<LocalToolStatus, String> {
    let status = api::local_tool_status(name).await?;
    if status.installed {
        return Ok(status);
    }
    if status.pinned.is_empty() {
        return Err(format!("{} is not installed. Install it and make sure it is on PATH.", title(name)));
    }
    api::tool_install(name).await
}

/// The download of `name`, while one runs.
pub fn install_progress(store: Store, name: String) -> impl IntoView {
    move || {
        store.tool_installs.with(|m| m.get(&name).cloned()).map(|p| {
            let extracting = p.phase != "download";
            let pct = if p.total > 0 { (p.received as f64 / p.total as f64 * 100.0).min(100.0) } else { 0.0 };
            let text = if extracting {
                format!("Verifying and unpacking {} {}…", title(&p.name), p.version)
            } else {
                format!("Downloading {} {}", title(&p.name), p.version)
            };
            let sub = if extracting || p.total == 0 { String::new() } else { format!("{} of {}", fmt::bytes_si(p.received as f64), fmt::bytes_si(p.total as f64)) };
            view! {
                <div class="tool-progress">
                    <div class="row-between"><span class="pull-title">{text}</span><span class="pull-sub">{sub}</span></div>
                    <div class=if extracting || p.total == 0 { "bar wait" } else { "bar" }><i style=format!("width:{pct:.1}%")></i></div>
                </div>
            }
        })
    }
}

/// A row of Diagnostics: the tool's state with install, update and remove.
#[component]
pub fn ToolRow(status: LocalToolStatus, on_change: Callback<LocalToolStatus>) -> impl IntoView {
    let store = expect_context::<Store>();
    let busy = RwSignal::new(false);
    let name = status.name.clone();
    let run = move |remove: bool| {
        let name = name.clone();
        busy.set(true);
        leptos::task::spawn_local(async move {
            let result = if remove { api::tool_remove(&name).await } else { api::tool_install(&name).await };
            match result {
                Ok(status) => {
                    store.toast(crate::store::ToastKind::Ok, if remove { format!("{} removed", title(&name)) } else { format!("{} {} is ready", title(&name), status.pinned) });
                    on_change.run(status);
                }
                Err(e) => store.toast(crate::store::ToastKind::Bad, e),
            }
            busy.set(false);
        });
    };
    let run_remove = run.clone();
    let can_install = !status.pinned.is_empty();
    let action = match (status.installed, status.managed) {
        _ if !can_install => None,
        (true, true) if !status.managed_version.is_empty() => Some(format!("Update to {}", status.pinned)),
        (true, true) => None,
        (true, false) => Some(format!("Install {}", status.pinned)),
        (false, _) => Some(format!("Install {}", status.pinned)),
    };
    let help = status.install_help.clone();
    view! {
        <div class="diagnostic-tool">
            <span class="names">
                <strong>{title(&status.name)}{status.managed.then(|| view! { <span class="badge accent" style="margin-left:8px">"managed"</span> })}</strong>
                <span>{status_line(&status)}</span>
                {install_progress(store, status.name.clone())}
            </span>
            <span class="tool-actions">
                {action.map(|label| view! {
                    <button class="btn sm" disabled=move || busy.get() on:click=move |_| run(false)><Icon name="download" size=13/>{label}</button>
                })}
                {status.managed.then(|| view! {
                    <button class="btn sm ghost" disabled=move || busy.get() title="Remove the copy Container Desktop installed" on:click=move |_| run_remove(true)><Icon name="trash" size=13/></button>
                })}
                {(!status.installed && !can_install).then(|| view! { <a class="btn sm" href=help target="_blank" rel="noreferrer">"Install guide"</a> })}
            </span>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_read_from_each_tools_banner() {
        assert_eq!(short_version("Version: 0.77.0\nVulnerability DB:\n  Version: 2"), "0.77.0");
        assert_eq!(short_version("syft 1.58.0"), "1.58.0");
        assert_eq!(short_version("Application:  grype\nVersion: 0.124.0"), "0.124.0");
        assert_eq!(short_version("v3.17.1+g980d8ac"), "3.17.1+g980d8ac");
    }
}

// ---------------------------------------------------------------- scans of images

/// CSS class of a severity rank (`sev-crit` … `sev-other`); it sets `--sev` to the severity's colour.
pub fn sev_class(rank: u8) -> &'static str {
    ["sev-crit", "sev-high", "sev-med", "sev-low", "sev-other"][rank.min(4) as usize]
}

/// Where to read about an advisory: NVD for CVEs, GitHub for GHSAs, the Go database for GO- IDs.
pub fn advisory_url(id: &str) -> Option<String> {
    let id = id.trim();
    if id.starts_with("CVE-") {
        Some(format!("https://nvd.nist.gov/vuln/detail/{id}"))
    } else if id.starts_with("GHSA-") {
        Some(format!("https://github.com/advisories/{id}"))
    } else if id.starts_with("GO-") {
        Some(format!("https://pkg.go.dev/vuln/{id}"))
    } else {
        None
    }
}

/// "2 critical, 5 high, 1 medium": the non-zero counts, worst first.
pub fn counts_text(counts: SeverityCounts) -> String {
    let parts: Vec<String> = counts.as_array().iter().enumerate().filter(|(_, n)| **n > 0).map(|(i, n)| format!("{n} {}", SEVERITIES[i].to_lowercase())).collect();
    if parts.is_empty() { "no known vulnerabilities".to_string() } else { parts.join(", ") }
}

/// "Scanned with Trivy 3h ago and Grype 2d ago".
pub fn scanned_line(s: &ImageSecurity) -> String {
    let scans: Vec<String> = s.scans.iter().map(|sc| format!("{} {}", title(&sc.scanner), fmt::ago_unix(sc.generated.parse().unwrap_or_default()))).collect();
    format!("Scanned with {}", scans.join(" and "))
}

/// A coloured key per severity found: "2 critical", "5 high", …
pub fn severity_legend(counts: SeverityCounts) -> impl IntoView {
    counts
        .as_array()
        .into_iter()
        .enumerate()
        .filter(|(_, n)| *n > 0)
        .map(|(i, n)| view! { <span class=format!("sev-key {}", sev_class(i as u8))><i></i>{format!("{n} {}", SEVERITIES[i].to_lowercase())}</span> })
        .collect_view()
}

/// The severity mix as one bar whose parts are in proportion.
pub fn severity_bar(counts: SeverityCounts) -> impl IntoView {
    view! {
        <div class="sev-bar">
            {counts.as_array().into_iter().enumerate().filter(|(_, n)| *n > 0).map(|(i, n)| view! {
                <i class=sev_class(i as u8) style=format!("flex-grow:{n}") title=format!("{n} {}", SEVERITIES[i].to_lowercase())></i>
            }).collect_view()}
        </div>
    }
}

/// Small pills with the count of each severity found, worst first, for the `ranks` worst severities (5 for all).
pub fn severity_pills(counts: SeverityCounts, ranks: usize) -> impl IntoView {
    const SHORT: [&str; 5] = ["C", "H", "M", "L", "N"];
    counts
        .as_array()
        .into_iter()
        .enumerate()
        .take(ranks)
        .filter(|(_, n)| *n > 0)
        .map(|(i, n)| view! { <span class=format!("sev-pill {}", sev_class(i as u8)) title=format!("{n} {}", SEVERITIES[i].to_lowercase())>{n}<small>{SHORT[i]}</small></span> })
        .collect_view()
}

/// The order of a full scan: the package list first, then the two vulnerability scanners.
pub const SCANNERS: [&str; 3] = ["syft", "trivy", "grype"];

fn set_phase(store: Store, image_id: &str, tool: &str, phase: String, queued: bool) {
    store.scan_jobs.update(|jobs| {
        if let Some(job) = jobs.iter_mut().find(|j| j.image_id == image_id && j.tool == tool) {
            job.phase = phase;
            job.queued = queued;
        }
    });
}

/// Registers a run of `tool` for the image, unless one is registered already. Returns whether it did.
fn claim(store: Store, image_id: &str, tool: &'static str) -> bool {
    let free = store.scan_jobs.with_untracked(|jobs| !jobs.iter().any(|j| j.image_id == image_id && j.tool == tool));
    if free {
        store.scan_jobs.update(|jobs| jobs.push(ScanJob { image_id: image_id.to_string(), tool, phase: format!("Getting {} ready…", title(tool)), queued: false }));
    }
    free
}

fn release(store: Store, image_id: &str, tool: &str) {
    store.scan_jobs.update(|jobs| jobs.retain(|j| !(j.image_id == image_id && j.tool == tool)));
}

async fn reload(store: Store) {
    crate::data::load_security(store, store.page.get_untracked() == Page::Security).await;
}

async fn scan_steps(store: Store, image_id: &str, tool: &'static str) -> Result<String, String> {
    ensure(tool).await?;
    if tool == "syft" {
        set_phase(store, image_id, tool, "Cataloguing the packages in the image with Syft…".to_string(), false);
        let sbom = api::image_sbom_generate(image_id).await?;
        let message = format!("Syft found {} in {}", fmt::count(sbom.packages.len() as u64, "package"), sbom.image_name);
        store.image_reports.update(|m| {
            if let Some(r) = m.get_mut(image_id) {
                r.sbom = Some(sbom);
            }
        });
        Ok(message)
    } else {
        set_phase(store, image_id, tool, format!("Scanning with {}. The first scan also downloads its vulnerability database, which can take a minute.", title(tool)), false);
        let report = api::image_scan(tool, image_id).await?;
        let counts = report.finding_counts();
        let message = format!("{} scanned {}: {}", title(tool), report.image_name, counts_text(counts));
        store.image_reports.update(|m| {
            if let Some(r) = m.get_mut(image_id) {
                r.put_scan(report);
            }
        });
        Ok(message)
    }
}

/// Runs Syft (an SBOM), Trivy or Grype (a vulnerability scan) for an image. The desktop app keeps the result, so it
/// shows in the image list, the image drawer and the Security page. Returns a line that sums the result up.
pub async fn run_scan(store: Store, image_id: String, tool: &'static str) -> Result<String, String> {
    if !claim(store, &image_id, tool) {
        return Err(format!("{} is already running for this image.", title(tool)));
    }
    let result = scan_steps(store, &image_id, tool).await;
    release(store, &image_id, tool);
    reload(store).await;
    result
}

/// Gets every tool ready at once, so the scanners that are missing download side by side.
async fn ensure_all(store: Store, image_id: &str, tools: &[&'static str]) -> Vec<(&'static str, Result<(), String>)> {
    use std::{cell::RefCell, rc::Rc};
    let results = Rc::new(RefCell::new(Vec::new()));
    let promises = js_sys::Array::new();
    for &tool in tools {
        let results = results.clone();
        let image_id = image_id.to_string();
        let others = tools.len() > 1;
        promises.push(&wasm_bindgen_futures::future_to_promise(async move {
            let ready = ensure(tool).await.map(|_| ());
            if ready.is_ok() && others {
                set_phase(store, &image_id, tool, "Ready, waits for the other scanners".to_string(), true);
            }
            results.borrow_mut().push((tool, ready));
            Ok(wasm_bindgen::JsValue::UNDEFINED)
        }));
    }
    let _ = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::all(&promises)).await;
    results.take()
}

fn failure(tool: &str, message: String) -> String {
    if message.contains(title(tool)) { message } else { format!("{}: {message}", title(tool)) }
}

/// Syft, Trivy and Grype for one image. The scanners that are missing download side by side; the scans then run one
/// after another, so only one of them reads the image at a time. A scanner that already runs for the image is left
/// to finish on its own.
pub fn start_full_scan(store: Store, image_id: String) {
    let tools: Vec<&'static str> = SCANNERS.into_iter().filter(|&tool| claim(store, &image_id, tool)).collect();
    if tools.is_empty() {
        store.toast(ToastKind::Info, "Syft, Trivy and Grype are already running for this image.");
        return;
    }
    leptos::task::spawn_local(async move {
        let ready = ensure_all(store, &image_id, &tools).await;
        let mut failed = Vec::new();
        let mut order = Vec::new();
        for &tool in &tools {
            match ready.iter().find(|(t, _)| *t == tool).map(|(_, r)| r.clone()) {
                Some(Err(message)) => {
                    release(store, &image_id, tool);
                    failed.push(failure(tool, message));
                }
                _ => order.push(tool),
            }
        }
        for pair in order.windows(2) {
            set_phase(store, &image_id, pair[1], format!("Runs after {}", title(pair[0])), true);
        }
        for &tool in &order {
            set_phase(store, &image_id, tool, format!("Starting {}…", title(tool)), false);
            if let Err(message) = scan_steps(store, &image_id, tool).await {
                failed.push(failure(tool, message));
            }
            release(store, &image_id, tool);
            reload(store).await;
        }
        let ran: Vec<&str> = order.iter().map(|t| title(t)).collect();
        if !ran.is_empty() && failed.len() < tools.len() {
            let summary = store.image_security.with_untracked(|m| m.get(&image_id).cloned());
            let name = summary.as_ref().map(|s| s.image_name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| "the image".to_string());
            let mut parts = Vec::new();
            if let Some(n) = summary.as_ref().and_then(|s| s.packages) {
                parts.push(fmt::count(n as u64, "package"));
            }
            if summary.as_ref().is_some_and(ImageSecurity::scanned) {
                parts.push(counts_text(summary.as_ref().map(|s| s.combined).unwrap_or_default()));
            }
            store.toast(ToastKind::Ok, format!("Scanned {name} with {}: {}", ran.join(", "), parts.join(" · ")));
        }
        if !failed.is_empty() {
            store.toast(ToastKind::Bad, failed.join(" · "));
        }
    });
}

/// Runs every scanner for the image, and spins while any of them runs.
pub fn full_scan_button(store: Store, image_id: String) -> impl IntoView {
    let key = image_id.clone();
    let running = Signal::derive(move || store.scanning(&key, ""));
    view! {
        <button
            class=move || if running.get() { "btn sm spinning" } else { "btn sm" }
            disabled=move || running.get()
            title=move || if running.get() { "Scanning…".to_string() } else { "Run Syft, Trivy and Grype. Scanners that are missing are downloaded first.".to_string() }
            on:click=move |_| start_full_scan(store, image_id.clone())
        >
            {move || view! { <Icon name=if running.get() { "refresh" } else { "shield" } size=14/> }}
            {move || if running.get() { "Scanning…" } else { "Scan" }}
        </button>
    }
}

/// [`run_scan`] in the background, with a toast when it is done.
pub fn start_scan(store: Store, image_id: String, tool: &'static str) {
    leptos::task::spawn_local(async move {
        match run_scan(store, image_id, tool).await {
            Ok(message) => store.toast(ToastKind::Ok, message),
            Err(message) => store.toast(ToastKind::Bad, message),
        }
    });
}

/// A button that runs `tool` for the image, and spins while it runs.
pub fn scan_button(store: Store, image_id: String, tool: &'static str, label: &'static str, primary: bool) -> impl IntoView {
    render_scan_button(store, image_id, tool, label, primary, Some(status_hint(tool)))
}

pub fn coverage_scan_button(store: Store, image_id: String, tool: &'static str) -> impl IntoView {
    render_scan_button(store, image_id, tool, "Scan", false, None)
}

fn render_scan_button(store: Store, image_id: String, tool: &'static str, label: &'static str, primary: bool, hint: Option<String>) -> impl IntoView {
    let key = image_id.clone();
    let running = Signal::derive(move || store.scanning(&key, tool));
    let icon = if tool == "syft" { "list" } else { "shield" };
    view! {
        <button
            class=move || if running.get() { "btn sm spinning" } else if primary { "btn sm primary" } else { "btn sm" }
            disabled=move || running.get()
            title=move || hint.as_ref().map(|text| if running.get() { format!("{} is running", title(tool)) } else { text.clone() })
            on:click=move |_| start_scan(store, image_id.clone(), tool)
        >
            {move || view! { <Icon name=if running.get() { "refresh" } else { icon } size=14/> }}
            {move || if running.get() { format!("{}…", title(tool)) } else { label.to_string() }}
        </button>
    }
}

fn status_hint(tool: &str) -> String {
    match tool {
        "syft" => "Syft lists every OS and language package in the image (an SBOM)".to_string(),
        "trivy" => "Trivy matches the packages against its vulnerability database".to_string(),
        _ => "Grype matches the packages against the Anchore vulnerability database".to_string(),
    }
}

/// What runs for an image now: the phase of each scan, and the download of a scanner.
pub fn scan_activity(store: Store, image_id: String) -> impl IntoView {
    move || {
        let jobs: Vec<ScanJob> = store.scan_jobs.with(|jobs| jobs.iter().filter(|j| j.image_id == image_id).cloned().collect());
        (!jobs.is_empty()).then(|| {
            view! {
                <div class="scan-activity">
                    {jobs.into_iter().map(|job| {
                        let tool = job.tool;
                        let phase = job.phase.clone();
                        if job.queued {
                            return view! {
                                <div class="scan-job queued"><Icon name="clock" size=13/><span>{format!("{} · {}", title(tool), phase)}</span></div>
                            }
                            .into_any();
                        }
                        view! {
                            <div class="scan-job">
                                {move || (!store.tool_installs.with(|m| m.contains_key(tool))).then(|| view! {
                                    <div class="tool-progress">
                                        <span class="pull-title">{phase.clone()}</span>
                                        <div class="bar wait"><i></i></div>
                                    </div>
                                })}
                                {install_progress(store, tool.to_string())}
                            </div>
                        }
                        .into_any()
                    }).collect_view()}
                </div>
            }
        })
    }
}

/// The Security column of the image list: the worst findings, or why there are none.
pub fn security_cell(store: Store, image_id: String) -> impl IntoView {
    let (key, tip_key, open_id) = (image_id.clone(), image_id.clone(), image_id);
    let tip = move || {
        if store.scanning(&tip_key, "") {
            return "A scan is running".to_string();
        }
        store.image_security.with(|m| match m.get(&tip_key) {
            Some(s) if s.scanned() => format!("{} · {}", counts_text(s.combined), scanned_line(s)),
            _ => "Not scanned yet · open to scan with Trivy or Grype".to_string(),
        })
    };
    view! {
        <button class="sec-cell" title=tip on:click=move |ev| {
            ev.stop_propagation();
            store.open_image(open_id.clone(), Some("vulnerabilities"));
        }>
            {move || {
                if store.scanning(&key, "trivy") || store.scanning(&key, "grype") {
                    return view! { <span class="sec-state scanning"><span class="spin-dot"></span>"Scanning…"</span> }.into_any();
                }
                match store.image_security.with(|m| m.get(&key).cloned()) {
                    Some(s) if s.scanned() && s.combined.total() == 0 => view! { <span class="sec-state clean"><Icon name="check-circle" size=13/>"No known issues"</span> }.into_any(),
                    Some(s) if s.scanned() => {
                        let ranks = if s.combined.total() == s.combined.other { 5 } else { 4 };
                        view! { <span class="sec-pills">{severity_pills(s.combined, ranks)}</span> }.into_any()
                    }
                    _ => view! { <span class="sec-state none">"Not scanned"</span> }.into_any(),
                }
            }}
        </button>
    }
}