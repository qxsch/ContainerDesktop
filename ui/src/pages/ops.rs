//! Live views of Compose and build operations: a checklist of what Compose creates, starts or removes, the steps of a
//! build with their cache hits and timings, and the raw output behind both.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::collections::HashSet;
use std::time::Duration;

const RAW_LINES: usize = 3000;

/// The time, ticking while `running` says so.
pub fn clock(running: impl Fn() -> bool + 'static) -> RwSignal<f64> {
    let now = RwSignal::new(fmt::now_ms());
    if let Ok(handle) = set_interval_with_handle(
        move || {
            if running() {
                now.set(fmt::now_ms());
            }
        },
        Duration::from_millis(200),
    ) {
        on_cleanup(move || handle.clear());
    }
    now
}

pub fn state_dot(state: ResourceState) -> AnyView {
    match state {
        ResourceState::Working => view! { <span class="op-state working"></span> }.into_any(),
        ResourceState::Done => view! { <span class="op-state done"><Icon name="check" size=11/></span> }.into_any(),
        ResourceState::Failed => view! { <span class="op-state failed"><Icon name="x" size=11/></span> }.into_any(),
    }
}

fn kind_icon(kind: &str) -> &'static str {
    match kind {
        "Network" => "network",
        "Volume" => "database",
        "Container" => "box",
        "Secret" => "shield",
        _ => "layers",
    }
}

/// `deps 2/3` and `RUN npm ci` from `[deps 2/3] RUN npm ci`.
pub fn split_step(name: &str) -> (String, String) {
    match name.strip_prefix('[').and_then(|r| r.split_once(']')) {
        Some((position, rest)) => (position.trim().to_string(), rest.trim().to_string()),
        None => (String::new(), name.to_string()),
    }
}

/// How many instructions the build has, from the `n/N` positions of every stage.
pub fn total_instructions(progress: &BuildProgress) -> u32 {
    let mut stages: Vec<(String, u32)> = Vec::new();
    for step in progress.steps.iter().filter(|s| !s.internal()) {
        let (position, _) = split_step(&step.name);
        let (stage, fraction) = position.rsplit_once(' ').unwrap_or(("", position.as_str()));
        if let Some(total) = fraction.split_once('/').and_then(|(_, n)| n.parse::<u32>().ok()) {
            match stages.iter_mut().find(|(s, _)| s == stage) {
                Some(entry) => entry.1 = entry.1.max(total),
                None => stages.push((stage.to_string(), total)),
            }
        }
    }
    stages.iter().map(|(_, n)| n).sum::<u32>().max(progress.instructions())
}

/// The steps of a build, each with its cache hit or time, and its output on demand.
pub fn build_steps(progress: Signal<BuildProgress>, running: Signal<bool>) -> impl IntoView {
    let open: RwSignal<HashSet<u32>> = RwSignal::new(HashSet::new());
    // Failed steps start open, so closing one is remembered separately.
    let closed: RwSignal<HashSet<u32>> = RwSignal::new(HashSet::new());
    view! {
        <div class="op-steps">
            {move || {
                let progress = progress.get();
                let live = running.get();
                if progress.steps.is_empty() {
                    return view! { <div class="op-empty">{if live { "Starting the build…" } else { "No build steps were reported." }}</div> }.into_any();
                }
                progress.steps.into_iter().map(|step| {
                    let id = step.id;
                    let (position, text) = split_step(&step.name);
                    let internal = step.internal();
                    let has_output = !step.output.is_empty();
                    let state = step.state;
                    let shown = move || if state == StepState::Failed { !closed.with(|c| c.contains(&id)) } else { open.with(|o| o.contains(&id)) };
                    let tail: Vec<String> = step.output.iter().rev().take(4).rev().cloned().collect();
                    let output = step.output.iter().rev().take(400).rev().cloned().collect::<Vec<_>>().join("\n");
                    let class = format!(
                        "op-step {}{}{}",
                        match state { StepState::Running => "running", StepState::Done => "done", StepState::Cached => "cached", StepState::Failed => "failed" },
                        if internal { " internal" } else { "" },
                        if has_output { " expandable" } else { "" },
                    );
                    view! {
                        <div class=class>
                            <div class="op-step-row" on:click=move |_| if has_output {
                                let set = if state == StepState::Failed { closed } else { open };
                                set.update(|s| if !s.remove(&id) { s.insert(id); });
                            }>
                                {match state {
                                    StepState::Running => state_dot(ResourceState::Working),
                                    StepState::Done | StepState::Cached => state_dot(ResourceState::Done),
                                    StepState::Failed => state_dot(ResourceState::Failed),
                                }}
                                {(!position.is_empty()).then(|| view! { <span class="op-pos">{position.clone()}</span> })}
                                <span class="op-text" title=text.clone()>{text.clone()}</span>
                                <span class="op-meta">
                                    {match (state, step.seconds) {
                                        (StepState::Cached, _) => view! { <span class="badge accent">"cached"</span> }.into_any(),
                                        (StepState::Failed, _) => view! { <span class="badge bad">"failed"</span> }.into_any(),
                                        (_, Some(s)) if s >= 0.05 => view! { <span class="num faint">{format!("{s:.1} s")}</span> }.into_any(),
                                        _ => ().into_any(),
                                    }}
                                    {has_output.then(|| view! { <span class="op-chevron">{move || view! { <Icon name=if shown() { "chevron-down" } else { "chevron-right" } size=13/> }}</span> })}
                                </span>
                            </div>
                            {move || if shown() {
                                Some(view! { <pre class="op-step-out">{output.clone()}</pre> }.into_any())
                            } else if state == StepState::Running && live && !tail.is_empty() {
                                Some(view! { <div class="op-step-tail">{tail.iter().map(|l| view! { <div>{l.clone()}</div> }).collect_view()}</div> }.into_any())
                            } else {
                                None
                            }}
                        </div>
                    }
                }).collect_view().into_any()
            }}
        </div>
    }
}

fn compose_checklist(resources: Signal<Vec<ComposeResource>>, lines: ArcRwSignal<Vec<String>>, running: Signal<bool>) -> impl IntoView {
    move || {
        let list = resources.get();
        if list.is_empty() {
            let last = lines.with(|l| l.iter().rev().find(|l| !l.trim().is_empty()).cloned());
            return view! {
                <div class="op-empty">
                    {if running.get() { "Waiting for Compose…" } else { "Compose reported no changes." }}
                    {last.map(|l| view! { <div class="mono faint op-last">{l}</div> })}
                </div>
            }
            .into_any();
        }
        view! {
            <div class="op-list">
                {list.into_iter().map(|r| {
                    let failed = r.state == ResourceState::Failed;
                    view! {
                        <div class=if failed { "op-res failed" } else { "op-res" }>
                            {state_dot(r.state)}
                            <span class="op-kind" title=r.kind.clone()><Icon name=kind_icon(&r.kind) size=14/></span>
                            <span class="op-name mono">{r.name.clone()}</span>
                            <span class="op-status" title=r.status.clone()>{r.status.clone()}</span>
                        </div>
                    }
                }).collect_view()}
            </div>
        }
        .into_any()
    }
}

fn raw_output(lines: ArcRwSignal<Vec<String>>, running: Signal<bool>) -> impl IntoView {
    let pre = NodeRef::<leptos::html::Pre>::new();
    let text = Memo::new(move |_| {
        lines.with(|l| {
            let from = l.len().saturating_sub(RAW_LINES);
            l[from..].join("\n")
        })
    });
    Effect::new(move |_| {
        text.track();
        if running.get_untracked() {
            if let Some(el) = pre.get() {
                el.set_scroll_top(el.scroll_height());
            }
        }
    });
    view! { <pre class="op-raw" node_ref=pre>{move || text.get()}</pre> }
}

fn status_line(op: &Operation, now: RwSignal<f64>) -> impl Fn() -> String + Send + Sync + 'static {
    let done = op.done.clone();
    let started = op.started;
    move || match done.get() {
        None => format!("Running · {}", fmt::duration_ms((now.get() - started).max(0.0) as u64)),
        Some(r) if r.success => format!("Finished in {}", fmt::duration_ms(r.duration_ms)),
        Some(r) if r.cancelled => format!("Cancelled after {}", fmt::duration_ms(r.duration_ms)),
        Some(r) => format!("Failed after {}", fmt::duration_ms(r.duration_ms)),
    }
}

pub fn op_icon(done: Option<&OperationResult>) -> AnyView {
    match done {
        None => view! { <span class="op-big working"></span> }.into_any(),
        Some(r) if r.success => view! { <span class="op-big done"><Icon name="check" size=16/></span> }.into_any(),
        Some(r) if r.cancelled => view! { <span class="op-big cancelled"><Icon name="stop" size=14/></span> }.into_any(),
        Some(_) => view! { <span class="op-big failed"><Icon name="x" size=16/></span> }.into_any(),
    }
}

fn cancel(store: Store, id: String) {
    leptos::task::spawn_local(async move {
        if let Err(e) = api::operation_cancel(&id).await {
            store.toast(ToastKind::Bad, e);
        }
    });
}

/// One operation, live while it runs: progress, the checklist or build steps, and the raw output.
#[component]
pub fn OperationPanel(op: Operation, #[prop(optional)] dismissable: bool) -> impl IntoView {
    let store = expect_context::<Store>();
    let raw = RwSignal::new(false);
    let done = op.done.clone();
    let running = Signal::derive(move || done.with(|d| d.is_none()));
    let now = clock(move || running.get_untracked());
    let is_build = op.kind == OpKind::Build;
    let lines = op.lines.clone();
    let build = Memo::new(move |_| if is_build { lines.with(|l| build_progress(l)) } else { BuildProgress::default() });
    let lines = op.lines.clone();
    let resources = Memo::new(move |_| if is_build { Vec::new() } else { lines.with(|l| compose_progress(l)) });
    let progress = move || -> Option<f64> {
        if is_build {
            let p = build.get();
            let total = total_instructions(&p);
            let finished = p.steps.iter().filter(|s| !s.internal() && matches!(s.state, StepState::Done | StepState::Cached)).count() as f64;
            (total > 0).then(|| finished / total as f64 * 100.0)
        } else {
            let r = resources.get();
            let finished = r.iter().filter(|r| r.state != ResourceState::Working).count() as f64;
            (!r.is_empty()).then(|| finished / r.len() as f64 * 100.0)
        }
    };
    let summary = move || {
        if is_build {
            let p = build.get();
            let total = total_instructions(&p);
            let mut parts = Vec::new();
            if total > 0 {
                parts.push(format!("{} of {total} steps", p.steps.iter().filter(|s| !s.internal() && s.state != StepState::Running).count()));
            }
            if p.cached() > 0 {
                parts.push(format!("{} cached", p.cached()));
            }
            parts.join(" · ")
        } else {
            let r = resources.get();
            if r.is_empty() {
                String::new()
            } else {
                format!("{} of {} done", r.iter().filter(|r| r.state == ResourceState::Done).count(), r.len())
            }
        }
    };
    let (done_icon, done_error, done_bar) = (op.done.clone(), op.done.clone(), op.done.clone());
    let copy_lines = op.lines.clone();
    let raw_lines = op.lines.clone();
    let check_lines = op.lines.clone();
    let cancel_id = op.id.clone();
    let dismissed = op.dismissed.clone();
    let line = status_line(&op, now);
    view! {
        <div class="op-panel">
            <div class="op-head">
                {move || op_icon(done_icon.get().as_ref())}
                <div class="op-titles">
                    <strong>{op.title.clone()}{(!op.subject.is_empty()).then(|| view! { <span class="faint">{format!(" · {}", op.subject)}</span> })}</strong>
                    <span class="faint num">{line}{move || { let s = summary(); (!s.is_empty()).then(|| format!(" · {s}")) }}</span>
                </div>
                <div class="op-actions">
                    <div class="seg">
                        <button class:on=move || !raw.get() on:click=move |_| raw.set(false)>{if is_build { "Steps" } else { "Resources" }}</button>
                        <button class:on=move || raw.get() on:click=move |_| raw.set(true)>"Output"</button>
                    </div>
                    <button class="btn ghost icon-only sm" title="Copy the output" on:click=move |_| {
                        copy_lines.with_untracked(|l| api::copy_text(&l.join("\n")));
                        store.toast(ToastKind::Info, "Output copied");
                    }><Icon name="copy" size=14/></button>
                    {move || running.get().then(|| {
                        let id = cancel_id.clone();
                        view! { <button class="btn sm danger" on:click=move |_| cancel(store, id.clone())><Icon name="stop" size=13/>"Cancel"</button> }
                    })}
                    {move || (dismissable && !running.get()).then(|| {
                        let dismissed = dismissed.clone();
                        view! { <button class="btn ghost icon-only sm" title="Dismiss" on:click=move |_| dismissed.set(true)><Icon name="x" size=14/></button> }
                    })}
                </div>
            </div>
            {move || {
                let finished = done_bar.with(|d| d.as_ref().map(|r| (r.success, r.cancelled)));
                let pct = progress();
                let class = match finished {
                    Some((true, _)) => "bar op-bar ok",
                    Some((false, true)) => "bar op-bar",
                    Some((false, false)) => "bar op-bar bad",
                    None if pct.is_none() => "bar op-bar wait",
                    None => "bar op-bar",
                };
                let width = match finished { Some((true, _)) => Some(100.0), _ => pct };
                view! { <div class=class><i style=width.map(|p| format!("width:{p:.1}%")).unwrap_or_default()></i></div> }
            }}
            {move || done_error.get().filter(|r| !r.success && !r.cancelled && !r.error.is_empty()).map(|r| view! {
                <div class="op-error"><Icon name="alert" size=15/><span>{r.error}</span></div>
            })}
            <div class="op-body">
                {move || if raw.get() {
                    raw_output(raw_lines.clone(), running).into_any()
                } else if is_build {
                    build_steps(build.into(), running).into_any()
                } else {
                    compose_checklist(resources.into(), check_lines.clone(), running).into_any()
                }}
            </div>
        </div>
    }
}

/// A one-line summary of the latest operation, for the top of a page.
pub fn op_strip(store: Store, op: Operation, on_details: impl Fn() + Send + Sync + 'static) -> impl IntoView {
    let done = op.done.clone();
    let running = Signal::derive(move || done.with(|d| d.is_none()));
    let now = clock(move || running.get_untracked());
    let lines = op.lines.clone();
    let is_build = op.kind == OpKind::Build;
    let count = Memo::new(move |_| {
        if is_build {
            let p = lines.with(|l| build_progress(l));
            format!("{} of {} steps", p.steps.iter().filter(|s| !s.internal() && s.state != StepState::Running).count(), total_instructions(&p))
        } else {
            let r = lines.with(|l| compose_progress(l));
            if r.is_empty() { String::new() } else { format!("{} of {}", r.iter().filter(|r| r.state != ResourceState::Working).count(), r.len()) }
        }
    });
    let (done_icon, done_class) = (op.done.clone(), op.done.clone());
    let dismissed = op.dismissed.clone();
    let cancel_id = op.id.clone();
    let line = status_line(&op, now);
    view! {
        <div class=move || match done_class.get() {
            None => "op-strip",
            Some(r) if r.success => "op-strip ok",
            Some(r) if r.cancelled => "op-strip",
            Some(_) => "op-strip bad",
        }>
            {move || op_icon(done_icon.get().as_ref())}
            <strong>{op.title.clone()}</strong>
            <span class="faint num">{line}{move || { let c = count.get(); (!c.is_empty()).then(|| format!(" · {c}")) }}</span>
            <span class="spacer"></span>
            <button class="btn ghost sm" on:click=move |_| on_details()>"Details"</button>
            {move || if running.get() {
                let id = cancel_id.clone();
                view! { <button class="btn ghost sm" on:click=move |_| cancel(store, id.clone())><Icon name="stop" size=13/>"Cancel"</button> }.into_any()
            } else {
                let dismissed = dismissed.clone();
                view! { <button class="btn ghost icon-only sm" title="Dismiss" on:click=move |_| dismissed.set(true)><Icon name="x" size=14/></button> }.into_any()
            }}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_totals_add_up_the_stages() {
        let lines: Vec<String> = [
            "#1 [internal] load build definition from Dockerfile",
            "#4 [deps 1/3] FROM node:22-alpine",
            "#5 [deps 2/3] COPY package.json .",
            "#6 [build 1/5] FROM deps",
            "#9 [runtime 2/2] COPY --from=build /out /app",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(total_instructions(&build_progress(&lines)), 10);
        assert_eq!(split_step("[deps 2/3] COPY package.json ."), ("deps 2/3".to_string(), "COPY package.json .".to_string()));
        assert_eq!(split_step("exporting to image"), (String::new(), "exporting to image".to_string()));
    }
}
