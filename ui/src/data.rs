//! Event subscriptions and data loading.

use crate::api;
use crate::fmt;
use crate::pages::volume_drawer::jobs::{load_jobs, on_job, refresh_savepoints};
use crate::store::{OpKind, Operation, Page, Store, ToastKind};
use cd_models::*;
use futures_util::future::{AbortHandle, AbortRegistration, Abortable};
use leptos::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

thread_local! {
    static REFRESH: RefCell<RefreshQueue> = RefCell::new(RefreshQueue::default());
    static LAST_DISK: Cell<f64> = const { Cell::new(0.0) };
    static LOG_SINKS: RefCell<HashMap<String, Rc<dyn Fn(LogBatch)>>> = RefCell::new(HashMap::new());
    static LOG_PENDING: RefCell<HashMap<String, Vec<LogBatch>>> = RefCell::new(HashMap::new());
    static EXEC_SINKS: RefCell<HashMap<String, Rc<dyn Fn(ExecOutput)>>> = RefCell::new(HashMap::new());
    static EXEC_PENDING: RefCell<HashMap<String, Vec<ExecOutput>>> = RefCell::new(HashMap::new());
    static PULLS: RefCell<HashMap<u32, PullSignal>> = RefCell::default();
    static PULL_ID: Cell<u32> = const { Cell::new(0) };
    static OP_PENDING: RefCell<HashMap<String, Vec<OperationOutput>>> = RefCell::new(HashMap::new());
}

const OP_LINES: usize = 20_000;
const KEEP_OPS: usize = 30;

pub type PullSignal = RwSignal<(u32, Option<PullProgress>)>;

/// A container dialog and a debug terminal can both pull images at the same time.
pub fn begin_pull(signal: PullSignal) -> u32 {
    let id = PULL_ID.get().wrapping_add(1).max(1);
    PULL_ID.set(id);
    signal.set((id, None));
    PULLS.with_borrow_mut(|pulls| pulls.insert(id, signal));
    id
}

pub fn finish_pull(id: u32) {
    if let Some(signal) = PULLS.with_borrow_mut(|pulls| pulls.remove(&id)) {
        if signal.try_with_untracked(|(active, _)| *active) == Some(id) {
            signal.set((0, None));
        }
    }
}

fn route_pull(id: u32, progress: PullProgress) {
    if let Some(signal) = PULLS.with_borrow(|pulls| pulls.get(&id).copied()) {
        if signal.try_with_untracked(|(active, _)| *active) == Some(id) {
            signal.set((id, Some(progress)));
        }
    }
}

/// Follows an operation the backend started, replaying output that arrived before the id came back.
pub fn track(store: Store, id: String, kind: OpKind, subject: &str, title: impl Into<String>) -> Operation {
    let op = Operation {
        id: id.clone(),
        kind,
        subject: subject.to_string(),
        title: title.into(),
        started: fmt::now_ms(),
        lines: ArcRwSignal::new(Vec::new()),
        done: ArcRwSignal::new(None),
        dismissed: ArcRwSignal::new(false),
    };
    store.ops.update(|ops| {
        ops.insert(0, op.clone());
        // Finished operations go first when the list is long; running ones always stay.
        while ops.len() > KEEP_OPS {
            match ops.iter().rposition(|o| !o.running()) {
                Some(i) => {
                    ops.remove(i);
                }
                None => break,
            }
        }
    });
    for out in OP_PENDING.with(|p| p.borrow_mut().remove(&id)).unwrap_or_default() {
        apply_op(store, &op, out);
    }
    op
}

fn route_op(store: Store, out: OperationOutput) {
    match store.ops.with_untracked(|ops| ops.iter().find(|o| o.id == out.op_id).cloned()) {
        Some(op) => apply_op(store, &op, out),
        None => OP_PENDING.with(|p| {
            let mut pending = p.borrow_mut();
            if pending.len() > 16 {
                pending.clear();
            }
            pending.entry(out.op_id.clone()).or_default().push(out);
        }),
    }
}

fn apply_op(store: Store, op: &Operation, out: OperationOutput) {
    if !out.lines.is_empty() {
        op.lines.update(|lines| {
            lines.extend(out.lines);
            if lines.len() > OP_LINES {
                lines.drain(..lines.len() - OP_LINES);
            }
        });
    }
    let Some(result) = out.done else { return };
    let took = fmt::duration_ms(result.duration_ms);
    let what = if op.subject.is_empty() { op.title.clone() } else { format!("{} · {}", op.title, op.subject) };
    if result.success {
        store.toast(ToastKind::Ok, format!("{what} finished in {took}"));
    } else if result.cancelled {
        store.toast(ToastKind::Info, format!("{what} was cancelled"));
    } else {
        store.toast(ToastKind::Bad, format!("{what} failed: {}", result.error));
    }
    op.done.set(Some(result));
    store.reload();
}

/// Routes a terminal session to `sink`, replaying output that arrived before the subscription.
pub fn subscribe_exec(session: &str, sink: Rc<dyn Fn(ExecOutput)>) {
    let backlog = EXEC_PENDING.with(|p| p.borrow_mut().remove(session)).unwrap_or_default();
    for out in backlog {
        sink(out);
    }
    EXEC_SINKS.with(|s| s.borrow_mut().insert(session.to_string(), sink));
}

pub fn unsubscribe_exec(session: &str) {
    EXEC_SINKS.with(|s| s.borrow_mut().remove(session));
    EXEC_PENDING.with(|p| p.borrow_mut().remove(session));
}

fn route_exec(out: ExecOutput) {
    let sink = EXEC_SINKS.with(|s| s.borrow().get(&out.session).cloned());
    match sink {
        Some(sink) => sink(out),
        None => EXEC_PENDING.with(|p| {
            let mut pending = p.borrow_mut();
            if pending.len() > 16 {
                pending.clear();
            }
            pending.entry(out.session.clone()).or_default().push(out);
        }),
    }
}

/// Routes a log stream to `sink`, replaying batches that arrived before the subscription.
pub fn subscribe_logs(stream_id: &str, sink: Rc<dyn Fn(LogBatch)>) {
    let backlog = LOG_PENDING.with(|p| p.borrow_mut().remove(stream_id)).unwrap_or_default();
    for batch in backlog {
        sink(batch);
    }
    LOG_SINKS.with(|s| s.borrow_mut().insert(stream_id.to_string(), sink));
}

pub fn unsubscribe_logs(stream_id: &str) {
    LOG_SINKS.with(|s| s.borrow_mut().remove(stream_id));
    LOG_PENDING.with(|p| p.borrow_mut().remove(stream_id));
}

fn route_log(batch: LogBatch) {
    let sink = LOG_SINKS.with(|s| s.borrow().get(&batch.stream_id).cloned());
    match sink {
        Some(sink) => sink(batch),
        None => LOG_PENDING.with(|p| {
            let mut pending = p.borrow_mut();
            // Streams that never get claimed must not pile up.
            if pending.len() > 16 {
                pending.clear();
            }
            pending.entry(batch.stream_id.clone()).or_default().push(batch);
        }),
    }
}

pub fn init(store: Store) {
    leptos::task::spawn_local(async move {
        let supported = api::call::<_, bool>("sandbox_supported", &api::NoArgs {}).await.unwrap_or(false);
        store.sandbox_supported.set(supported);
        // The UI-only edition has no sandbox pages, even if the app last closed on one.
        if !supported
            && matches!(
                store.page.get_untracked(),
                Page::Agents | Page::Sandboxes | Page::Profiles | Page::SandboxCredentials | Page::SandboxLogs
            )
        {
            store.go(Page::Overview);
        }
    });
    api::listen::<String>(events::MCP_NAVIGATE, move |page| {
        store.go(match page.as_str() {
            "containers" => Page::Containers,
            "images" => Page::Images,
            "builds" => Page::Builds,
            "networks" => Page::Networks,
            "volumes" => Page::Volumes,
            "mcp" => Page::Mcp,
            _ => return,
        });
    });
    api::listen::<usize>(events::MCP_PENDING, move |count| {
        if count > store.mcp_pending.get_untracked() && !matches!(store.page.get_untracked(), Page::Mcp | Page::Sandboxes) {
            store.toast(ToastKind::Info, "A client is waiting for approval in MCP > Verification.");
        }
        store.mcp_pending.set(count);
    });
    api::listen::<EngineStatus>(events::STATUS, move |status| {
        engine_status(store, status);
        store.soft_reload();
    });

    api::listen::<StatsSnapshot>(events::STATS, move |snap| {
        let map: HashMap<String, ContainerStats> =
            snap.containers.iter().map(|c| (c.id.clone(), c.clone())).collect();
        store.history.update(|h| h.push(&snap));
        store.stats.set(map);
    });

    api::listen::<bool>(events::STATS_PAUSED, move |paused| {
        store.stats_paused.set(paused);
        if !paused {
            store.soft_reload();
        }
    });

    api::listen::<ConnectionsSnapshot>(events::CONNECTIONS, move |snap| {
        let map: HashMap<String, ConnectionCounts> = snap.containers.into_iter().map(|c| (c.id.clone(), c)).collect();
        if store.connections.with_untracked(|m| *m != map) {
            store.connections.set(map);
        }
        if store.connections_error.with_untracked(|e| *e != snap.error) {
            store.connections_error.set(snap.error);
        }
        store.connections_at.set(snap.ts_ms);
    });

    api::listen::<EngineEvent>(events::ENGINE_EVENT, move |event| {
        store.events.update(|list| {
            list.insert(0, event);
            list.truncate(40);
        });
    });

    api::listen::<LogBatch>(events::LOGS, route_log);
    api::listen::<ExecOutput>(events::EXEC, route_exec);
    api::listen::<OperationOutput>(events::OPERATION, move |out| route_op(store, out));
    api::listen::<RdStatus>(events::RD, move |status| {
        let was_running = store.rd.with_untracked(|r| r.phase) == RdPhase::Running;
        let now_running = status.phase == RdPhase::Running;
        store.rd.set(status);
        if was_running != now_running {
            store.soft_reload();
        }
    });
    api::listen::<KubeStatus>(events::KUBE, move |status| {
        store.kube.set(status);
        store.soft_reload();
    });
    api::listen::<S2sStatus>(events::S2S, move |status| {
        let finished = store.s2s.with_untracked(|s| s.progress.is_some()) && status.progress.is_none();
        store.s2s.set(status);
        if finished {
            store.soft_reload();
        }
    });
    api::listen::<()>(events::IDENTITIES, move |_| {
        if store.page.get_untracked() == Page::Identities {
            store.soft_reload();
        }
    });
    api::listen::<(u32, PullProgress)>(events::PULL, |(id, progress)| route_pull(id, progress));
    api::listen::<(String, VolumeJob)>(events::VOLUME_JOB, move |(endpoint, job)| {
        if store.status.with_untracked(|s| s.connected && s.endpoint == endpoint) {
            on_job(store, job);
        }
    });
    api::listen::<ToolInstallProgress>(events::TOOL_INSTALL, move |progress| {
        store.tool_installs.update(|m| {
            if matches!(progress.phase.as_str(), "done" | "failed") {
                m.remove(&progress.name);
            } else {
                m.insert(progress.name.clone(), progress);
            }
        })
    });

    // The installer helper starts the app with how the update went; say it once.
    let told = Rc::new(Cell::new(false));
    let on_update = Rc::new(move |status: UpdateStatus| {
        if let Some(outcome) = status.outcome.as_ref().filter(|_| !told.replace(true)) {
            store.toast(if outcome.ok { ToastKind::Ok } else { ToastKind::Bad }, outcome.message.clone());
        }
        store.update.set(status);
    });
    let apply = on_update.clone();
    api::listen::<UpdateStatus>(events::UPDATE, move |status| apply(status));
    api::listen::<()>(events::UPDATE_PROMPT, move |_| store.update_open.set(true));
    leptos::task::spawn_local(async move {
        if let Ok(status) = api::update_status().await {
            on_update(status);
        }
    });

    let pending = Rc::new(Cell::new(false));
    api::listen::<()>(events::CHANGED, move |_| {
        if store.stats_paused.get_untracked() {
            return;
        }
        if !pending.replace(true) {
            let pending = pending.clone();
            set_timeout(
                move || {
                    pending.set(false);
                    store.soft_reload();
                },
                Duration::from_millis(350),
            );
        }
    });

    set_interval(
        move || {
            if !store.stats_paused.get_untracked() {
                store.soft_reload();
            }
        },
        Duration::from_secs(10),
    );

    leptos::task::spawn_local(async move {
        // No preference means the edition's default. Explicit Automatic must also survive a restart.
        let pref = store.context_pref.get_untracked();
        if pref.is_empty() {
            match api::selected_context().await {
                Ok(name) if store.context_pref.with_untracked(String::is_empty) => store.context_pref.set(name),
                Ok(_) => {}
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        } else if let Err(e) = api::select_context(&pref).await {
            store.toast(ToastKind::Bad, e);
        }
        if let Ok(status) = api::engine_status().await {
            engine_status(store, status);
        }
        if let Ok(prefs) = api::get_prefs().await {
            store.prefs.set(prefs);
        }
        if let Ok(rd) = api::rd_status().await {
            store.rd.set(rd);
        }
        store.soft_reload();
    });
}

/// The security summary of every scanned image and, for the Security page, the roll-up of all reports.
pub async fn load_security(store: Store, overview: bool) {
    if let Ok(list) = api::image_security().await {
        let map: HashMap<String, ImageSecurity> = list.into_iter().map(|s| (s.image_id.clone(), s)).collect();
        if store.image_security.with_untracked(|m| m != &map) {
            store.image_security.set(map);
        }
    }
    if overview {
        match api::image_security_overview().await {
            Ok(o) => {
                if store.security.with_untracked(|s| s.as_ref() != Some(&o)) {
                    store.security.set(Some(o));
                }
            }
            Err(e) => {
                store.security.set(Some(SecurityOverview::default()));
                store.toast(ToastKind::Bad, e);
            }
        }
    }
}

fn engine_status(store: Store, status: EngineStatus) {
    let (switched, was_connected) = store.status.with_untracked(|old| {
        (!old.context.is_empty() && (old.context != status.context || old.endpoint != status.endpoint), old.connected)
    });
    if switched || (was_connected && !status.connected) {
        // Drop only the old engine's reads. A transfer already started on it must run to completion.
        REFRESH.with(|q| q.borrow_mut().cancel());
        store.clear_engine_views();
    }
    if switched || !status.connected {
        crate::gpu::sync_engine(false, "");
    }
    let load = status.connected && (switched || !was_connected);
    store.status.set(status);
    if load {
        leptos::task::spawn_local(load_jobs(store));
    }
}

#[derive(Default)]
struct RefreshQueue {
    running: Option<AbortHandle>,
    pending: Option<(Page, bool)>,
}

impl RefreshQueue {
    fn start(&mut self, page: Page, force: bool) -> Option<AbortRegistration> {
        if self.running.is_some() {
            // Navigation picks the destination. A timer tick must not lose a mutation's forced reload.
            let force = force || self.pending.is_some_and(|(_, force)| force);
            self.pending = Some((page, force));
            return None;
        }
        let (handle, registration) = AbortHandle::new_pair();
        self.running = Some(handle);
        Some(registration)
    }

    fn finish(&mut self) -> Option<(Page, bool)> {
        self.running = None;
        self.pending.take()
    }

    fn cancel(&mut self) {
        if let Some(handle) = self.running.take() {
            handle.abort();
        }
        self.pending = None;
    }
}

/// Fetches the data the visible page needs. Overlapping requests are coalesced into one re-run.
pub fn request(store: Store, page: Page, force: bool) {
    let Some(registration) = REFRESH.with(|q| q.borrow_mut().start(page, force)) else {
        return;
    };
    leptos::task::spawn_local(async move {
        if Abortable::new(refresh(store, page, force), registration).await.is_err() {
            return;
        }
        if let Some((page, force)) = REFRESH.with(|q| q.borrow_mut().finish()) {
            request(store, page, force);
        }
    });
}

async fn refresh(store: Store, page: Page, force: bool) {
    if page == Page::Settings {
        if let Ok(ctx) = api::list_contexts().await {
            store.contexts.set(ctx);
        }
    }
    // Rancher Desktop answers without a connected engine, which is when the banner needs it.
    if !store.connected() || matches!(page, Page::Resources | Page::Settings) {
        if let Ok(rd) = api::rd_status().await {
            store.rd.set(rd);
        }
    }
    if page == Page::Resources {
        if let Ok(res) = api::wsl_resources().await {
            store.wsl.set(Some(res));
        }
    }
    if page == Page::Diagnostics {
        return;
    }
    if !store.connected() {
        return;
    }

    if let Ok(info) = api::engine_info().await {
        store.status.update(|s| s.info = Some(info));
    }
    match api::list_containers().await {
        Ok(list) => store.containers.set(list),
        Err(e) => store.toast(ToastKind::Bad, e),
    }
    store.containers_loaded.set(true);

    if page != Page::Kubernetes {
        if let Ok(status) = api::kube_status().await {
            store.kube.set(status);
        }
    }
    let wants_disk = matches!(page, Page::Overview | Page::Volumes | Page::Builds);
    let stale = fmt::now_ms() - LAST_DISK.with(|d| d.get()) > 8000.0;
    if wants_disk && (force || stale || store.disk.get_untracked().is_none()) {
        if let Ok(d) = api::disk_usage().await {
            LAST_DISK.with(|t| t.set(fmt::now_ms()));
            store.disk.set(Some(d));
        }
    }
    match page {
        Page::Images | Page::Security => {
            if let Ok(l) = api::list_images().await {
                store.images.set(l);
            }
            store.images_loaded.set(true);
            load_security(store, page == Page::Security).await;
        }
        Page::Networks => {
            if let Ok(l) = api::list_networks().await {
                store.networks.set(l);
            }
            if let Ok(s) = api::s2s_status().await {
                if store.s2s.with_untracked(|cur| cur != &s) {
                    store.s2s.set(s);
                }
            }
            store.networks_loaded.set(true);
        }
        Page::Identities => match api::identities_status().await {
            Ok(status) => {
                // Unchanged status keeps an open dropdown from being rebuilt.
                if store.identities.with_untracked(|s| s.as_ref() != Some(&status)) {
                    store.identities.set(Some(status));
                }
            }
            Err(e) => store.toast(ToastKind::Bad, e),
        },
        Page::Builds | Page::Settings => {
            if let Ok(b) = api::list_builders().await {
                store.builders.set(Some(b));
            }
            if page == Page::Builds {
                match api::build_history().await {
                    Ok(list) => store.builds.set(Some(list)),
                    Err(_) => store.builds.set(Some(Vec::new())),
                }
            }
        }
        Page::Compose => match api::compose_projects().await {
            Ok(list) => {
                if store.compose.with_untracked(|c| c.as_ref() != Some(&list)) {
                    store.compose.set(Some(list));
                }
            }
            Err(e) => {
                store.compose.set(Some(Vec::new()));
                store.toast(ToastKind::Bad, e);
            }
        },
        Page::Kubernetes => {
            if let Ok(status) = api::kube_status().await {
                let running = status.state == KubeState::Running;
                store.kube.set(status);
                if running {
                    match api::kube_overview().await {
                        Ok(o) => store.kube_overview.set(Some(o)),
                        Err(_) => store.kube_overview.set(None),
                    }
                    // Only replace on change, so a refresh keeps the graph the user is arranging.
                    match api::kube_graph().await {
                        Ok(graph) => {
                            if store.topology.with_untracked(|t| t.as_ref() != Some(&graph)) {
                                store.topology.set(Some(graph));
                            }
                        }
                        Err(message) => {
                            store.topology.set(None);
                            store.toast(ToastKind::Bad, format!("Could not load Kubernetes graph: {message}"));
                        }
                    }
                } else {
                    store.kube_overview.set(None);
                    store.topology.set(None);
                }
            }
            // The Images dialog can push to the cluster, so keep the image list fresh too.
            if let Ok(l) = api::list_images().await {
                store.images.set(l);
            }
        }
        Page::Volumes => refresh_savepoints(store).await,
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_and_container_pulls_ignore_closed_or_superseded_requests() {
        let owner = Owner::new();
        owner.with(|| {
            let dialog = RwSignal::new((0, None));
            let helper = RwSignal::new((0, None));
            let old = begin_pull(dialog);
            let debug = begin_pull(helper);
            let new = begin_pull(dialog);
            route_pull(new, PullProgress { current: 10, ..Default::default() });
            route_pull(debug, PullProgress { current: 7, ..Default::default() });
            route_pull(old, PullProgress { current: 55, ..Default::default() });
            finish_pull(old);
            assert_eq!(dialog.get_untracked().1.unwrap().current, 10);
            assert_eq!(helper.get_untracked().1.unwrap().current, 7);
            finish_pull(debug);
            finish_pull(new);
            route_pull(new, PullProgress::default());
            assert!(dialog.get_untracked().1.is_none());
        });
    }

    #[test]
    fn navigation_during_a_transfer_refreshes_the_visible_page() {
        let mut queue = RefreshQueue::default();
        let _active = queue.start(Page::Images, false).unwrap();
        assert!(queue.start(Page::Images, true).is_none());
        assert!(queue.start(Page::Volumes, false).is_none());
        assert_eq!(queue.finish(), Some((Page::Volumes, true)));
    }

    #[test]
    fn switching_engines_discards_current_and_queued_inventory_reads() {
        let mut queue = RefreshQueue::default();
        let active = queue.start(Page::Volumes, false).unwrap();
        queue.start(Page::Images, true);
        queue.cancel();
        assert!(Abortable::new(std::future::ready(()), active).is_aborted());
        let _new = queue.start(Page::Settings, false).unwrap();
        assert_eq!(queue.finish(), None);
    }
}
