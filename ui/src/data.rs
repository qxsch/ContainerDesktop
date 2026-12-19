//! Event subscriptions and data loading.

use crate::api;
use crate::fmt;
use crate::store::{Page, Store, ToastKind};
use cd_models::*;
use leptos::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

thread_local! {
    static IN_FLIGHT: Cell<bool> = const { Cell::new(false) };
    static DIRTY: Cell<bool> = const { Cell::new(false) };
    static LAST_DISK: Cell<f64> = const { Cell::new(0.0) };
    static LOG_SINKS: RefCell<HashMap<String, Rc<dyn Fn(LogBatch)>>> = RefCell::new(HashMap::new());
    static LOG_PENDING: RefCell<HashMap<String, Vec<LogBatch>>> = RefCell::new(HashMap::new());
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
    api::listen::<EngineStatus>(events::STATUS, move |status| {
        store.status.set(status);
        store.soft_reload();
    });

    api::listen::<StatsSnapshot>(events::STATS, move |snap| {
        let map: HashMap<String, ContainerStats> =
            snap.containers.iter().map(|c| (c.id.clone(), c.clone())).collect();
        store.history.update(|h| h.push(&snap));
        store.stats.set(map);
    });

    api::listen::<EngineEvent>(events::ENGINE_EVENT, move |event| {
        store.events.update(|list| {
            list.insert(0, event);
            list.truncate(40);
        });
    });

    api::listen::<LogBatch>(events::LOGS, route_log);

    let pending = Rc::new(Cell::new(false));
    api::listen::<()>(events::CHANGED, move |_| {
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

    set_interval(move || store.soft_reload(), Duration::from_secs(10));

    leptos::task::spawn_local(async move {
        if let Ok(status) = api::engine_status().await {
            store.status.set(status);
        }
        let pref = store.context_pref.get_untracked();
        if pref != "auto" {
            let _ = api::select_context(&pref).await;
        }
        store.soft_reload();
    });
}

/// Fetches the data the visible page needs. Overlapping requests are coalesced into one re-run.
pub fn request(store: Store, page: Page, force: bool) {
    if IN_FLIGHT.with(|f| f.replace(true)) {
        DIRTY.with(|d| d.set(true));
        return;
    }
    leptos::task::spawn_local(async move {
        let mut force = force;
        loop {
            DIRTY.with(|d| d.set(false));
            refresh(store, page, force).await;
            force = false;
            if !DIRTY.with(|d| d.get()) {
                break;
            }
        }
        IN_FLIGHT.with(|f| f.set(false));
    });
}

async fn refresh(store: Store, page: Page, force: bool) {
    if page == Page::Settings {
        if let Ok(ctx) = api::list_contexts().await {
            store.contexts.set(ctx);
        }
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

    let wants_disk = matches!(page, Page::Overview | Page::Volumes | Page::Builds);
    let stale = fmt::now_ms() - LAST_DISK.with(|d| d.get()) > 8000.0;
    if wants_disk && (force || stale || store.disk.get_untracked().is_none()) {
        if let Ok(d) = api::disk_usage().await {
            LAST_DISK.with(|t| t.set(fmt::now_ms()));
            store.disk.set(Some(d));
        }
    }
    match page {
        Page::Images => {
            if let Ok(l) = api::list_images().await {
                store.images.set(l);
            }
            store.images_loaded.set(true);
        }
        Page::Networks => {
            if let Ok(l) = api::list_networks().await {
                store.networks.set(l);
            }
            store.networks_loaded.set(true);
        }
        Page::Builds | Page::Settings => {
            if let Ok(b) = api::list_builders().await {
                store.builders.set(Some(b));
            }
        }
        _ => {}
    }
}
