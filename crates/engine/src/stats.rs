//! Live per-container resource metrics, derived the same way `docker stats` does.

use crate::client::Engine;
use bollard::models::ContainerStatsResponse;
use bollard::query_parameters as qp;
use cd_models::{ContainerStats, StatsSnapshot};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinHandle;

type Shared = Arc<Mutex<HashMap<String, ContainerStats>>>;

struct Prev {
    at: Instant,
    rx: u64,
    tx: u64,
    read: u64,
    write: u64,
}

struct TaskSet(HashMap<String, JoinHandle<()>>);

impl TaskSet {
    fn stop_all(&mut self) {
        for (_, handle) in self.0.drain() {
            handle.abort();
        }
    }
}

impl Drop for TaskSet {
    fn drop(&mut self) {
        self.stop_all();
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

/// Take two readings of just the requested containers, independently of the UI
/// subscriptions. A single non-streaming reading cannot establish I/O rates.
/// Missing entries indicate unavailable stats, not zero resource use.
pub async fn sample(engine: &Engine, ids: Vec<String>) -> HashMap<String, ContainerStats> {
    futures_util::stream::iter(ids)
        .map(|id| async move {
            let read = async {
                let opts = qp::StatsOptionsBuilder::default().stream(true).one_shot(false).build();
                let mut stream = Box::pin(engine.docker().stats(&id, Some(opts)));
                let mut prev = None;
                compute(&id, &stream.next().await?.ok()?, &mut prev);
                let sample = stream.next().await?.ok()?;
                sample.cpu_stats.as_ref()?;
                sample.memory_stats.as_ref()?;
                Some((id.clone(), compute(&id, &sample, &mut prev)))
            };
            tokio::time::timeout(Duration::from_secs(5), read).await.ok().flatten()
        })
        .buffer_unordered(16)
        .filter_map(futures_util::future::ready)
        .collect()
        .await
}

/// Follows every running container and emits one aggregated snapshot per second.
/// While `active` is false every stats stream is closed and nothing is emitted.
/// Aborting the returned handle also stops all per-container streams.
pub fn spawn(
    engine: Engine,
    mut active: watch::Receiver<bool>,
    emit: Arc<dyn Fn(StatsSnapshot) + Send + Sync>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let shared: Shared = Arc::default();
        let mut tasks = TaskSet(HashMap::new());
        let mut refresh = tokio::time::interval(Duration::from_secs(2));
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            if !*active.borrow_and_update() {
                tasks.stop_all();
                shared.lock().unwrap().clear();
                if active.wait_for(|on| *on).await.is_err() {
                    return;
                }
                refresh.reset_immediately();
                tick.reset();
            }
            tokio::select! {
                changed = active.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                _ = refresh.tick() => {
                    let Ok(list) = engine.containers().await else { continue };
                    let running: Vec<String> =
                        list.into_iter().filter(|c| c.is_running()).map(|c| c.id).collect();
                    tasks.0.retain(|id, handle| {
                        let keep = running.contains(id) && !handle.is_finished();
                        if !keep {
                            handle.abort();
                            shared.lock().unwrap().remove(id);
                        }
                        keep
                    });
                    for id in running {
                        if !tasks.0.contains_key(&id) {
                            let handle = tokio::spawn(follow(engine.clone(), id.clone(), shared.clone()));
                            tasks.0.insert(id, handle);
                        }
                    }
                }
                _ = tick.tick() => {
                    let mut containers: Vec<ContainerStats> =
                        shared.lock().unwrap().values().cloned().collect();
                    containers.sort_by(|a, b| a.id.cmp(&b.id));
                    emit(StatsSnapshot { ts_ms: now_ms(), containers });
                }
            }
        }
    })
}

async fn follow(engine: Engine, id: String, shared: Shared) {
    let opts = qp::StatsOptionsBuilder::default().stream(true).one_shot(false).build();
    let docker = engine.docker().clone();
    let mut stream = Box::pin(docker.stats(&id, Some(opts)));
    let mut prev: Option<Prev> = None;
    while let Some(Ok(sample)) = stream.next().await {
        let stats = compute(&id, &sample, &mut prev);
        shared.lock().unwrap().insert(id.clone(), stats);
    }
    shared.lock().unwrap().remove(&id);
}

fn compute(id: &str, s: &ContainerStatsResponse, prev: &mut Option<Prev>) -> ContainerStats {
    let cpu = s.cpu_stats.as_ref();
    let pre = s.precpu_stats.as_ref();
    let total = cpu.and_then(|c| c.cpu_usage.as_ref()).and_then(|u| u.total_usage).unwrap_or(0);
    let pre_total = pre.and_then(|c| c.cpu_usage.as_ref()).and_then(|u| u.total_usage).unwrap_or(0);
    let system = cpu.and_then(|c| c.system_cpu_usage).unwrap_or(0);
    let pre_system = pre.and_then(|c| c.system_cpu_usage).unwrap_or(0);
    let online = cpu
        .and_then(|c| c.online_cpus)
        .or_else(|| {
            cpu.and_then(|c| c.cpu_usage.as_ref())
                .and_then(|u| u.percpu_usage.as_ref())
                .map(|v| v.len() as u32)
        })
        .unwrap_or(1) as f64;
    let cpu_percent = if total > pre_total && system > pre_system {
        (total - pre_total) as f64 / (system - pre_system) as f64 * online * 100.0
    } else {
        0.0
    };

    let mem = s.memory_stats.as_ref();
    let usage = mem.and_then(|m| m.usage).unwrap_or(0);
    let cache = mem
        .and_then(|m| m.stats.as_ref())
        .map(|st| {
            st.get("inactive_file")
                .or_else(|| st.get("total_inactive_file"))
                .copied()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let mem_usage = usage.saturating_sub(cache);
    let mem_limit = mem.and_then(|m| m.limit).unwrap_or(0);

    let (rx, tx) = s
        .networks
        .as_ref()
        .map(|n| {
            n.values().fold((0u64, 0u64), |(r, t), v| {
                (r + v.rx_bytes.unwrap_or(0), t + v.tx_bytes.unwrap_or(0))
            })
        })
        .unwrap_or((0, 0));

    let (read, write) = s
        .blkio_stats
        .as_ref()
        .and_then(|b| b.io_service_bytes_recursive.as_ref())
        .map(|entries| {
            entries.iter().fold((0u64, 0u64), |(r, w), e| {
                let op = e.op.as_deref().unwrap_or("").to_ascii_lowercase();
                let v = e.value.unwrap_or(0);
                match op.as_str() {
                    "read" => (r + v, w),
                    "write" => (r, w + v),
                    _ => (r, w),
                }
            })
        })
        .unwrap_or((0, 0));

    let now = Instant::now();
    let (net_rx_bps, net_tx_bps, blk_read_bps, blk_write_bps) = match prev.as_ref() {
        Some(p) => {
            let dt = now.duration_since(p.at).as_secs_f64().max(0.2);
            (
                rx.saturating_sub(p.rx) as f64 / dt,
                tx.saturating_sub(p.tx) as f64 / dt,
                read.saturating_sub(p.read) as f64 / dt,
                write.saturating_sub(p.write) as f64 / dt,
            )
        }
        None => (0.0, 0.0, 0.0, 0.0),
    };
    *prev = Some(Prev { at: now, rx, tx, read, write });

    ContainerStats {
        id: id.to_string(),
        cpu_percent,
        mem_usage,
        mem_limit,
        net_rx_bps,
        net_tx_bps,
        blk_read_bps,
        blk_write_bps,
        pids: s.pids_stats.as_ref().and_then(|p| p.current).unwrap_or(0),
    }
}
