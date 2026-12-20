//! Diagnostic: connect to the current Docker context and print what the UI would show.
//! Run with `cargo run -p cd-engine --example probe`.

use cd_engine::{builders, contexts, stats, Engine};
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let context = contexts::current_context();
    let endpoint = contexts::endpoint_for(&context).unwrap_or_else(contexts::default_endpoint);
    println!("contexts:");
    for c in contexts::list_contexts() {
        println!("  {} {:<16} {}", if c.current { "*" } else { " " }, c.name, c.endpoint);
    }
    println!("using {context} -> {endpoint}");

    let engine = Engine::connect(&context, &endpoint).await?;
    let info = engine.info().await?;
    println!(
        "engine: name={} os='{}' v{} (api {}) {}/{} cpus={} mem={:.1}GiB containerd_store={}",
        info.name,
        info.operating_system,
        info.server_version,
        info.api_version,
        info.os,
        info.arch,
        info.ncpu,
        info.mem_total as f64 / 1073741824.0,
        info.containerd_store
    );

    for c in engine.containers().await? {
        println!(
            "container {:<34} {:<10} project={:?} dev={} ports={}",
            c.name,
            c.state,
            c.compose_project,
            c.is_devcontainer,
            c.ports.len()
        );
    }
    let images = engine.images().await?;
    println!("images: {} (in use: {})", images.len(), images.iter().filter(|i| i.in_use > 0).count());
    println!("networks: {}", engine.networks().await?.len());

    let df = engine.disk_usage().await?;
    println!(
        "disk: images {:.1}GB (reclaimable {:.1}GB) | volumes {} | build cache {:.1}GB (reclaimable {:.1}GB, {} entries)",
        df.images.size as f64 / 1e9,
        df.images.reclaimable as f64 / 1e9,
        df.volumes.count,
        df.build_cache.size as f64 / 1e9,
        df.build_cache.reclaimable as f64 / 1e9,
        df.build_cache.count
    );

    let report = builders::list(&context).await;
    println!("builders available={} error={:?}", report.available, report.error);
    for b in &report.builders {
        println!(
            "  {} ({}) current={} nodes={} platforms={}",
            b.name,
            b.driver,
            b.current,
            b.nodes.len(),
            b.nodes.first().map(|n| n.platforms.len()).unwrap_or(0)
        );
    }

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (_active, active_rx) = tokio::sync::watch::channel(true);
    let task = stats::spawn(
        engine.clone(),
        active_rx,
        Arc::new(move |snapshot| {
            let _ = tx.send(snapshot);
        }),
    );
    for _ in 0..5 {
        if let Some(snap) = tokio::time::timeout(Duration::from_secs(4), rx.recv()).await? {
            let line: Vec<String> = snap
                .containers
                .iter()
                .map(|c| {
                    format!(
                        "{}: cpu {:.1}% mem {:.0}MiB net {:.0}/{:.0}B/s",
                        &c.id[..8],
                        c.cpu_percent,
                        c.mem_usage as f64 / 1048576.0,
                        c.net_rx_bps,
                        c.net_tx_bps
                    )
                })
                .collect();
            println!("stats @{} -> {}", snap.ts_ms, line.join(" | "));
        }
    }
    task.abort();
    Ok(())
}
