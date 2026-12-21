//! Drives the full edition's backend without the UI: start, status, data disk, reset and stop.
//! Run with `cargo run -p cd-engine --example backendprobe -- <start|status|grow GIB|reset-system|reset-all|stop>`.
//!
//! On macOS, point it at the files `scripts/fetch-macos-tools.sh` writes, and keep it away from your own setup:
//!
//! ```sh
//! CD_BACKEND_DIR=backend/dist-macos/backend CD_LIMA_DIR=backend/dist-macos/lima CD_CLI_DIR=backend/dist-macos/bin \
//! CD_HOME=/tmp/cd-probe DOCKER_CONFIG=/tmp/cd-probe/docker cargo run -p cd-engine --example backendprobe -- start
//! ```

use cd_engine::{backend, contexts, Engine};
use std::time::Instant;

async fn show(connected: bool) {
    let status = backend::status(connected).await;
    println!(
        "phase={:?} installed={} alive={} present={} busy={:?} error={:?}",
        status.phase, status.installed, status.app_running, status.distro_present, status.busy, status.last_error
    );
    if let Some(disk) = status.data_disk {
        println!(
            "data disk {}: limit={} file={} used={:?} available={:?} host_free={:?} level={:?}",
            disk.path, disk.limit, disk.file_size, disk.used, disk.available, disk.host_free, disk.level
        );
    }
}

async fn engine() -> Option<Engine> {
    let endpoint = contexts::endpoint_for(backend::CONTEXT)?;
    match Engine::connect(backend::CONTEXT, &endpoint).await {
        Ok(engine) => {
            let info = engine.info().await.ok()?;
            println!("engine {} at {}: Docker {} {}/{} cpus={} mem={}", info.context, info.endpoint, info.server_version, info.os, info.arch, info.ncpu, info.mem_total);
            Some(engine)
        }
        Err(e) => {
            println!("engine not reachable: {e}");
            None
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !backend::is_bundled() {
        eprintln!("no backend files: set CD_BACKEND_DIR");
        std::process::exit(2);
    }
    backend::on_change(|| {});
    let started = Instant::now();
    let result = match args.first().map(String::as_str).unwrap_or("status") {
        "start" => backend::start().await,
        "stop" => backend::stop().await,
        "grow" => backend::grow_data_disk(args.get(1).and_then(|g| g.parse::<u64>().ok()).unwrap_or(64) << 30).await,
        "reset-system" => backend::reset(false).await,
        "reset-all" => backend::reset(true).await,
        _ => Ok(()),
    };
    println!("result after {:.1}s: {result:?}", started.elapsed().as_secs_f64());
    let connected = engine().await.is_some();
    show(connected).await;
    // The disk monitor reads the usage once right after a start.
    if connected {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        show(connected).await;
    }
    // Keep a started VM running for the next command: only the app's exit stops it.
}
