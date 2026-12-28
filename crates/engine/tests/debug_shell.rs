//! Opt-in: the debug shell and the GPU checks against a real engine, with fixtures of their own.
//!
//! Set `CD_TEST_ENGINE` to the engine endpoint and `CD_TEST_TARGET` to a throwaway container that has no shell and runs
//! `/busybox sleep 3777`. Import a TAR with `/busybox` and its runtime libraries (e.g. `/lib` and `/lib64`
//! for the glibc image), but no `sh` on PATH. Start that image with `--network none` and `/busybox sleep 3777`.
//! The helper image (`busybox:latest`) must already be on the engine; nothing is pulled.
//!
//! `cargo test -p cd-engine --test debug_shell -- --ignored --test-threads=1`
use anyhow::{ensure, Context, Result};
use base64::Engine as _;
use bollard::query_parameters::{InspectContainerOptions, ListContainersOptionsBuilder, RemoveContainerOptionsBuilder};
use cd_engine::{debug, exec::Terminal, gpu, Engine};
use cd_models::{ContainerCreate, GpuRequest, GpuSelection, GpuStatus, DEBUG_LABEL};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HELPER_IMAGE: &str = "busybox:latest";

async fn engine() -> Result<Engine> {
    let engine = Engine::connect("integration", &std::env::var("CD_TEST_ENGINE").context("CD_TEST_ENGINE")?).await?;
    engine.docker().inspect_image(HELPER_IMAGE).await.context("A local busybox:latest is required")?;
    Ok(engine)
}

fn target() -> Result<String> {
    std::env::var("CD_TEST_TARGET").context("CD_TEST_TARGET")
}

async fn helpers_of(engine: &Engine, label: &str, value: &str) -> Result<Vec<String>> {
    let filters = HashMap::from([("label".to_string(), vec![format!("{label}={value}")])]);
    let options = ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
    Ok(engine.docker().list_containers(Some(options)).await?.into_iter().filter_map(|c| c.id).collect())
}

async fn wait_until<F, Fut>(what: &str, mut condition: F) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    for _ in 0..80 {
        if condition().await? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    anyhow::bail!("timed out waiting for {what}")
}

async fn wait_for_text(out: &Arc<Mutex<String>>, needle: &str) -> Result<()> {
    wait_until(needle, || async { Ok(out.lock().unwrap().contains(needle)) }).await.with_context(|| format!("output so far: {:?}", out.lock().unwrap()))
}

fn collector() -> (Arc<Mutex<String>>, impl Fn(cd_models::ExecOutput) + Send + Sync + 'static) {
    let out = Arc::new(Mutex::new(String::new()));
    let sink = out.clone();
    let emit = move |chunk: cd_models::ExecOutput| {
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&chunk.data) {
            sink.lock().unwrap().push_str(&String::from_utf8_lossy(&bytes));
        }
    };
    (out, emit)
}

async fn gone(engine: &Engine, target_id: &str) -> Result<()> {
    wait_until("the helper to be removed", || async { Ok(helpers_of(engine, DEBUG_LABEL, target_id).await?.is_empty()) }).await
}

#[tokio::test]
#[ignore = "needs a real engine and a throwaway container without a shell"]
async fn a_plain_terminal_reports_a_missing_shell_in_its_output() -> Result<()> {
    let engine = engine().await?;
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let (out, emit) = collector();
    // The engine opens the terminal and the failure is its output; no error comes back from the start.
    let _terminal = Terminal::start(&engine, &target()?, "plain".into(), 80, 24, move |chunk| {
        sink.lock().unwrap().push((chunk.ended, chunk.exit_code));
        emit(chunk);
    })
    .await?;
    wait_until("the session to end", || async { Ok(events.lock().unwrap().iter().any(|(ended, _)| *ended)) }).await?;
    ensure!(out.lock().unwrap().contains("executable file not found"), "{:?}", out.lock().unwrap());
    ensure!(events.lock().unwrap().last() == Some(&(true, Some(127))), "{:?}", events.lock().unwrap());
    Ok(())
}

#[tokio::test]
#[ignore = "needs a real engine and a throwaway container without a shell"]
async fn a_debug_shell_reaches_a_container_that_has_no_shell() -> Result<()> {
    let engine = engine().await?;
    let target = target()?;
    let before = engine.docker().inspect_container(&target, None::<InspectContainerOptions>).await?;
    let target_id = before.id.clone().context("target id")?;
    ensure!(helpers_of(&engine, DEBUG_LABEL, &target_id).await?.is_empty(), "a debug helper of the target exists already");

    // The problem: the ordinary terminal cannot run a shell (see the test above), so the debug shell is needed.
    let check = debug::check(&engine, &target, HELPER_IMAGE).await?;
    ensure!(check.ok && check.image_present && check.shares_network, "{check:?}");

    // The fix: a debug shell sees the container's process and its files.
    let (out, emit) = collector();
    let terminal = debug::start(&engine, &target, HELPER_IMAGE, "e2e".into(), 100, 30, |_| {}, emit).await?;
    wait_for_text(&out, "Debug shell for").await?;
    terminal.write(b"tr '\\0' ' ' </proc/1/cmdline; echo; ls /proc/1/root/busybox >/dev/null && echo FILES_$((6*7)); ps\r".to_vec());
    wait_for_text(&out, "FILES_42").await?;
    ensure!(out.lock().unwrap().contains("/busybox sleep 3777"), "PID 1 of the shell is not the container's process: {:?}", out.lock().unwrap());
    ensure!(!out.lock().unwrap().split("[debug]").next().unwrap_or_default().contains("\r\r\n"), "the banner doubles its carriage returns");

    // The helper is as small as promised.
    let helpers = helpers_of(&engine, DEBUG_LABEL, &target_id).await?;
    ensure!(helpers.len() == 1, "{helpers:?}");
    ensure!(engine.containers().await?.iter().all(|c| c.id != helpers[0]), "debug helper appeared in the workload inventory");
    let helper = engine.docker().inspect_container(&helpers[0], None::<InspectContainerOptions>).await?;
    let host = helper.host_config.context("helper host config")?;
    ensure!(host.privileged != Some(true), "the helper is privileged");
    ensure!(host.binds.as_ref().is_none_or(|b| b.is_empty()) && helper.mounts.as_ref().is_none_or(|m| m.is_empty()), "the helper mounts something");
    ensure!(host.pid_mode.as_deref() == Some(&format!("container:{target_id}")), "{:?}", host.pid_mode);
    ensure!(host.cap_add.as_deref() == Some(&["SYS_PTRACE".to_string()]), "{:?}", host.cap_add);
    ensure!(host.auto_remove == Some(true) && host.devices.as_ref().is_none_or(|d| d.is_empty()), "auto remove and no devices");

    // Closing the shell removes the helper; the target is untouched.
    terminal.close();
    gone(&engine, &target_id).await?;
    let after = engine.docker().inspect_container(&target, None::<InspectContainerOptions>).await?;
    ensure!(after.config.as_ref().map(|c| (&c.image, &c.cmd, &c.entrypoint)) == before.config.as_ref().map(|c| (&c.image, &c.cmd, &c.entrypoint)), "the target's configuration changed");
    ensure!(after.state.as_ref().map(|s| (s.running, &s.started_at, s.pid)) == before.state.as_ref().map(|s| (s.running, &s.started_at, s.pid)), "the target was restarted");
    ensure!(after.restart_count == before.restart_count, "the target restarted");

    // Leaving the shell with `exit` removes the helper as well.
    let (out, emit) = collector();
    let terminal = debug::start(&engine, &target, HELPER_IMAGE, "e2e-exit".into(), 100, 30, |_| {}, emit).await?;
    wait_for_text(&out, "Debug shell for").await?;
    terminal.write(b"exit\r".to_vec());
    gone(&engine, &target_id).await?;
    drop(terminal);
    Ok(())
}

#[tokio::test]
#[ignore = "needs a real engine"]
async fn a_debug_shell_refuses_a_container_that_is_not_running() -> Result<()> {
    let engine = engine().await?;
    let name = format!("cd-e2e-stopped-{}", std::process::id());
    let request = ContainerCreate { image: HELPER_IMAGE.into(), name: name.clone(), command: "sleep 30".into(), start: false, ..Default::default() };
    let created = engine.container_create(&request, |_| ()).await?;
    let result = async {
        let check = debug::check(&engine, &created.id, "").await?;
        ensure!(!check.ok && check.blockers.iter().any(|b| b.contains("not running")), "{check:?}");
        let (_, emit) = collector();
        let refused = debug::start(&engine, &created.id, "", "e2e".into(), 80, 24, |_| {}, emit).await.err().context("a stopped container got a shell")?;
        ensure!(refused.to_string().contains("not running"), "{refused}");
        ensure!(helpers_of(&engine, DEBUG_LABEL, &created.id).await?.is_empty(), "a helper was created");
        Ok(())
    }
    .await;
    let remove = RemoveContainerOptionsBuilder::default().force(true).build();
    engine.docker().remove_container(&created.id, Some(remove)).await?;
    result
}

#[tokio::test]
#[ignore = "needs a real engine; the engine must have no GPU"]
async fn an_engine_without_a_gpu_is_reported_and_refuses_a_gpu_request() -> Result<()> {
    let engine = engine().await?;
    let quiet = gpu::report(&engine, false).await;
    println!("without a test container: {:?} · {}", quiet.status, quiet.summary);
    ensure!(!quiet.ready(), "{quiet:?}");

    let forced = gpu::report(&engine, true).await;
    println!("with a test container: {:?} · {}", forced.status, forced.summary);
    ensure!(forced.probed && !forced.ready() && !forced.summary.is_empty(), "{forced:?}");
    ensure!(forced.status == GpuStatus::NoRuntime, "an engine without the toolkit is NoRuntime: {:?} · {:?}", forced.status, forced.checks);
    ensure!(helpers_of(&engine, cd_engine::fs::HELPER_LABEL, "gpu").await?.is_empty(), "the test container was left behind");

    // A request for a GPU is explained, and leaves no container behind.
    let name = format!("cd-e2e-gpu-{}", std::process::id());
    let request = ContainerCreate {
        image: HELPER_IMAGE.into(),
        name: name.clone(),
        command: "sleep 30".into(),
        start: true,
        gpus: GpuRequest { selection: GpuSelection::All, ..Default::default() },
        ..Default::default()
    };
    let refused = match engine.container_create(&request, |_| ()).await {
        Err(e) => e,
        Ok(created) => {
            let remove = RemoveContainerOptionsBuilder::default().force(true).build();
            engine.docker().remove_container(&created.id, Some(remove)).await?;
            anyhow::bail!("a GPU request was filled on an engine without a GPU");
        }
    };
    println!("a GPU request: {refused}");
    ensure!(refused.to_string().contains("NVIDIA container toolkit"), "{refused}");
    ensure!(engine.docker().inspect_container(&name, None::<InspectContainerOptions>).await.is_err(), "the container was left behind");

    // A container made without starting keeps its request, which is read back as it was asked for.
    let kept = ContainerCreate { start: false, gpus: GpuRequest { selection: GpuSelection::Devices(vec!["1".into()]), capabilities: vec!["video".into()], ..Default::default() }, ..request };
    let created = engine.container_create(&kept, |_| ()).await?;
    let read_back = engine.container_gpus(&created.id).await;
    let remove = RemoveContainerOptionsBuilder::default().force(true).build();
    engine.docker().remove_container(&created.id, Some(remove)).await?;
    ensure!(read_back? == kept.gpus, "the request did not survive the engine");
    Ok(())
}
