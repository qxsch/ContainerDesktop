//! The debug shell for containers without a shell (distroless, scratch).
//!
//! A temporary helper joins the target's process and, when possible, network namespaces. Tools stay in the helper,
//! but commands can affect the running workload and its mounts. No host mounts or namespaces are requested.
//!
//! The helper lives as long as the terminal: it is removed when the shell ends, when the terminal is closed, and
//! when the app starts or quits.

use crate::client::Engine;
use crate::exec::{Terminal, TerminalCommand};
use anyhow::{anyhow, Result};
use bollard::errors::Error as DockerError;
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models::{valid_debug_image, DebugShellCheck, ExecOutput, PullProgress, DEBUG_LABEL, DEFAULT_DEBUG_IMAGE};
use std::collections::HashMap;
use std::time::Duration;

/// A helper that nobody closed removes itself after this long.
const MAX_LIFETIME_SECS: u32 = 8 * 3600;
const MEMORY_LIMIT: i64 = 512 << 20;
const PIDS_LIMIT: i64 = 512;
const NAME_LABEL: &str = "dev.containerdesktop.debug-name";

/// What the user sees when the shell opens. `TARGET` is the root of the container being debugged.
const ENTRY: &str = r#"export TARGET=/proc/1/root PS1='[debug] \w # '
printf '\033[1mDebug shell for %s\033[0m \033[2m(%s)\033[0m\r\n' "$CD_TARGET_NAME" "$CD_TARGET_ID"
if ls /proc/1/root/ >/dev/null 2>&1; then
  cd /proc/1/root
  printf '  files      you are in the container root (also $TARGET)\r\n'
else
  printf '  files      not readable: the container refused access to its processes\r\n'
fi
printf '  processes  ps shows the container'"'"'s processes\r\n'
printf '  safety     changes to the target may persist after the helper is removed\r\n\r\n'
if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi"#;

/// Why a debug shell cannot open on this container, what it shares, and notes for the user.
#[derive(Debug, Default, PartialEq)]
struct Assessment {
    blockers: Vec<String>,
    notes: Vec<String>,
    shares_network: bool,
}

fn assess(target: &bm::ContainerInspectResponse, engine_os: &str) -> Assessment {
    let mut out = Assessment { shares_network: true, ..Default::default() };
    let state = target.state.as_ref();
    let host = target.host_config.as_ref();
    let labels = target.config.as_ref().and_then(|c| c.labels.as_ref());

    if engine_os != "linux" {
        out.blockers.push("The debug shell needs a Linux engine; Windows containers are not supported.".to_string());
    }
    if host.is_none() {
        out.blockers.push("The engine did not report this container's namespace settings.".into());
    }
    if labels.is_some_and(|l| l.contains_key(DEBUG_LABEL) || l.contains_key(crate::fs::HELPER_LABEL)) {
        out.blockers.push("This is a helper container of Container Desktop.".to_string());
    }
    if state.and_then(|s| s.paused) == Some(true) {
        out.blockers.push("The container is paused. Resume it first.".to_string());
    } else if state.and_then(|s| s.restarting) == Some(true) {
        out.blockers.push("The container is restarting. Try again when it is up.".to_string());
    } else if state.and_then(|s| s.running) != Some(true) {
        out.blockers.push("The container is not running. Start it first.".to_string());
    }

    let pid_mode = host.and_then(|h| h.pid_mode.as_deref()).unwrap_or_default();
    if pid_mode == "host" {
        out.blockers.push("The container shares the engine host's processes. A debug shell would see every process of the engine, so none is offered.".to_string());
    } else if pid_mode.starts_with("container:") || pid_mode.starts_with("service:") {
        out.blockers.push("The container shares the processes of another container. Open the debug shell on that container.".to_string());
    }

    let network = host.and_then(|h| h.network_mode.as_deref()).unwrap_or_default();
    if network == "host" || network.starts_with("container:") {
        out.shares_network = false;
        out.notes.push("The container uses the engine host's network or another container's network. The helper will use an isolated network instead.".to_string());
    } else {
        out.notes.push("The helper shares the container's network.".into());
    }
    if host.and_then(|h| h.privileged) == Some(true) {
        out.blockers.push("Debug shells are not supported on privileged containers.".to_string());
    }
    out.notes.push("The helper runs as root with SYS_PTRACE in the container's process namespace. It has access to the workload and its mounts, including any shared folders. Closing the shell removes the helper, not changes made to the workload.".to_string());
    out
}

fn helper_image(image: &str) -> String {
    let image = image.trim();
    if image.is_empty() { DEFAULT_DEBUG_IMAGE.to_string() } else { image.to_string() }
}

/// The helper: unprivileged, no host mounts or namespaces, limited, and gone when its process ends.
fn helper_body(target_id: &str, target_name: &str, image: &str, shares_network: bool) -> bm::ContainerCreateBody {
    let labels = HashMap::from([(DEBUG_LABEL.to_string(), target_id.to_string()), (NAME_LABEL.to_string(), target_name.to_string())]);
    bm::ContainerCreateBody {
        image: Some(image.to_string()),
        user: Some("0".into()),
        entrypoint: Some(vec!["sleep".to_string()]),
        cmd: Some(vec![MAX_LIFETIME_SECS.to_string()]),
        labels: Some(labels),
        host_config: Some(bm::HostConfig {
            pid_mode: Some(format!("container:{target_id}")),
            network_mode: Some(if shares_network { format!("container:{target_id}") } else { "none".to_string() }),
            cap_add: Some(vec!["SYS_PTRACE".to_string()]),
            security_opt: Some(vec!["no-new-privileges".to_string()]),
            auto_remove: Some(true),
            memory: Some(MEMORY_LIMIT),
            pids_limit: Some(PIDS_LIMIT),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn helper_name(target_id: &str) -> String {
    let mut salt = [0u8; 2];
    let _ = getrandom::fill(&mut salt);
    format!("cd-debug-{}-{:02x}{:02x}", cd_models::short_id(target_id), salt[0], salt[1])
}

fn said(e: DockerError) -> anyhow::Error {
    match e {
        DockerError::DockerResponseServerError { message, .. } => anyhow!(message),
        other => anyhow!("{other}"),
    }
}

async fn image_present(engine: &Engine, image: &str) -> Result<bool> {
    match engine.docker().inspect_image(image).await {
        Ok(_) => Ok(true),
        Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => Ok(false),
        Err(e) => Err(said(e)),
    }
}

async fn inspect(engine: &Engine, container: &str) -> Result<bm::ContainerInspectResponse> {
    engine.docker().inspect_container(container, None::<qp::InspectContainerOptions>).await.map_err(said)
}

/// What a debug shell on `container` would do and whether it can open. Reads only; nothing is created.
pub async fn check(engine: &Engine, container: &str, image: &str) -> Result<DebugShellCheck> {
    valid_debug_image(image).map_err(|e| anyhow!(e))?;
    let image = helper_image(image);
    let target = inspect(engine, container).await?;
    let os = engine.info().await?.os;
    let mut assessment = assess(&target, &os);
    let present = image_present(engine, &image).await?;
    if !present {
        assessment.notes.insert(0, format!("{image} is not on this machine yet. It is pulled first, which needs network access to its registry."));
    }
    Ok(DebugShellCheck {
        container: target.id.unwrap_or_else(|| container.to_string()),
        image,
        image_present: present,
        ok: assessment.blockers.is_empty(),
        blockers: assessment.blockers,
        notes: assessment.notes,
        shares_network: assessment.shares_network,
    })
}

async fn remove(engine: &Engine, id: &str) {
    let opts = qp::RemoveContainerOptionsBuilder::default().force(true).v(true).build();
    let _ = engine.docker().remove_container(id, Some(opts)).await;
}

/// The last lines a helper printed, for an error message.
async fn log_tail(engine: &Engine, id: &str) -> String {
    use futures_util::StreamExt;
    let opts = qp::LogsOptionsBuilder::default().stdout(true).stderr(true).tail("5").build();
    let mut stream = engine.docker().logs(id, Some(opts));
    let mut text = String::new();
    while let Some(Ok(chunk)) = stream.next().await {
        text.push_str(&chunk.to_string());
    }
    text.trim().to_string()
}

fn start_failure(image: &str, e: anyhow::Error) -> anyhow::Error {
    let text = e.to_string();
    if text.contains("executable file not found") || text.contains("no such file or directory") {
        anyhow!("The helper image {image} has no sleep command, so it cannot be used. Pick another, such as busybox or alpine. ({text})")
    } else {
        e
    }
}

/// Starts the helper and opens a terminal in it. The helper is removed when the returned terminal ends or is closed.
pub async fn start<F, R>(
    engine: &Engine,
    container: &str,
    image: &str,
    session: String,
    cols: u16,
    rows: u16,
    report: R,
    emit: F,
) -> Result<Terminal>
where
    F: Fn(ExecOutput) + Send + Sync + 'static,
    R: Fn(PullProgress) + Send + Sync,
{
    valid_debug_image(image).map_err(|e| anyhow!(e))?;
    let image = helper_image(image);
    let target = inspect(engine, container).await?;
    let os = engine.info().await?.os;
    let assessment = assess(&target, &os);
    if let Some(blocker) = assessment.blockers.first() {
        return Err(anyhow!("{blocker}"));
    }
    let target_id = target.id.ok_or_else(|| anyhow!("Missing debug target container ID."))?;
    let target_name = target.name.as_deref().unwrap_or_default().trim_start_matches('/').to_string();

    if !image_present(engine, &image).await? {
        engine.registry_pull(&image, &report).await.map_err(|e| anyhow!("Could not pull the helper image {image}: {e}"))?;
    }

    let docker = engine.docker();
    let body = helper_body(&target_id, &target_name, &image, assessment.shares_network);
    let options = qp::CreateContainerOptionsBuilder::default().name(&helper_name(&target_id)).build();
    let helper = docker.create_container(Some(options), body).await.map_err(said)?.id;
    if let Err(e) = docker.start_container(&helper, None::<qp::StartContainerOptions>).await {
        remove(engine, &helper).await;
        return Err(start_failure(&image, said(e)));
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let alive = inspect(engine, &helper).await.ok().and_then(|i| i.state).and_then(|s| s.running).unwrap_or(false);
    if !alive {
        let tail = log_tail(engine, &helper).await;
        remove(engine, &helper).await;
        let tail = if tail.is_empty() { String::new() } else { format!(" ({tail})") };
        return Err(anyhow!("The helper stopped right away{tail}. Pick another helper image, such as busybox or alpine."));
    }

    let command = TerminalCommand {
        cmd: vec!["sh".to_string(), "-c".to_string(), ENTRY.to_string()],
        env: vec![format!("CD_TARGET_NAME={target_name}"), format!("CD_TARGET_ID={}", cd_models::short_id(&target_id))],
        working_dir: None,
    };
    let runtime = tokio::runtime::Handle::current();
    let cleanup_engine = engine.clone();
    let cleanup_id = helper.clone();
    let cleanup: crate::exec::CleanupFn = Box::new(move || {
        runtime.spawn(async move { remove(&cleanup_engine, &cleanup_id).await });
    });
    match Terminal::start_with(engine, &helper, session, cols, rows, command, Some(cleanup), emit).await {
        Ok(terminal) => Ok(terminal),
        Err(e) => {
            remove(engine, &helper).await;
            Err(anyhow!("The helper started, but its shell could not open: {e}. A helper image needs sh; busybox and alpine have it."))
        }
    }
}

/// Removes every debug helper: their shells cannot outlive the app, so any that is left was missed by a crash.
pub async fn sweep(engine: &Engine) {
    let filters = HashMap::from([("label".to_string(), vec![DEBUG_LABEL.to_string()])]);
    let opts = qp::ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
    let Ok(list) = engine.docker().list_containers(Some(opts)).await else { return };
    for helper in list {
        let Some(target) = helper.labels.as_ref().and_then(|l| l.get(DEBUG_LABEL)) else { continue };
        let prefix = format!("/cd-debug-{}-", cd_models::short_id(target));
        if helper.names.iter().flatten().any(|n| n.starts_with(&prefix)) {
            if let Some(id) = helper.id {
                remove(engine, &id).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(running: bool, pid_mode: &str, network: &str) -> bm::ContainerInspectResponse {
        bm::ContainerInspectResponse {
            id: Some("abc123def4567890".into()),
            name: Some("/web".into()),
            state: Some(bm::ContainerState { running: Some(running), ..Default::default() }),
            host_config: Some(bm::HostConfig {
                pid_mode: (!pid_mode.is_empty()).then(|| pid_mode.to_string()),
                network_mode: (!network.is_empty()).then(|| network.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn a_running_container_can_be_debugged() {
        let a = assess(&target(true, "", "bridge"), "linux");
        assert!(a.blockers.is_empty(), "{:?}", a.blockers);
        assert!(a.shares_network);
        assert!(a.notes.iter().any(|n| n.contains("SYS_PTRACE")), "the user is told what power the helper has");
    }

    #[test]
    fn containers_that_cannot_be_joined_safely_are_refused() {
        assert!(assess(&target(false, "", ""), "linux").blockers[0].contains("not running"));
        let mut paused = target(true, "", "");
        paused.state.as_mut().unwrap().paused = Some(true);
        assert!(assess(&paused, "linux").blockers[0].contains("paused"));
        assert!(assess(&target(true, "host", ""), "linux").blockers[0].contains("engine host's processes"));
        assert!(assess(&target(true, "container:other", ""), "linux").blockers[0].contains("another container"));
        assert!(assess(&target(true, "", ""), "windows").blockers[0].contains("Linux engine"));
        let mut privileged = target(true, "", "");
        privileged.host_config.as_mut().unwrap().privileged = Some(true);
        assert!(assess(&privileged, "linux").blockers[0].contains("privileged"));
        let mut helper = target(true, "", "");
        helper.config = Some(bm::ContainerConfig { labels: Some(HashMap::from([(DEBUG_LABEL.to_string(), "x".to_string())])), ..Default::default() });
        assert!(assess(&helper, "linux").blockers[0].contains("helper"));
    }

    #[test]
    fn the_engine_hosts_network_is_not_joined() {
        let a = assess(&target(true, "", "host"), "linux");
        assert!(a.blockers.is_empty());
        assert!(!a.shares_network);
        assert!(a.notes.iter().any(|n| n.contains("host's network")));
        let body = helper_body("abc", "web", "busybox", a.shares_network);
        assert_eq!(body.host_config.unwrap().network_mode.as_deref(), Some("none"));
    }

    #[test]
    fn the_helper_gets_no_host_access() {
        let body = helper_body("abc123", "web", "busybox:latest", true);
        let host = body.host_config.unwrap();
        assert_eq!(host.pid_mode.as_deref(), Some("container:abc123"));
        assert_eq!(host.network_mode.as_deref(), Some("container:abc123"));
        assert_eq!(host.cap_add, Some(vec!["SYS_PTRACE".to_string()]));
        assert_eq!(host.security_opt, Some(vec!["no-new-privileges".to_string()]));
        assert_eq!(host.auto_remove, Some(true));
        assert!(host.privileged.is_none() || host.privileged == Some(false));
        assert!(host.binds.is_none() && host.mounts.is_none() && host.devices.is_none() && host.device_requests.is_none());
        assert!(host.ipc_mode.is_none() && host.uts_mode.is_none() && host.userns_mode.is_none() && host.cgroupns_mode.is_none());
        assert!(host.memory.unwrap() > 0 && host.pids_limit.unwrap() > 0, "the helper is limited");
        assert_eq!(body.labels.unwrap()[DEBUG_LABEL], "abc123");
        assert_eq!((body.entrypoint, body.cmd), (Some(vec!["sleep".into()]), Some(vec![MAX_LIFETIME_SECS.to_string()])));
    }

    #[test]
    fn helpers_are_named_after_their_target() {
        let name = helper_name("abc123def4567890");
        assert!(name.starts_with("cd-debug-abc123def456-"), "{name}");
        assert!(cd_models::valid_object_name(&name));
    }

    #[test]
    fn the_default_helper_image_is_busybox() {
        assert_eq!(helper_image(" "), DEFAULT_DEBUG_IMAGE);
        assert_eq!(helper_image(" alpine:3 "), "alpine:3");
    }
}
