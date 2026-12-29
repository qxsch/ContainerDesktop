//! Demo backend for GPUs and the debug shell.
//!
//! `?gpu=none` plays an engine that has no GPU support, `?gpu=noruntime` one where the test container failed for want of
//! the NVIDIA toolkit, and `?gpu=nodevice` one with the toolkit but no working GPU. Without the parameter two GPUs are
//! ready: `shop-api-1` has the first to itself, `shop-web-1` and `grafana` share the second. On a Mac the engine has
//! none, and the Overview shows the Mac's own GPU, unless `?gpu=ready` plays a remote engine with GPUs.

use crate::demo::{arg_str, emit, ok, rnd, with, DemoEngine};
use base64::Engine as _;
use cd_models::*;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::Duration;

const MIB: u64 = 1 << 20;
const GPUS: [(&str, &str, u64); 2] = [("NVIDIA GeForce RTX 4090", "GPU-5c1d3a7e-0b2f-4c68-9a41-6e0d2f9b8a11", 24_564), ("NVIDIA GeForce RTX 4070 Ti", "GPU-91be47c2-7d35-4f0a-8c26-1a5e3d70f4c9", 12_282)];
const MAC_GPU: &str = "Apple M4 Pro (20 cores)";
const MAC_MEMORY: u64 = 48 << 30;
const SEEDED: [(&str, &str); 3] = [("shop-api-1", "0"), ("shop-web-1", "1"), ("grafana", "1")];
const DISTROLESS: &str = "distroless-api";
const SHELL_PREFIX: &str = "demo-debug-";
const NO_SHELL: &str = r#"OCI runtime exec failed: exec failed: unable to start container process: exec: "sh": executable file not found in $PATH"#;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Ready,
    Missing,
    NoRuntime,
    NoDevice,
}

fn mode_from(search: &str) -> Mode {
    match search.trim_start_matches('?').split('&').find_map(|p| p.strip_prefix("gpu=")) {
        Some("none") => Mode::Missing,
        Some("noruntime") => Mode::NoRuntime,
        Some("nodevice") => Mode::NoDevice,
        None if crate::platform::is_mac() => Mode::Missing,
        _ => Mode::Ready,
    }
}

fn search() -> String {
    let location = web_sys::window().and_then(|w| js_sys::Reflect::get(&w, &"location".into()).ok());
    location.and_then(|l| js_sys::Reflect::get(&l, &"search".into()).ok()).and_then(|s| s.as_string()).unwrap_or_default()
}

struct Shell {
    cwd: String,
    line: String,
}

#[derive(Default)]
struct State {
    /// The user asked for a test container, which finds out more than the engine's list of runtimes.
    forced: std::collections::HashSet<DemoEngine>,
    ticking: bool,
    phase: f64,
    shells: HashMap<String, Shell>,
    shell_seq: u32,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn now_ms() -> i64 {
    js_sys::Date::now() as i64
}

// ----- GPUs -----

fn devices() -> Vec<GpuDevice> {
    GPUS.iter().enumerate().map(|(i, (name, uuid, mib))| GpuDevice { index: i as u32, uuid: uuid.to_string(), name: name.to_string(), memory_total: mib * MIB }).collect()
}

fn engine_checks(runtime: bool) -> Vec<GpuCheck> {
    let mut checks = vec![
        GpuCheck::new("Engine system", GpuCheckState::Pass, "Linux (Ubuntu 24.04, WSL 2)."),
        GpuCheck::new("WSL 2", GpuCheckState::Info, "The engine runs in WSL 2, so its GPU is shared with Windows. Utilization and memory include Windows apps, and per-process usage is not reported."),
        GpuCheck::new("Engine API", GpuCheckState::Pass, "1.51 supports GPU requests."),
    ];
    checks.push(if runtime {
        GpuCheck::new("NVIDIA runtime", GpuCheckState::Pass, "The engine lists an NVIDIA runtime.")
    } else {
        GpuCheck::new("NVIDIA runtime", GpuCheckState::Warn, "The engine lists no NVIDIA runtime. GPUs may still work through the toolkit's hook or CDI.")
            .fix("Install the NVIDIA Container Toolkit in the engine's Linux system and run `nvidia-ctk runtime configure --runtime=docker`.")
    });
    checks
}

fn report_for(mode: Mode, forced: bool) -> GpuReport {
    let mut report = GpuReport { context: "default".into(), wsl: true, runtimes: vec!["runc".into()], ..Default::default() };
    let missing_toolkit = || {
        GpuCheck::new("Test container", GpuCheckState::Fail, r#"Error response from daemon: could not select device driver "" with capabilities: [[gpu compute utility]]"#)
            .fix("Install the NVIDIA Container Toolkit in the engine's Linux system; the engine has no GPU device driver.")
    };
    match mode {
        Mode::Ready => {
            report.runtimes = vec!["nvidia".into(), "runc".into()];
            report.checks = engine_checks(true);
            report.probed = true;
            report.status = GpuStatus::Ready;
            report.driver_version = "572.83".into();
            report.devices = devices();
            report.summary = format!("2 GPUs available: {}, {}.", GPUS[0].0, GPUS[1].0);
            report.checks.push(GpuCheck::new("Test container", GpuCheckState::Pass, "A container got 2 GPUs through the NVIDIA toolkit, driver 572.83."));
        }
        Mode::Missing if !forced => {
            report.checks = engine_checks(false);
            report.status = GpuStatus::NotDetected;
            report.summary = "No NVIDIA GPU runtime was found in this engine. Check again to try a test container.".into();
        }
        Mode::Missing | Mode::NoRuntime => {
            report.checks = engine_checks(false);
            report.probed = true;
            report.status = GpuStatus::NoRuntime;
            report.summary = "The engine has no GPU support: the NVIDIA container toolkit is not set up in it.".into();
            report.checks.push(missing_toolkit());
        }
        Mode::NoDevice => {
            report.runtimes = vec!["nvidia".into(), "runc".into()];
            report.checks = engine_checks(true);
            report.probed = true;
            report.status = GpuStatus::NoDevice;
            report.summary = "The NVIDIA toolkit is there, but the engine cannot reach a working GPU or driver.".into();
            report.checks.push(
                GpuCheck::new("Test container", GpuCheckState::Fail, "nvidia-container-cli: initialization error: WSL environment detected but no adapters were found")
                    .fix("Check that the NVIDIA driver is installed and working (nvidia-smi on the engine's machine) and that the engine can use the GPU."),
            );
        }
    }
    report
}

fn current_report() -> GpuReport {
    let engine = DemoEngine::current();
    let forced = state(|s| s.forced.contains(&engine));
    let mut report = GpuReport { checked_ms: now_ms(), context: engine.context().name, ..report_for(mode_from(&search()), forced) };
    if crate::platform::is_mac() {
        report.wsl = false;
        report.checks.retain(|c| c.title != "WSL 2");
        if !report.ready() {
            report.host = true;
            report.devices = vec![GpuDevice { index: 0, uuid: "mac-1".into(), name: MAC_GPU.into(), memory_total: MAC_MEMORY }];
        }
    }
    report
}

fn mac_sample(phase: f64) -> GpuSample {
    let wave = ((phase * 0.6).sin() + 1.0) / 2.0;
    GpuSample {
        index: 0,
        uuid: "mac-1".into(),
        name: MAC_GPU.into(),
        util_percent: Some(8.0 + 42.0 * wave + 3.0 * rnd()),
        mem_used: (2_100.0 + 1_900.0 * wave) as u64 * MIB,
        mem_total: MAC_MEMORY,
        ..Default::default()
    }
}

pub fn gpu_report(args: &Value) -> Result<String, String> {
    if args.get("force").and_then(Value::as_bool).unwrap_or(false) {
        state(|s| s.forced.insert(DemoEngine::current()));
    }
    ok(current_report())
}

pub(crate) fn seeded(container: &str) -> GpuRequest {
    if let Some((_, device)) = SEEDED.iter().find(|(name, _)| *name == container && current_report().ready()) {
        return GpuRequest { selection: GpuSelection::Devices(vec![device.to_string()]), ..Default::default() };
    }
    GpuRequest::default()
}

fn assignments() -> Vec<GpuAssignment> {
    if !current_report().ready() {
        return Vec::new();
    }
    with(|d| d.containers.iter().filter(|c| c.is_running()).filter_map(|c| {
        let request = d.configs.get(&c.id).map(|cfg| cfg.gpus.clone()).unwrap_or_else(|| seeded(&c.name));
        request.is_requested().then(|| GpuAssignment { id: c.id.clone(), name: c.name.clone(), request })
    }).collect())
}

pub fn container_gpu(args: &Value) -> Result<String, String> {
    let c = target(args)?;
    ok(with(|d| d.configs.get(&c.id).map(|cfg| cfg.gpus.clone())).unwrap_or_else(|| seeded(&c.name)))
}

fn samples(phase: f64) -> Vec<GpuSample> {
    GPUS.iter()
        .enumerate()
        .map(|(i, (name, uuid, mib))| {
            let wave = ((phase * (0.55 + 0.2 * i as f64) + i as f64 * 1.9).sin() + 1.0) / 2.0;
            let (util, used) = if i == 0 { (36.0 + 52.0 * wave + 3.0 * rnd(), 9_400.0 + 3_100.0 * wave) } else { (5.0 + 26.0 * wave + 2.0 * rnd(), 2_300.0 + 700.0 * wave) };
            GpuSample {
                index: i as u32,
                uuid: uuid.to_string(),
                name: name.to_string(),
                util_percent: Some(util.min(100.0)),
                mem_used: used as u64 * MIB,
                mem_total: mib * MIB,
                temp_c: Some(44.0 + 22.0 * wave * if i == 0 { 1.0 } else { 0.5 }),
                power_w: Some(if i == 0 { 70.0 + 260.0 * wave } else { 22.0 + 60.0 * wave }),
                power_limit_w: Some(if i == 0 { 450.0 } else { 285.0 }),
            }
        })
        .collect()
}

fn snapshot(ts_ms: i64) -> Option<GpuSnapshot> {
    let report = current_report();
    if !report.measurable() {
        return None;
    }
    let phase = state(|s| s.phase);
    let devices = if report.host { vec![mac_sample(phase)] } else { samples(phase) };
    Some(GpuSnapshot { endpoint: DemoEngine::current().context().endpoint, ts_ms, devices, assignments: assignments(), ..Default::default() })
}

fn tick() {
    state(|s| s.phase += 0.4);
    if let Some(snapshot) = snapshot(now_ms()) {
        emit(events::GPU, &snapshot);
    }
}

/// The heartbeat of the UI: the first one starts the measurements, with a short history so that charts are not empty.
pub fn gpu_watch() -> Result<String, String> {
    let first = state(|s| !std::mem::replace(&mut s.ticking, true));
    if first {
        let now = now_ms();
        for back in (1..=100).rev() {
            state(|s| s.phase += 0.4);
            if let Some(snapshot) = snapshot(now - back * 2_000) {
                emit(events::GPU, &snapshot);
            }
        }
        leptos::prelude::set_interval(tick, Duration::from_secs(2));
    }
    ok(snapshot(now_ms()))
}

pub fn gpu_snapshot() -> Result<String, String> {
    ok(snapshot(now_ms()))
}

pub fn preflight(request: &GpuRequest) -> Result<(), String> {
    request.check_against(&current_report())
}

// ----- debug shell -----

fn target(args: &Value) -> Result<ContainerSummary, String> {
    let id = arg_str(args, "id");
    with(|d| d.containers.iter().find(|c| c.id == id || c.name == id).cloned()).ok_or_else(|| format!("No such container: {id}"))
}

fn helper_image(args: &Value) -> Result<String, String> {
    let image = arg_str(args, "image");
    valid_debug_image(&image)?;
    Ok(if image.trim().is_empty() { DEFAULT_DEBUG_IMAGE.to_string() } else { image.trim().to_string() })
}

fn image_present(image: &str) -> bool {
    let wanted = canonical_image(image);
    with(|d| d.images.iter().any(|i| i.repo_tags.iter().any(|t| canonical_image(t) == wanted)))
}

fn assess(container: &ContainerSummary, image: &str) -> DebugShellCheck {
    let mut check = DebugShellCheck { container: container.id.clone(), image: image.to_string(), image_present: image_present(image), shares_network: true, ..Default::default() };
    match container.state.as_str() {
        "running" => {}
        "paused" => check.blockers.push("The container is paused. Resume it first.".into()),
        "restarting" => check.blockers.push("The container is restarting. Try again when it is up.".into()),
        _ => check.blockers.push("The container is not running. Start it first.".into()),
    }
    check.ok = check.blockers.is_empty();
    check
}

pub fn debug_check(args: &Value) -> Result<String, String> {
    let image = helper_image(args)?;
    ok(assess(&target(args)?, &image))
}

fn b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text.as_bytes())
}

fn send(session: &str, text: &str, ended: bool) {
    emit(events::EXEC, &ExecOutput { session: session.into(), data: b64(text), ended, exit_code: ended.then_some(0) });
}

fn prompt(shell: &Shell) -> String {
    let path = if shell.cwd == "/" { "/proc/1/root".to_string() } else { format!("/proc/1/root{}", shell.cwd) };
    format!("[debug] {path} # ")
}

pub async fn debug_start(args: &Value) -> Result<String, String> {
    let engine = DemoEngine::current();
    let image = helper_image(args)?;
    let container = target(args)?;
    let check = assess(&container, &image);
    if let Some(blocker) = check.blockers.first() {
        return Err(blocker.clone());
    }
    if !check.image_present {
        crate::demo_create::ensure_image(engine, &image, false, args).await?;
    }
    crate::demo_create::sleep(250).await;
    if engine != DemoEngine::current() || !target(args)?.is_running() {
        return Err("The engine changed or the container stopped.".into());
    }
    let session = state(|s| {
        s.shell_seq += 1;
        let session = format!("{SHELL_PREFIX}{}", s.shell_seq);
        s.shells.insert(session.clone(), Shell { cwd: "/".into(), line: String::new() });
        session
    });
    let short: String = container.id.chars().take(12).collect();
    let banner = format!(
        "\x1b[1mDebug shell for {}\x1b[0m \x1b[2m({short})\x1b[0m\r\n  files      you are in the container root (also $TARGET)\r\n  processes  ps shows the container's processes\r\n  safety     changes to the target may persist after the helper is removed\r\n\r\n",
        container.name
    );
    let first = state(|s| s.shells.get(&session).map(prompt)).unwrap_or_default();
    send(&session, &format!("{banner}{first}"), false);
    ok(session)
}

/// Whether the session is one of the debug shells, which this module plays.
pub fn owns(session: &str) -> bool {
    session.starts_with(SHELL_PREFIX)
}

/// Whether the terminal of this container has no shell to start: the demo's distroless container.
pub fn lacks_shell(args: &Value) -> bool {
    !args.get("sandbox_id").is_some_and(Value::is_string) && target(args).is_ok_and(|c| c.name == DISTROLESS)
}

/// The engine starts the terminal anyway: the error is the terminal's output, and the session ends with code 127.
pub fn exec_without_shell() -> Result<String, String> {
    let session = state(|s| {
        s.shell_seq += 1;
        format!("demo-noshell-{}", s.shell_seq)
    });
    let later = session.clone();
    leptos::task::spawn_local(async move {
        crate::demo_create::sleep(150).await;
        emit(events::EXEC, &ExecOutput { session: later.clone(), data: b64(&format!("{NO_SHELL}\r\n")), ended: false, exit_code: None });
        crate::demo_create::sleep(80).await;
        emit(events::EXEC, &ExecOutput { session: later, data: String::new(), ended: true, exit_code: Some(127) });
    });
    ok(session)
}

const LISTINGS: [(&str, &str); 6] = [
    ("/", "dev  etc  home  proc  server  sys  tmp  usr  var"),
    ("/etc", "group  hostname  hosts  nsswitch.conf  os-release  passwd  resolv.conf  ssl"),
    ("/home", "nonroot"),
    ("/tmp", ""),
    ("/usr", "share"),
    ("/var", "lib"),
];

fn resolve(cwd: &str, path: &str) -> String {
    let mut parts: Vec<&str> = if path.starts_with('/') { Vec::new() } else { cwd.split('/').filter(|p| !p.is_empty()).collect() };
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

fn file(path: &str) -> Option<&'static str> {
    Some(match path {
        "/etc/os-release" => "PRETTY_NAME=\"Distroless\"\nNAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=\"12\"\nVERSION=\"Debian GNU/Linux 12 (bookworm)\"",
        "/etc/passwd" => "root:x:0:0:root:/root:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin",
        "/etc/hostname" => "3da062c1b9f4",
        _ => return None,
    })
}

/// What the fake shell answers to a line, and whether it ends the session.
fn run(shell: &mut Shell, line: &str) -> (String, bool) {
    let mut words = line.split_whitespace();
    let Some(command) = words.next() else { return (String::new(), false) };
    let rest: Vec<&str> = words.collect();
    let out = match command {
        "exit" | "logout" => return ("exit".to_string(), true),
        "help" => "Demo shell. Try: ls  cd  pwd  cat /etc/os-release  ps  netstat -ltn  whoami  exit".to_string(),
        "whoami" => "root".to_string(),
        "pwd" => prompt(shell).trim_start_matches("[debug] ").trim_end_matches(" # ").to_string(),
        "cd" => {
            let to = resolve(&shell.cwd, rest.first().copied().unwrap_or("/"));
            if LISTINGS.iter().any(|(path, _)| *path == to) {
                shell.cwd = to;
                String::new()
            } else {
                format!("sh: cd: can't cd to {}: No such file or directory", rest.first().copied().unwrap_or("/"))
            }
        }
        "ls" => {
            let arg = rest.iter().find(|a| !a.starts_with('-')).copied().unwrap_or(".");
            let path = resolve(&shell.cwd, arg);
            match LISTINGS.iter().find(|(p, _)| *p == path) {
                Some((_, listing)) => listing.to_string(),
                None if path == "/server" || file(&path).is_some() => arg.to_string(),
                None => format!("ls: {arg}: No such file or directory"),
            }
        }
        "cat" => match rest.first() {
            Some(arg) => file(&resolve(&shell.cwd, arg)).map(str::to_string).unwrap_or_else(|| format!("cat: can't open '{arg}': No such file or directory")),
            None => String::new(),
        },
        "ps" => "PID   USER     TIME  COMMAND\n    1 65532     0:03 /server --port=8080\n   17 root      0:00 sleep 3600\n   24 root      0:00 sh -c export TARGET=/proc/1/root PS1='[debug] \\w # '\n   31 root      0:00 sh\n   39 root      0:00 ps".to_string(),
        "netstat" => "Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State\ntcp        0      0 :::8080                 :::*                    LISTEN".to_string(),
        other => format!("sh: {other}: not found"),
    };
    (out.replace('\n', "\r\n"), false)
}

fn write(session: &str, data: &str) {
    if data.starts_with('\x1b') {
        return;
    }
    let mut echo = String::new();
    let mut lines: Vec<String> = Vec::new();
    let mut interrupted = false;
    state(|s| {
        let Some(shell) = s.shells.get_mut(session) else { return };
        for ch in data.chars() {
            match ch {
                '\r' | '\n' => lines.push(std::mem::take(&mut shell.line)),
                '\u{7f}' | '\u{8}' => {
                    if shell.line.pop().is_some() {
                        echo.push_str("\u{8} \u{8}");
                    }
                }
                '\u{3}' => {
                    shell.line.clear();
                    interrupted = true;
                }
                c if !c.is_control() => {
                    shell.line.push(c);
                    echo.push(c);
                }
                _ => {}
            }
        }
    });
    if interrupted {
        let p = state(|s| s.shells.get(session).map(prompt)).unwrap_or_default();
        send(session, &format!("^C\r\n{p}"), false);
        return;
    }
    if !echo.is_empty() {
        send(session, &echo, false);
    }
    for line in lines {
        let (out, exit) = state(|s| s.shells.get_mut(session).map(|shell| run(shell, line.trim()))).unwrap_or_default();
        if exit {
            state(|s| s.shells.remove(session));
            send(session, "\r\nexit\r\n", true);
            return;
        }
        let p = state(|s| s.shells.get(session).map(prompt)).unwrap_or_default();
        send(session, &format!("\r\n{}{p}", if out.is_empty() { String::new() } else { format!("{out}\r\n") }), false);
    }
}

pub fn exec(cmd: &str, args: &Value) -> Result<String, String> {
    let session = arg_str(args, "session");
    match cmd {
        "exec_write" => write(&session, &arg_str(args, "data")),
        "exec_stop" => {
            state(|s| s.shells.remove(&session));
        }
        _ => {}
    }
    ok(())
}

/// Commands this module plays; the rest of the demo backend does not know them.
pub fn handle(cmd: &str, args: &Value) -> Option<Result<String, String>> {
    Some(match cmd {
        "gpu_report" => gpu_report(args),
        "container_gpu" => container_gpu(args),
        "gpu_snapshot" => gpu_snapshot(),
        "gpu_watch" => gpu_watch(),
        "debug_shell_check" => debug_check(args),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell() -> Shell {
        Shell { cwd: "/".into(), line: String::new() }
    }

    #[test]
    fn the_address_picks_the_gpu_state() {
        assert_eq!(mode_from(""), Mode::Ready);
        assert_eq!(mode_from("?edition=full&gpu=none"), Mode::Missing);
        assert_eq!(mode_from("?gpu=noruntime"), Mode::NoRuntime);
        assert_eq!(mode_from("?gpu=nodevice"), Mode::NoDevice);
    }

    #[test]
    fn an_engine_without_the_toolkit_says_so_only_after_a_test_container() {
        let quiet = report_for(Mode::Missing, false);
        assert_eq!((quiet.status, quiet.probed), (GpuStatus::NotDetected, false));
        let forced = report_for(Mode::Missing, true);
        assert_eq!((forced.status, forced.probed), (GpuStatus::NoRuntime, true));
        assert!(forced.checks.iter().any(|c| c.state == GpuCheckState::Fail && !c.fix.is_empty()));
        assert!(report_for(Mode::Ready, false).ready() && !report_for(Mode::NoDevice, false).ready());
    }

    #[test]
    fn the_fake_shell_starts_in_the_container_root_and_can_move() {
        let mut shell = shell();
        assert_eq!(prompt(&shell), "[debug] /proc/1/root # ");
        assert_eq!(run(&mut shell, "cd etc"), (String::new(), false));
        assert_eq!(prompt(&shell), "[debug] /proc/1/root/etc # ");
        assert!(run(&mut shell, "cat os-release").0.contains("Distroless"));
        assert!(run(&mut shell, "cd /nowhere").0.contains("No such file"));
        assert_eq!(run(&mut shell, "exit").1, true);
    }

    #[test]
    fn paths_resolve_like_a_shell_does() {
        assert_eq!(resolve("/", "etc"), "/etc");
        assert_eq!(resolve("/etc", ".."), "/");
        assert_eq!(resolve("/etc", "/var/lib"), "/var/lib");
    }
}
