//! GPUs for containers on the selected engine: detection and compatibility checks, the device requests a new container
//! gets, and live measurements.
//!
//! Detection never touches the machine's hardware or settings. It reads the engine's `info`, and when the engine
//! looks capable, runs a short, unprivileged test container that only prints `nvidia-smi`'s device list. Measuring
//! uses one hidden, hardened helper with the same device access, which runs `nvidia-smi` once per sample.
//! Only NVIDIA GPUs (the NVIDIA container toolkit or CDI) are supported.

use crate::client::Engine;
use crate::exec::ExecResult;
use anyhow::{anyhow, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models::{
    GpuAssignment, GpuCheck, GpuCheckState as State, GpuDevice, GpuPath, GpuReport, GpuRequest, GpuSample, GpuSelection, GpuStatus,
    GPU_CAPABILITIES,
};
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const PROBE_FIELDS: &str = "index,uuid,name,memory.total,driver_version";
const SAMPLE_FIELDS: &str = "index,uuid,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit";
const MONITOR_NAME: &str = "cd-gpu-monitor";
pub(crate) const HELPER_KIND: &str = "gpu";
/// The oldest API with device requests (Docker 19.03).
const MIN_API: (u32, u32) = (1, 40);
const PROBE_TIMEOUT: Duration = Duration::from_secs(60);

/// The last report of every engine, so that later steps know which path worked.
fn reports() -> &'static Mutex<HashMap<String, GpuReport>> {
    static MAP: OnceLock<Mutex<HashMap<String, GpuReport>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn key(engine: &Engine) -> String {
    format!("{}|{}", engine.context, engine.endpoint)
}

/// The report made earlier for this engine, if any.
pub fn cached_report(engine: &Engine) -> Option<GpuReport> {
    reports().lock().unwrap().get(&key(engine)).cloned()
}

// ----- parsing nvidia-smi -----

/// A CSV field of `nvidia-smi`, without the units; `[N/A]` and `[Not Supported]` read as no value.
fn number(field: &str) -> Option<f64> {
    let field = field.trim();
    if field.is_empty() || field.starts_with('[') {
        return None;
    }
    field.parse().ok()
}

const MIB: f64 = 1_048_576.0;

fn mib(field: &str) -> u64 {
    (number(field).unwrap_or(0.0).max(0.0) * MIB) as u64
}

/// Splits one line of `nvidia-smi --format=csv`. `name` is the field that may hold commas, so `head` fields are taken
/// from the front, `tail` from the back and the rest is the name.
fn split_row(line: &str, head: usize, tail: usize) -> Option<(Vec<&str>, String, Vec<&str>)> {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    if parts.len() < head + 1 + tail {
        return None;
    }
    let name = parts[head..parts.len() - tail].join(", ");
    Some((parts[..head].to_vec(), name, parts[parts.len() - tail..].to_vec()))
}

/// The devices and the driver version from `nvidia-smi --query-gpu=index,uuid,name,memory.total,driver_version`.
pub fn parse_devices(output: &str) -> (Vec<GpuDevice>, String) {
    let mut driver = String::new();
    let devices = output
        .lines()
        .filter_map(|line| {
            let (head, name, tail) = split_row(line, 2, 2)?;
            let index = head[0].parse().ok()?;
            if driver.is_empty() && !tail[1].starts_with('[') {
                driver = tail[1].to_string();
            }
            Some(GpuDevice { index, uuid: head[1].to_string(), name, memory_total: mib(tail[0]) })
        })
        .collect();
    (devices, driver)
}

/// The measurements from `nvidia-smi --query-gpu=` [`SAMPLE_FIELDS`].
pub fn parse_samples(output: &str) -> Vec<GpuSample> {
    output
        .lines()
        .filter_map(|line| {
            // index, uuid, name | util, used, total, temp, power, limit
            let (head, name, tail) = split_row(line, 2, 6)?;
            Some(GpuSample {
                index: head[0].parse().ok()?,
                uuid: head[1].to_string(),
                name,
                util_percent: number(tail[0]).map(|v| v.clamp(0.0, 100.0)),
                mem_used: mib(tail[1]),
                mem_total: mib(tail[2]),
                temp_c: number(tail[3]),
                power_w: number(tail[4]),
                power_limit_w: number(tail[5]),
            })
        })
        .collect()
}

// ----- what failures mean -----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The engine has no device driver for GPUs: the NVIDIA container toolkit is not installed in it.
    DriverMissing,
    /// A CDI device was asked for that the engine has no spec for.
    CdiMissing,
    /// The toolkit is there, but the driver or the GPU is not usable.
    NoDevice,
    Other,
}

pub fn classify(message: &str) -> Failure {
    let text = message.to_ascii_lowercase();
    if text.contains("could not select device driver") || text.contains("no known gpu vendor") || text.contains("failed to discover gpu vendor") {
        Failure::DriverMissing
    } else if text.contains("cdi") && (text.contains("unresolvable") || text.contains("unknown") || text.contains("not found") || text.contains("no such")) {
        Failure::CdiMissing
    } else if ["nvidia-container-cli", "nvml", "nvidia-smi", "driver not loaded", "no cuda-capable", "libnvidia-ml", "no devices were found"]
        .iter()
        .any(|needle| text.contains(needle))
    {
        Failure::NoDevice
    } else {
        Failure::Other
    }
}

/// The engine's message for a container that asked for GPUs and could not start, in words that say what to do.
pub fn explain_start_error(e: anyhow::Error) -> anyhow::Error {
    let message = e.to_string();
    match classify(&message) {
        Failure::DriverMissing => anyhow!(
            "This engine cannot hand out GPUs: no NVIDIA container toolkit is installed in it. Install the toolkit in the engine's Linux system, or create the container without a GPU. ({message})"
        ),
        Failure::CdiMissing => anyhow!(
            "This engine has no CDI spec for that GPU. Generate one in the engine's Linux system with `nvidia-ctk cdi generate`, or create the container without a GPU. ({message})"
        ),
        Failure::NoDevice => anyhow!("The engine could not reach a working NVIDIA GPU or driver for the container. ({message})"),
        Failure::Other => e,
    }
}

// ----- device requests -----

fn cdi_name(id: &str) -> String {
    format!("nvidia.com/gpu={id}")
}

/// The device requests that give a new container its GPUs, or `None` when it has none.
pub fn device_requests(request: &GpuRequest) -> Option<Vec<bm::DeviceRequest>> {
    let all = request.selection == GpuSelection::All;
    match (request.path, &request.selection) {
        (_, GpuSelection::None) => None,
        (GpuPath::Cdi, selection) => {
            let ids = match selection {
                GpuSelection::Devices(ids) => ids.iter().map(|id| cdi_name(id)).collect(),
                GpuSelection::Count(n) => (0..*n).map(|i| cdi_name(&i.to_string())).collect(),
                _ => vec![cdi_name("all")],
            };
            Some(vec![bm::DeviceRequest { driver: Some("cdi".to_string()), device_ids: Some(ids), ..Default::default() }])
        }
        (GpuPath::Runtime, selection) => {
            // Like `--gpus`: `gpu` alone, or with the driver capabilities spelled out when more than the default is wanted.
            let mut capabilities = vec!["gpu".to_string()];
            if !request.capabilities.is_empty() {
                capabilities.extend(["compute".to_string(), "utility".to_string()]);
                capabilities.extend(request.capabilities.iter().filter(|c| GPU_CAPABILITIES.contains(&c.as_str())).cloned());
            }
            Some(vec![bm::DeviceRequest {
                driver: Some(String::new()),
                count: if all { Some(-1) } else if let GpuSelection::Count(n) = selection { Some(i64::from(*n)) } else { None },
                device_ids: if let GpuSelection::Devices(ids) = selection { Some(ids.clone()) } else { None },
                capabilities: Some(vec![capabilities]),
                options: None,
            }])
        }
    }
}

fn env_value<'a>(env: &'a [String], name: &str) -> Option<&'a str> {
    env.iter().find_map(|e| e.strip_prefix(name)?.strip_prefix('='))
}

/// The editor replaces the entire device request list. Only allow that for a single
/// NVIDIA request it can represent, never mixed devices, legacy runtimes or driver options.
pub(crate) fn editable(host: &bm::HostConfig, gpus: &GpuRequest) -> bool {
    if host.runtime.as_deref() == Some("nvidia") {
        return false;
    }
    let requests = host.device_requests.as_deref().unwrap_or_default();
    let [r] = requests else { return requests.is_empty() };
    if !gpus.is_requested() || r.options.as_ref().is_some_and(|o| !o.is_empty()) {
        return false;
    }
    match r.driver.as_deref().unwrap_or_default() {
        "cdi" => r.device_ids.iter().flatten().all(|id| id.starts_with("nvidia.com/gpu=")),
        "" | "nvidia" => r.capabilities.as_deref().is_some_and(|caps| {
            caps.len() == 1 && caps[0].iter().all(|c| matches!(c.as_str(), "gpu" | "compute" | "utility") || GPU_CAPABILITIES.contains(&c.as_str()))
        }),
        _ => false,
    }
}

/// The GPUs an existing container was given: its device requests, or the NVIDIA runtime with `NVIDIA_VISIBLE_DEVICES`.
/// For editing or duplicating a container, so that the new one gets the same GPUs.
pub fn request_from_container(host: Option<&bm::HostConfig>, env: &[String]) -> GpuRequest {
    for request in host.and_then(|h| h.device_requests.as_ref()).into_iter().flatten() {
        if request.driver.as_deref() == Some("cdi") {
            let ids: Vec<&str> = request.device_ids.iter().flatten().filter_map(|id| id.strip_prefix("nvidia.com/gpu=")).collect();
            if ids.is_empty() {
                continue;
            }
            let selection = if ids == ["all"] { GpuSelection::All } else { GpuSelection::Devices(ids.iter().map(|s| s.to_string()).collect()) };
            return GpuRequest { selection, capabilities: Vec::new(), path: GpuPath::Cdi };
        }
        let capabilities: Vec<String> = request.capabilities.iter().flatten().flatten().cloned().collect();
        if !capabilities.iter().any(|c| c == "gpu") {
            continue;
        }
        let ids = request.device_ids.clone().unwrap_or_default();
        let selection = match request.count {
            Some(-1) => GpuSelection::All,
            Some(n) if n > 0 => GpuSelection::Count(n as u32),
            _ if !ids.is_empty() => GpuSelection::Devices(ids),
            _ => continue,
        };
        let extra = capabilities.into_iter().filter(|c| GPU_CAPABILITIES.contains(&c.as_str())).collect();
        return GpuRequest { selection, capabilities: extra, path: GpuPath::Runtime };
    }
    if host.and_then(|h| h.runtime.as_deref()) == Some("nvidia") {
        let selection = match env_value(env, "NVIDIA_VISIBLE_DEVICES") {
            Some("all") => GpuSelection::All,
            Some("" | "none" | "void") | None => GpuSelection::None,
            Some(list) => GpuSelection::Devices(list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()),
        };
        return GpuRequest { selection, ..Default::default() };
    }
    GpuRequest::default()
}

// ----- the check -----

fn api_at_least(api: &str, min: (u32, u32)) -> Option<bool> {
    let (major, minor) = api.split_once('.')?;
    Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?) >= min)
}

/// A helper that only prints from `nvidia-smi`: no network, no capabilities, nothing mounted, read-only.
fn smi_body(request: &GpuRequest, cmd: Vec<String>, memory: i64) -> bm::ContainerCreateBody {
    bm::ContainerCreateBody {
        image: Some(crate::fs::BUSYBOX.to_string()),
        cmd: Some(cmd),
        env: Some(vec!["NVIDIA_DRIVER_CAPABILITIES=utility".to_string()]),
        labels: Some(HashMap::from([(crate::fs::HELPER_LABEL.to_string(), HELPER_KIND.to_string())])),
        host_config: Some(bm::HostConfig {
            device_requests: device_requests(request),
            network_mode: Some("none".to_string()),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec!["no-new-privileges".to_string()]),
            readonly_rootfs: Some(true),
            memory: Some(memory),
            pids_limit: Some(64),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn smi_command(fields: &str) -> Vec<String> {
    vec!["nvidia-smi".to_string(), format!("--query-gpu={fields}"), "--format=csv,noheader,nounits".to_string()]
}

fn all_gpus(path: GpuPath) -> GpuRequest {
    GpuRequest { selection: GpuSelection::All, capabilities: Vec::new(), path }
}

enum Probe {
    Devices(String),
    /// The engine refused or `nvidia-smi` failed; the message is what it said.
    Failed(String),
    /// The test could not be set up, such as the helper image being unavailable.
    Setup(String),
}

async fn remove(engine: &Engine, id: &str) {
    let opts = qp::RemoveContainerOptionsBuilder::default().force(true).v(true).build();
    let _ = engine.docker().remove_container(id, Some(opts)).await;
}

fn engine_said(e: bollard::errors::Error) -> String {
    match e {
        bollard::errors::Error::DockerResponseServerError { message, .. } => message,
        other => other.to_string(),
    }
}

/// Runs `nvidia-smi` once in a throwaway container that is given every GPU through `path`.
async fn run_probe(engine: &Engine, path: GpuPath) -> Probe {
    if let Err(e) = crate::fs::ensure_busybox(engine).await {
        return Probe::Setup(format!("The test container needs the busybox image, which could not be pulled: {e}"));
    }
    let docker = engine.docker();
    let body = smi_body(&all_gpus(path), smi_command(PROBE_FIELDS), 64 << 20);
    let created = match docker.create_container(None::<qp::CreateContainerOptions>, body).await {
        Ok(created) => created.id,
        Err(e) => return Probe::Failed(engine_said(e)),
    };
    let run = async {
        if let Err(e) = docker.start_container(&created, None::<qp::StartContainerOptions>).await {
            return Probe::Failed(engine_said(e));
        }
        let started = Instant::now();
        let code = loop {
            match docker.inspect_container(&created, None::<qp::InspectContainerOptions>).await {
                Ok(info) => {
                    let state = info.state.unwrap_or_default();
                    if state.running != Some(true) {
                        break state.exit_code.unwrap_or(0);
                    }
                }
                Err(e) => return Probe::Failed(engine_said(e)),
            }
            if started.elapsed() > PROBE_TIMEOUT {
                return Probe::Failed("nvidia-smi did not finish in time".to_string());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let opts = qp::LogsOptionsBuilder::default().stdout(true).stderr(true).build();
        let mut stream = docker.logs(&created, Some(opts));
        let (mut out, mut err) = (String::new(), String::new());
        while let Some(Ok(chunk)) = stream.next().await {
            match chunk {
                bollard::container::LogOutput::StdErr { message } => err.push_str(&String::from_utf8_lossy(&message)),
                other => out.push_str(&String::from_utf8_lossy(&other.into_bytes())),
            }
        }
        if code == 0 {
            Probe::Devices(out)
        } else {
            Probe::Failed(format!("{}{}", err.trim(), if err.trim().is_empty() { out.trim() } else { "" }))
        }
    };
    let result = tokio::time::timeout(PROBE_TIMEOUT + Duration::from_secs(5), run).await.unwrap_or_else(|_| Probe::Failed("the test took too long".to_string()));
    remove(engine, &created).await;
    result
}

fn driver_note(os_text: &str) -> Option<GpuCheck> {
    os_text.to_ascii_lowercase().contains("alpine").then(|| {
        GpuCheck::new("Engine system", State::Warn, format!("The engine runs on {os_text}. NVIDIA's driver libraries and container toolkit are built for glibc, so they usually do not work on Alpine (musl)."))
            .fix("Use an engine on a glibc Linux (Ubuntu, Debian, Fedora), such as Docker Desktop's WSL 2 engine or Docker Engine in a distribution.")
    })
}

/// How long a report stays valid when nobody asks to check again.
const REPORT_MAX_AGE_MS: i64 = 5 * 60 * 1000;

/// The report for this engine: the earlier one while it is recent, otherwise a new one. An engine found ready by a test
/// is tested again when its report is old, because it may not list a GPU runtime.
pub async fn status(engine: &Engine, force: bool) -> GpuReport {
    let earlier = cached_report(engine);
    if !force {
        if let Some(report) = earlier.as_ref().filter(|r| crate::stats::now_ms() - r.checked_ms < REPORT_MAX_AGE_MS) {
            return report.clone();
        }
    }
    let report = report(engine, force || earlier.is_some_and(|r| r.status == GpuStatus::Ready)).await;
    #[cfg(target_os = "macos")]
    let report = with_mac_gpu(engine, report).await;
    report
}

/// A local engine without a GPU still runs on a Mac that has one, which is what its Overview shows.
#[cfg(target_os = "macos")]
async fn with_mac_gpu(engine: &Engine, mut report: GpuReport) -> GpuReport {
    if report.ready() || !engine.endpoint.starts_with("unix://") {
        return report;
    }
    report.devices = crate::mac_gpu::devices().await;
    report.host = !report.devices.is_empty();
    if report.host {
        report.checks.push(GpuCheck::new("Mac GPU", State::Info, "The Overview shows this Mac's GPU. Linux containers cannot use it, because macOS gives virtual machines no access to it."));
    }
    finish(engine, report)
}

/// What the engine can do about GPUs. Without `force`, an engine that reports no NVIDIA runtime is not tested, so
/// machines without GPUs never start a test container on their own.
pub async fn report(engine: &Engine, force: bool) -> GpuReport {
    let mut report = GpuReport { context: engine.context.clone(), checked_ms: crate::stats::now_ms(), ..Default::default() };
    let info = match engine.docker().info().await {
        Ok(info) => info,
        Err(e) => {
            report.status = GpuStatus::Failed;
            report.summary = format!("The engine could not be asked: {e}");
            report.checks.push(GpuCheck::new("Engine", State::Fail, report.summary.clone()));
            return finish(engine, report);
        }
    };
    let api = engine.docker().version().await.ok().and_then(|v| v.api_version).unwrap_or_default();
    let os = info.os_type.clone().unwrap_or_default();
    let os_text = info.operating_system.clone().unwrap_or_default();
    let kernel = info.kernel_version.clone().unwrap_or_default();
    report.runtimes = info.runtimes.as_ref().map(|r| r.keys().cloned().collect()).unwrap_or_default();
    report.runtimes.sort();
    report.wsl = kernel.to_ascii_lowercase().contains("microsoft") || kernel.to_ascii_lowercase().contains("wsl");
    let nvidia_runtime = report.runtimes.iter().any(|r| r.contains("nvidia"));

    if os != "linux" {
        report.status = GpuStatus::Unsupported;
        report.summary = "This engine runs Windows containers, which cannot use GPUs the way Linux containers do.".to_string();
        report.checks.push(GpuCheck::new("Engine system", State::Fail, format!("The engine's operating system is {}.", if os.is_empty() { "unknown" } else { &os })));
        return finish(engine, report);
    }
    report.checks.push(GpuCheck::new("Engine system", State::Pass, format!("Linux{}.", if os_text.is_empty() { String::new() } else { format!(" ({os_text})") })));
    if report.wsl {
        report.checks.push(GpuCheck::new("WSL 2", State::Info, "The engine runs in WSL 2, so its GPU is shared with Windows. Utilization and memory include Windows apps, and per-process usage is not reported."));
    }
    match api_at_least(&api, MIN_API) {
        Some(false) => {
            report.status = GpuStatus::Unsupported;
            report.summary = format!("The engine's API ({api}) is too old for GPU requests; they need {}.{}.", MIN_API.0, MIN_API.1);
            report.checks.push(GpuCheck::new("Engine API", State::Fail, report.summary.clone()).fix("Update Docker Engine to 19.03 or newer."));
            return finish(engine, report);
        }
        _ => report.checks.push(GpuCheck::new("Engine API", State::Pass, if api.is_empty() { "Supports GPU requests.".to_string() } else { format!("{api} supports GPU requests.") })),
    }
    report.checks.push(if nvidia_runtime {
        GpuCheck::new("NVIDIA runtime", State::Pass, "The engine lists an NVIDIA runtime.")
    } else {
        GpuCheck::new("NVIDIA runtime", State::Warn, "The engine lists no NVIDIA runtime. GPUs may still work through the toolkit's hook or CDI.")
            .fix("Install the NVIDIA Container Toolkit in the engine's Linux system and run `nvidia-ctk runtime configure --runtime=docker`.")
    });
    if let Some(note) = driver_note(&os_text) {
        report.checks.push(note);
    }

    if !nvidia_runtime && !force {
        report.status = GpuStatus::NotDetected;
        report.summary = "No NVIDIA GPU runtime was found in this engine. Check again to try a test container.".to_string();
        return finish(engine, report);
    }

    report.probed = true;
    let mut outcome = run_probe(engine, GpuPath::Runtime).await;
    report.path = GpuPath::Runtime;
    if matches!(&outcome, Probe::Failed(m) if classify(m) == Failure::DriverMissing) {
        // The runtime path has no driver; CDI is the other way an engine can offer GPUs.
        let cdi = run_probe(engine, GpuPath::Cdi).await;
        if matches!(cdi, Probe::Devices(_)) {
            report.path = GpuPath::Cdi;
            outcome = cdi;
        }
    }
    match outcome {
        Probe::Devices(text) => {
            let (devices, driver) = parse_devices(&text);
            if devices.is_empty() {
                report.status = GpuStatus::NoDevice;
                report.summary = "The test container ran, but nvidia-smi listed no GPU.".to_string();
                report.checks.push(GpuCheck::new("GPU", State::Fail, report.summary.clone()).fix("Check the NVIDIA driver on the machine and that the GPU is enabled for the engine."));
            } else {
                report.status = GpuStatus::Ready;
                report.driver_version = driver;
                let names: Vec<String> = devices.iter().map(|d| d.name.clone()).collect();
                report.summary = format!("{} GPU{} available: {}.", devices.len(), if devices.len() == 1 { "" } else { "s" }, names.join(", "));
                report.checks.push(GpuCheck::new(
                    "Test container",
                    State::Pass,
                    format!("A container got {} GPU{} through {}, driver {}.", devices.len(), if devices.len() == 1 { "" } else { "s" }, if report.path == GpuPath::Cdi { "CDI" } else { "the NVIDIA toolkit" }, if report.driver_version.is_empty() { "unknown" } else { &report.driver_version }),
                ));
                report.devices = devices;
            }
        }
        Probe::Failed(message) => {
            let (status, title, fix) = match classify(&message) {
                Failure::DriverMissing => (GpuStatus::NoRuntime, "Test container", "Install the NVIDIA Container Toolkit in the engine's Linux system; the engine has no GPU device driver."),
                Failure::CdiMissing => (GpuStatus::NoRuntime, "Test container", "Generate a CDI spec in the engine's Linux system with `nvidia-ctk cdi generate`."),
                Failure::NoDevice => (GpuStatus::NoDevice, "Test container", "Check that the NVIDIA driver is installed and working (nvidia-smi on the engine's machine) and that the engine can use the GPU."),
                Failure::Other => (GpuStatus::Failed, "Test container", ""),
            };
            report.status = status;
            report.summary = match status {
                GpuStatus::NoRuntime => "The engine has no GPU support: the NVIDIA container toolkit is not set up in it.".to_string(),
                GpuStatus::NoDevice => "The NVIDIA toolkit is there, but the engine cannot reach a working GPU or driver.".to_string(),
                _ => "The test container could not finish.".to_string(),
            };
            report.checks.push(GpuCheck::new(title, State::Fail, message).fix(fix));
        }
        Probe::Setup(message) => {
            report.status = GpuStatus::Failed;
            report.summary = "The test container could not be set up.".to_string();
            report.checks.push(GpuCheck::new("Test container", State::Fail, message));
        }
    }
    finish(engine, report)
}

fn finish(engine: &Engine, report: GpuReport) -> GpuReport {
    reports().lock().unwrap().insert(key(engine), report.clone());
    report
}

// ----- live measurements -----

/// Measures the GPUs through one hidden helper container and finds which running containers were given GPUs.
pub struct Monitor {
    engine: Engine,
    helper: Option<String>,
    path: GpuPath,
    /// Container id → what it was given. A running container's devices cannot change, so each is inspected once.
    given: HashMap<String, GpuAssignment>,
}

impl Monitor {
    pub fn new(engine: Engine, path: GpuPath) -> Self {
        Self { engine, helper: None, path, given: HashMap::new() }
    }

    async fn helper(&mut self) -> Result<String> {
        if let Some(id) = &self.helper {
            return Ok(id.clone());
        }
        let docker = self.engine.docker();
        match docker.inspect_container(MONITOR_NAME, None::<qp::InspectContainerOptions>).await {
            Ok(info) => {
                let label = info.config.as_ref().and_then(|c| c.labels.as_ref()).and_then(|l| l.get(crate::fs::HELPER_LABEL));
                if label.map(String::as_str) != Some(HELPER_KIND) {
                    return Err(anyhow!("The name {MONITOR_NAME} is already in use by another container."));
                }
                let id = info.id.ok_or_else(|| anyhow!("Missing GPU monitor container ID"))?;
                if info.state.as_ref().and_then(|s| s.running).unwrap_or(false) {
                    self.helper = Some(id.clone());
                    return Ok(id);
                }
                remove(&self.engine, &id).await;
            }
            Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => {}
            Err(e) => return Err(e.into()),
        }
        crate::fs::ensure_busybox(&self.engine).await?;
        let mut body = smi_body(&all_gpus(self.path), vec!["sleep".to_string(), "86400".to_string()], 64 << 20);
        body.host_config.get_or_insert_default().auto_remove = Some(true);
        let opts = qp::CreateContainerOptionsBuilder::default().name(MONITOR_NAME).build();
        let created = docker.create_container(Some(opts), body).await.map_err(|e| anyhow!("{}", engine_said(e)))?;
        if let Err(e) = docker.start_container(&created.id, None::<qp::StartContainerOptions>).await {
            remove(&self.engine, &created.id).await;
            return Err(explain_start_error(anyhow!("{}", engine_said(e))));
        }
        self.helper = Some(created.id.clone());
        Ok(created.id)
    }

    /// One reading of every GPU.
    pub async fn sample(&mut self) -> Result<Vec<GpuSample>> {
        let helper = self.helper().await?;
        let cmd = smi_command(SAMPLE_FIELDS);
        let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
        let result: Result<ExecResult> = self.engine.exec_capture(&helper, &refs, None).await.and_then(ExecResult::ok);
        match result {
            Ok(out) => {
                let samples = parse_samples(&out.stdout_text());
                if samples.is_empty() {
                    return Err(anyhow!("nvidia-smi listed no GPU"));
                }
                Ok(samples)
            }
            Err(e) => {
                self.stop().await;
                Err(e)
            }
        }
    }

    /// The running containers that were given GPUs.
    pub async fn assignments(&mut self) -> Result<Vec<GpuAssignment>> {
        let running: Vec<(String, String)> = self.engine.containers().await?.into_iter().filter(|c| c.is_running()).map(|c| (c.id, c.name)).collect();
        let ids: HashSet<&str> = running.iter().map(|(id, _)| id.as_str()).collect();
        self.given.retain(|id, _| ids.contains(id.as_str()));
        for (id, name) in &running {
            if let Some(given) = self.given.get_mut(id) {
                given.name.clone_from(name);
                continue;
            }
            let info = match self.engine.docker().inspect_container(id, None::<qp::InspectContainerOptions>).await {
                Ok(info) => info,
                Err(bollard::errors::Error::DockerResponseServerError { status_code: 404, .. }) => continue,
                Err(e) => return Err(e.into()),
            };
            let env = info.config.as_ref().and_then(|c| c.env.as_deref()).unwrap_or_default();
            let request = request_from_container(info.host_config.as_ref(), env);
            self.given.insert(id.clone(), GpuAssignment { id: id.clone(), name: name.clone(), request });
        }
        let mut list: Vec<GpuAssignment> = self.given.values().filter(|a| a.request.is_requested()).cloned().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    /// Removes the helper. Measuring starts it again when needed.
    pub async fn stop(&mut self) {
        if let Some(id) = self.helper.take() {
            remove(&self.engine, &id).await;
        }
    }
}

impl Engine {
    /// What this engine can do about GPUs; see [`status`].
    pub async fn gpu_report(&self, force: bool) -> GpuReport {
        status(self, force).await
    }

    /// The GPUs an existing container was given, for duplicating or editing it.
    pub async fn container_gpus(&self, id: &str) -> Result<GpuRequest> {
        let info = self.docker().inspect_container(id, None::<qp::InspectContainerOptions>).await.map_err(|e| anyhow!("{}", engine_said(e)))?;
        let env = info.config.as_ref().and_then(|c| c.env.clone()).unwrap_or_default();
        Ok(request_from_container(info.host_config.as_ref(), &env))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICES: &str = "0, GPU-3a1b2c4d-1111-2222-3333-444455556666, NVIDIA GeForce RTX 4090, 24564, 560.35.03\n1, GPU-aaaaaaaa-1111-2222-3333-444455556666, NVIDIA RTX A2000, Laptop GPU, 8192, 560.35.03\n";

    #[test]
    fn devices_and_the_driver_are_read_from_nvidia_smi() {
        let (devices, driver) = parse_devices(DEVICES);
        assert_eq!(driver, "560.35.03");
        assert_eq!(devices.len(), 2);
        assert_eq!((devices[0].index, devices[0].name.as_str(), devices[0].memory_total), (0, "NVIDIA GeForce RTX 4090", 24564 * 1_048_576));
        assert_eq!(devices[0].uuid, "GPU-3a1b2c4d-1111-2222-3333-444455556666");
        assert_eq!(devices[1].name, "NVIDIA RTX A2000, Laptop GPU", "a name with a comma stays whole");
        assert!(parse_devices("").0.is_empty());
        assert!(parse_devices("Failed to initialize NVML: Driver/library version mismatch").0.is_empty());
    }

    #[test]
    fn samples_keep_what_is_missing_as_missing() {
        let text = "0, GPU-3a1b, NVIDIA GeForce RTX 4090, 37, 2048, 24564, 51, 78.50, 450.00\n1, GPU-aaaa, WSL GPU, 0, 640, 8192, [N/A], [Not Supported], [N/A]\n";
        let samples = parse_samples(text);
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].util_percent, Some(37.0));
        assert_eq!((samples[0].mem_used, samples[0].mem_total), (2048 * 1_048_576, 24564 * 1_048_576));
        assert_eq!((samples[0].temp_c, samples[0].power_w, samples[0].power_limit_w), (Some(51.0), Some(78.5), Some(450.0)));
        assert_eq!((samples[1].temp_c, samples[1].power_w, samples[1].power_limit_w), (None, None, None));
        assert_eq!(samples[1].util_percent, Some(0.0), "idle is a measurement, not a missing one");
        assert_eq!(samples[1].name, "WSL GPU");
        assert!(parse_samples("garbage").is_empty());
        assert_eq!(parse_samples("0, GPU-1, X, 250, 1, 2, 3, 4, 5")[0].util_percent, Some(100.0), "a reading past 100 is clamped");
    }

    #[test]
    fn engine_messages_say_what_is_missing() {
        assert_eq!(classify(r#"could not select device driver "" with capabilities: [[gpu]]"#), Failure::DriverMissing);
        assert_eq!(classify("failed to discover GPU vendor from CDI: no known GPU vendor found"), Failure::DriverMissing, "Docker 29 on an engine without the toolkit");
        assert_eq!(classify("CDI device injection failed: unresolvable CDI devices nvidia.com/gpu=all"), Failure::CdiMissing);
        assert_eq!(classify("nvidia-container-cli: initialization error: nvml error: driver not loaded"), Failure::NoDevice);
        assert_eq!(classify("Failed to initialize NVML: Driver/library version mismatch"), Failure::NoDevice);
        assert_eq!(classify("no space left on device"), Failure::Other);
        let text = explain_start_error(anyhow!(r#"could not select device driver "" with capabilities: [[gpu]]"#)).to_string();
        assert!(text.contains("NVIDIA container toolkit") && text.contains("could not select device driver"), "{text}");
        assert_eq!(explain_start_error(anyhow!("port is already allocated")).to_string(), "port is already allocated");
    }

    #[test]
    fn requests_become_the_engines_device_requests() {
        let wanted = |selection| GpuRequest { selection, ..Default::default() };
        assert!(device_requests(&GpuRequest::default()).is_none());

        let all = &device_requests(&wanted(GpuSelection::All)).unwrap()[0];
        assert_eq!((all.driver.as_deref(), all.count, all.device_ids.as_ref()), (Some(""), Some(-1), None));
        assert_eq!(all.capabilities, Some(vec![vec!["gpu".to_string()]]));

        let two = &device_requests(&wanted(GpuSelection::Count(2))).unwrap()[0];
        assert_eq!((two.count, two.device_ids.as_ref()), (Some(2), None));

        let some = &device_requests(&wanted(GpuSelection::Devices(vec!["0".into(), "GPU-1".into()]))).unwrap()[0];
        assert_eq!((some.count, some.device_ids.clone()), (None, Some(vec!["0".to_string(), "GPU-1".to_string()])), "ids and a count never go together");

        let mut video = wanted(GpuSelection::All);
        video.capabilities = vec!["video".into(), "root".into()];
        let caps = device_requests(&video).unwrap()[0].capabilities.clone().unwrap();
        assert_eq!(caps, vec![vec!["gpu", "compute", "utility", "video"]]);

        let cdi = GpuRequest { selection: GpuSelection::Devices(vec!["1".into()]), path: GpuPath::Cdi, ..Default::default() };
        let cdi = &device_requests(&cdi).unwrap()[0];
        assert_eq!((cdi.driver.as_deref(), cdi.device_ids.clone()), (Some("cdi"), Some(vec!["nvidia.com/gpu=1".to_string()])));
        let cdi_all = GpuRequest { selection: GpuSelection::All, path: GpuPath::Cdi, ..Default::default() };
        assert_eq!(device_requests(&cdi_all).unwrap()[0].device_ids, Some(vec!["nvidia.com/gpu=all".to_string()]));
        let cdi_two = GpuRequest { selection: GpuSelection::Count(2), path: GpuPath::Cdi, ..Default::default() };
        assert_eq!(device_requests(&cdi_two).unwrap()[0].device_ids, Some(vec!["nvidia.com/gpu=0".to_string(), "nvidia.com/gpu=1".to_string()]));
    }

    fn host(requests: Vec<bm::DeviceRequest>, runtime: Option<&str>) -> bm::HostConfig {
        bm::HostConfig { device_requests: (!requests.is_empty()).then_some(requests), runtime: runtime.map(String::from), ..Default::default() }
    }

    #[test]
    fn an_existing_containers_gpus_can_be_read_back() {
        for request in [
            GpuRequest { selection: GpuSelection::All, ..Default::default() },
            GpuRequest { selection: GpuSelection::Count(2), capabilities: vec!["video".into()], ..Default::default() },
            GpuRequest { selection: GpuSelection::Devices(vec!["0".into(), "GPU-1".into()]), ..Default::default() },
            GpuRequest { selection: GpuSelection::Devices(vec!["0".into()]), path: GpuPath::Cdi, ..Default::default() },
            GpuRequest { selection: GpuSelection::All, path: GpuPath::Cdi, ..Default::default() },
        ] {
            let sent = host(device_requests(&request).unwrap(), None);
            assert_eq!(request_from_container(Some(&sent), &[]), request, "{request:?}");
        }
        assert_eq!(request_from_container(None, &[]), GpuRequest::default());
        assert_eq!(request_from_container(Some(&host(vec![], None)), &[]), GpuRequest::default());
        // Device requests of other kinds are not GPUs.
        let other = bm::DeviceRequest { driver: Some("fpga".into()), count: Some(1), capabilities: Some(vec![vec!["fpga".into()]]), ..Default::default() };
        assert_eq!(request_from_container(Some(&host(vec![other], None)), &[]), GpuRequest::default());
    }

    #[test]
    fn the_nvidia_runtime_with_visible_devices_is_a_gpu_too() {
        let h = host(vec![], Some("nvidia"));
        let env = |v: &str| vec!["PATH=/bin".to_string(), format!("NVIDIA_VISIBLE_DEVICES={v}")];
        assert_eq!(request_from_container(Some(&h), &env("all")).selection, GpuSelection::All);
        assert_eq!(request_from_container(Some(&h), &env("0, 1")).selection, GpuSelection::Devices(vec!["0".into(), "1".into()]));
        assert_eq!(request_from_container(Some(&h), &env("void")).selection, GpuSelection::None);
        assert_eq!(request_from_container(Some(&h), &[]).selection, GpuSelection::None);
        assert_eq!(request_from_container(Some(&host(vec![], Some("runc"))), &env("all")).selection, GpuSelection::None);
    }

    #[test]
    fn api_versions_are_compared_by_number() {
        assert_eq!(api_at_least("1.56", MIN_API), Some(true));
        assert_eq!(api_at_least("1.40", MIN_API), Some(true));
        assert_eq!(api_at_least("1.39", MIN_API), Some(false));
        assert_eq!(api_at_least("2.0", MIN_API), Some(true));
        assert_eq!(api_at_least("", MIN_API), None);
    }

    #[test]
    fn the_test_and_monitor_helpers_have_no_privileges() {
        let body = smi_body(&all_gpus(GpuPath::Runtime), smi_command(SAMPLE_FIELDS), 64 << 20);
        let host = body.host_config.unwrap();
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
        assert_eq!((host.network_mode.as_deref(), host.readonly_rootfs), (Some("none"), Some(true)));
        assert!(host.privileged.is_none() && host.pid_mode.is_none() && host.binds.is_none() && host.mounts.is_none() && host.devices.is_none());
        assert_eq!(body.labels.unwrap()[crate::fs::HELPER_LABEL], HELPER_KIND, "hidden from the container list and swept on exit");
        assert_eq!(body.env, Some(vec!["NVIDIA_DRIVER_CAPABILITIES=utility".to_string()]));
    }

    #[test]
    fn alpine_engines_get_a_warning() {
        let note = driver_note("Container Desktop Backend (Alpine Linux 3.25, Docker 29.10.2)").unwrap();
        assert_eq!(note.state, State::Warn);
        assert!(note.detail.contains("glibc"));
        assert!(driver_note("Ubuntu 24.04 LTS").is_none());
    }
}
