//! VMs on `cdsbx-vmm`: their description, launch, the guest link, attachment from a later invocation, and shutdown.

use super::{
    process::{Opened, Process, ProcessRef},
    restore::GuestRestoreRecord,
    snapshot::{CaptureContext, Snapshot, SnapshotKey},
};
use anyhow::{bail, ensure, Context, Result};
use nvx::{
    guest_restore::TransactionId,
    host::{
        config::{DiskCapture, NetworkConfig, RootConfig, UpperConfig, VmConfig},
        network::{Access, HostLoopback},
        runtime::{Runtime, RuntimeIdentity},
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{fs::DirBuilderExt, fs::OpenOptionsExt, net::UnixStream, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const CAPABILITY_LEN: usize = 32;
/// Disk identifiers that `cdsbx-init` looks the disks up by.
const DISTRO_ID: &str = "cdsbx-distro";
const SCRATCH_ID: &str = "cdsbx-scratch";
/// The scratch a VM without a private disk carries, so that every VM has the same devices as its template.
const DORMANT_SCRATCH: u64 = 1 << 30;

/// Creates `path` for this user alone, like NVX's private directories.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

/// A VM's private run directory.
#[derive(Debug, Clone)]
pub struct VmDir {
    path: PathBuf,
}

impl VmDir {
    pub fn open(path: &Path) -> Result<Self> {
        ensure!(path.is_dir(), "missing VM directory {}", path.display());
        Ok(Self { path: path.to_path_buf() })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Clone)]
pub struct VmOutputs {
    pub log: PathBuf,
    pub outcome: PathBuf,
    /// The guest link socket.
    pub endpoint: String,
    pub console: Option<String>,
}

#[derive(Clone)]
pub struct Capability([u8; CAPABILITY_LEN]);

impl Capability {
    pub fn as_bytes(&self) -> &[u8; CAPABILITY_LEN] {
        &self.0
    }
}

impl fmt::Debug for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Capability(..)")
    }
}

/// What `cdsbx-vmm` reads from `vm.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    kernel: PathBuf,
    initramfs: PathBuf,
    cmdline: String,
    cpus: u32,
    #[serde(rename = "memoryMiB")]
    memory_mib: u64,
    disks: Vec<DiskSpec>,
    shares: BTreeMap<String, ShareSpec>,
    restore: Option<PathBuf>,
    transaction: Option<String>,
    capture: Option<PathBuf>,
    owner: Option<u32>,
    network: Option<NetworkSpec>,
}

/// The egress policy that `cdsbx-vmm` enforces, as OpenVMM's NIC enforces it on Windows: a flow matching a `deny`
/// rule is blocked, otherwise one matching an `allow` rule passes, otherwise `egress` decides. Rules are NVX's native
/// rules: `CIDR`, `CIDR:PROTOCOL`, `CIDR:PROTOCOL:PORT` or `CIDR:PROTOCOL:FIRST-LAST`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkSpec {
    egress: String,
    allow: Vec<String>,
    deny: Vec<String>,
    /// `deny`, `outbound` or `allow`: whether the guest reaches the Mac's loopback through its gateway.
    host_loopback: String,
    /// The broker on the Mac's loopback, which the guest reaches at the gateway whatever the policy.
    proxy_port: Option<u16>,
    gateway: String,
}

fn network_spec(network: &NetworkConfig) -> Result<NetworkSpec> {
    let policy = &network.policy;
    let rules = policy.native_egress_rules().context("lowering the egress rules")?;
    let access = |a: Access| if a == Access::Allow { "allow" } else { "deny" }.to_string();
    Ok(NetworkSpec {
        egress: access(policy.egress),
        allow: rules.allow,
        deny: rules.deny,
        host_loopback: match policy.host_loopback {
            HostLoopback::Deny => "deny",
            HostLoopback::Outbound => "outbound",
            HostLoopback::Allow => "allow",
        }
        .into(),
        proxy_port: policy.proxy.map(|p| p.port),
        gateway: "10.0.0.1".into(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiskSpec {
    path: PathBuf,
    read_only: bool,
    id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareSpec {
    path: PathBuf,
    read_only: bool,
}

/// A VM ready to launch.
pub struct Prepared {
    dir: PathBuf,
    vmm: PathBuf,
    spec: Spec,
    capability: Capability,
    capture: Option<CaptureContext>,
}

/// A sparse file of `length` bytes that the guest sees as an empty disk.
fn sparse(path: &Path, length: u64) -> Result<()> {
    let file = File::options().write(true).create_new(true).mode(0o600).open(path)?;
    file.set_len(length)?;
    Ok(())
}

pub fn create(runtime: &Runtime, config: &VmConfig, snapshot: Option<&Snapshot>, dir: &VmDir) -> Result<Prepared> {
    if let Some(network) = &config.network {
        ensure!(
            network.guest_network.is_none(),
            "macOS microVMs use the default guest network 10.0.0.0/24"
        );
    }
    let dir = dir.path().to_path_buf();
    let (image, scratch, capture) = match &config.root {
        RootConfig::Layered(root) => {
            let scratch = match &root.upper {
                UpperConfig::Scratch { path, .. } => path.clone(),
                UpperConfig::Ram { .. } => {
                    let path = dir.join("dormant.scratch");
                    sparse(&path, snapshot.map_or(DORMANT_SCRATCH, |s| s.key().scratch_bytes))?;
                    path
                }
            };
            (root.image.clone(), scratch, None)
        }
        RootConfig::Blockless => {
            let boot = config.boot.as_ref().context("a blockless VM must be a capture")?;
            let capture = boot.capture.as_ref().context("a blockless VM must be a capture")?;
            let DiskCapture::Fresh { image, scratch } = &capture.disks else {
                bail!("macOS captures fresh disks only");
            };
            // The guest never reads these before it is saved; each restore attaches its own disks of these sizes.
            let image_path = dir.join("placeholder.image");
            let scratch_path = dir.join("dormant.scratch");
            sparse(&image_path, image.length)?;
            sparse(&scratch_path, scratch.length)?;
            let key = SnapshotKey {
                runtime: runtime.identity.clone(),
                processors: config.processors,
                memory_mib: config.memory_mib,
                image_bytes: image.length,
                scratch_bytes: scratch.length,
            };
            (image_path, scratch_path, Some(CaptureContext { key }))
        }
    };
    if let Some(snapshot) = snapshot {
        let key = snapshot.key();
        ensure!(
            key.processors == config.processors && key.memory_mib == config.memory_mib,
            "the template has other processors or memory than this VM"
        );
        let image_bytes = fs::metadata(&image)?.len();
        ensure!(image_bytes == key.image_bytes, "the template was captured with another image");
        let scratch_bytes = fs::metadata(&scratch)?.len();
        ensure!(scratch_bytes == key.scratch_bytes, "the template was captured with another disk size");
    }
    let shares = config
        .filesystem
        .iter()
        .flat_map(|plan| plan.children.iter().enumerate())
        .map(|(index, child)| {
            ensure!(!child.file, "macOS shares directories only");
            ensure!(
                child.denied.is_empty() && child.allowed.is_empty() && child.write.is_empty(),
                "macOS shares whole directories only"
            );
            Ok((index.to_string(), ShareSpec { path: child.root.clone(), read_only: !child.writable }))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let cmdline = match &config.boot {
        Some(boot) => format!("quiet loglevel=1 {}", boot.command_line),
        None => "quiet loglevel=1".into(),
    };
    let mut capability = [0; CAPABILITY_LEN];
    getrandom::fill(&mut capability).map_err(|e| anyhow::anyhow!("{e}"))?;
    let spec = Spec {
        kernel: runtime.kernel.clone(),
        initramfs: runtime.initramfs.clone(),
        cmdline,
        cpus: config.processors,
        memory_mib: config.memory_mib,
        disks: vec![
            DiskSpec { path: image, read_only: true, id: DISTRO_ID.into() },
            DiskSpec { path: scratch, read_only: false, id: SCRATCH_ID.into() },
        ],
        shares,
        restore: snapshot.map(Snapshot::state_dir),
        transaction: None,
        capture: capture.as_ref().map(|_| dir.join(super::snapshot::OPENVMM_DIR)),
        owner: Some(std::process::id()),
        network: config.network.as_ref().map(network_spec).transpose()?,
    };
    Ok(Prepared { dir, vmm: runtime.openvmm.clone(), spec, capability: Capability(capability), capture })
}

impl Prepared {
    pub fn capture_context(&self) -> Option<&CaptureContext> {
        self.capture.as_ref()
    }

    pub fn guest_restore_record(&self, transaction: TransactionId) -> Result<GuestRestoreRecord> {
        ensure!(self.spec.restore.is_some(), "only a restore has a guest-restore record");
        Ok(GuestRestoreRecord { transaction })
    }

    pub fn supply_activation_record(&mut self, record: &[u8]) -> Result<()> {
        ensure!(record.len() == 16, "invalid activation record");
        self.spec.transaction = Some(record.iter().map(|b| format!("{b:02x}")).collect());
        Ok(())
    }

    pub fn outputs(&self) -> VmOutputs {
        outputs(&self.dir)
    }
}

fn outputs(dir: &Path) -> VmOutputs {
    VmOutputs {
        log: dir.join("openvmm.log"),
        outcome: dir.join("outcome.json"),
        endpoint: dir.join("guest.sock").to_string_lossy().into_owned(),
        console: None,
    }
}

/// Never used on macOS: restores report readiness over the guest link.
pub struct ReadyListener;

impl ReadyListener {
    pub fn receive(&mut self, _: &Process, _: &mut Vec<u8>, _: usize, _: Duration) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub struct Launched {
    pub process: Process,
    pub outputs: VmOutputs,
    pub capability: Capability,
    pub ready: Option<ReadyListener>,
}

impl Launched {
    pub fn connect(&self, deadline: Instant) -> Result<Connection, ConnectionError> {
        connect(&self.outputs.endpoint, &self.process, deadline)
    }
}

pub fn spawn(prepared: Prepared) -> Result<Launched> {
    let spec = serde_json::to_vec_pretty(&prepared.spec)?;
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(prepared.dir.join("vm.json"))?
        .write_all(&spec)?;
    let log = File::options().append(true).create(true).mode(0o600).open(prepared.dir.join("openvmm.log"))?;
    let child = Command::new(&prepared.vmm)
        .arg(&prepared.dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        // Its own process group: a Ctrl-C at the terminal reaches the CLI, which stops the VM cleanly.
        .process_group(0)
        .spawn()
        .with_context(|| format!("starting {}", prepared.vmm.display()))?;
    Ok(Launched {
        process: Process::adopt(child)?,
        outputs: prepared.outputs(),
        capability: prepared.capability,
        ready: None,
    })
}

// ---- the guest link ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionErrorKind {
    TimedOut,
    Closed,
    Io,
}

#[derive(Debug)]
pub struct ConnectionError {
    kind: ConnectionErrorKind,
    message: String,
}

impl ConnectionError {
    fn new(kind: ConnectionErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }

    pub fn kind(&self) -> ConnectionErrorKind {
        self.kind
    }
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConnectionError {}

impl From<io::Error> for ConnectionError {
    fn from(error: io::Error) -> Self {
        let kind = match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ConnectionErrorKind::TimedOut,
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof => {
                ConnectionErrorKind::Closed
            }
            _ => ConnectionErrorKind::Io,
        };
        Self::new(kind, format!("guest link: {error}"))
    }
}

/// The host's end of the guest agent's link, through `cdsbx-vmm`.
pub struct Connection {
    stream: UnixStream,
}

fn remaining(deadline: Option<Instant>) -> Result<Option<Duration>, ConnectionError> {
    match deadline {
        None => Ok(None),
        Some(deadline) => {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ConnectionError::new(ConnectionErrorKind::TimedOut, "guest link deadline"));
            }
            Ok(Some(left))
        }
    }
}

impl Connection {
    pub fn send(&mut self, data: &[u8], deadline: Option<Instant>) -> Result<(), ConnectionError> {
        self.stream.set_write_timeout(remaining(deadline)?)?;
        self.stream.write_all(data)?;
        Ok(())
    }

    pub fn receive(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>, ConnectionError> {
        self.stream.set_read_timeout(remaining(deadline)?)?;
        let mut buffer = vec![0; 64 * 1024];
        let n = self.stream.read(&mut buffer)?;
        if n == 0 {
            return Err(ConnectionError::new(ConnectionErrorKind::Closed, "the guest link closed"));
        }
        buffer.truncate(n);
        Ok(buffer)
    }
}

fn connect(endpoint: &str, process: &Process, deadline: Instant) -> Result<Connection, ConnectionError> {
    loop {
        match UnixStream::connect(endpoint) {
            Ok(stream) => return Ok(Connection { stream }),
            Err(error) => {
                if process.has_exited()? {
                    return Err(ConnectionError::new(ConnectionErrorKind::Closed, "the VM exited"));
                }
                if Instant::now() >= deadline {
                    return Err(ConnectionError::new(
                        ConnectionErrorKind::TimedOut,
                        format!("cannot reach the guest link: {error}"),
                    ));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

// ---- named VMs: attachment from a later invocation ----

pub struct SavedVm {
    pub vm_dir: VmDir,
    pub endpoint: String,
    pub capability: [u8; CAPABILITY_LEN],
    pub process: ProcessRef,
    pub runtime: RuntimeIdentity,
}

pub struct Attached {
    pub process: Process,
    pub connection: Connection,
}

pub fn verify(saved: &SavedVm, runtime: &RuntimeIdentity) -> Result<Process> {
    ensure!(&saved.runtime == runtime, "the runtime changed since the VM started");
    match Process::open(&saved.process)? {
        Opened::Running(process) => Ok(process),
        Opened::Exited(_) => bail!("the VM is not running"),
    }
}

pub fn attach(saved: &SavedVm, runtime: &Runtime, deadline: Instant) -> Result<Attached> {
    let process = verify(saved, &runtime.identity)?;
    ensure!(
        Path::new(&saved.endpoint) == saved.vm_dir.path().join("guest.sock"),
        "the VM's link is not in its directory"
    );
    let connection = connect(&saved.endpoint, &process, deadline)?;
    Ok(Attached { process, connection })
}

// ---- requests to the VMM ----

/// Sends one request to the VMM of the VM in `dir` and returns its answer.
pub(crate) fn control(dir: &Path, request: serde_json::Value) -> Result<serde_json::Value> {
    let mut stream = UnixStream::connect(dir.join("control.sock")).context("cannot reach the VMM")?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(format!("{request}\n").as_bytes())?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    let answer: serde_json::Value = serde_json::from_str(&line).context("invalid VMM answer")?;
    if let Some(error) = answer.get("error").and_then(|e| e.as_str()) {
        bail!("VMM: {error}");
    }
    Ok(answer)
}

/// Makes this process the VM's owner: the VM ends when this process exits, as a claimed pool VM does.
pub(crate) fn adopt(dir: &Path) -> Result<()> {
    control(dir, serde_json::json!({"op": "owner", "pid": std::process::id()})).map(|_| ())
}

/// Lets the VM outlive the process that launched it, as a named VM does.
pub(crate) fn detach(dir: &Path) -> Result<()> {
    control(dir, serde_json::json!({"op": "detach"})).map(|_| ())
}

// ---- the end of a VM ----

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub category: Option<String>,
    pub status_code: Option<i64>,
    pub teardown_complete: Option<bool>,
    #[serde(default)]
    pub error: Option<String>,
}

pub(crate) fn read_report(path: &Path) -> Result<Option<Report>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).context("invalid outcome.json")?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub struct Stopped {
    pub self_exited: bool,
    pub forced: bool,
    pub report: Result<Option<Report>>,
}

/// Stops a VM: `graceful` asks the guest to shut down by `grace`; a VM still running then is stopped hard, by
/// `deadline` at the latest.
pub fn stop(
    process: &Process,
    outputs: &VmOutputs,
    graceful: impl FnOnce(Instant) -> bool,
    grace: Instant,
    deadline: Instant,
) -> Result<Stopped> {
    if process.has_exited()? {
        return Ok(Stopped { self_exited: true, forced: false, report: read_report(&outputs.outcome) });
    }
    let asked = graceful(grace);
    let mut forced = false;
    if !asked || process.wait(grace.max(Instant::now() + Duration::from_millis(10)))?.is_none() {
        forced = true;
        let dir = Path::new(&outputs.outcome).parent().map(Path::to_path_buf);
        if let Some(dir) = dir {
            let _ = control(&dir, serde_json::json!({"op": "kill"}));
        }
        if process.wait(deadline.min(Instant::now() + Duration::from_secs(5)))?.is_none() {
            process.kill()?;
        }
        ensure!(process.wait(deadline)?.is_some(), "cannot confirm exit of VM process {}", process.reference().pid);
    }
    Ok(Stopped { self_exited: false, forced, report: read_report(&outputs.outcome) })
}
