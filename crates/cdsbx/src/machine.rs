use crate::{policy::Attachment, ports::Ports, Config, Host, Input, Launch, Profile, Streams};
use anyhow::{bail, ensure, Context, Result};
use cdsbx_protocol::{Decoder, Exec, Message, Setup, ABI};
use nvx::{
    guest_restore::{GuestRestoreReady, TransactionId},
    host::{
        config::{
            BlockGeometry, Boot, Capacity, CaptureConfig, ConsoleAttachment, DiskCapture,
            Invariants, LayeredRoot, NetworkConfig, RootConfig, UpperConfig, VmConfig,
        },
        filesystem::{Bind, ExportChild, ExportPlan, Owner},
        network::{Access, NetworkPolicy},
        process::{Opened, Process},
        restore::{RestoreAction, RestoreInput, RestoreMachine},
        runtime::{
            probe_hypervisor, ArtifactIdentity, CompatibilityIdentity, Hypervisor, Runtime,
            RuntimeIdentity,
        },
        snapshot::{self, Snapshot},
        vm::{self, Connection, ConnectionErrorKind, Launched, VmDir, VmOutputs},
    },
    protocol::{
        root::{Journal, OverlayMode, RootImage},
        view::{MachineIdMode, View},
    },
};
#[cfg(windows)]
use std::io;
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(45);
pub(crate) enum Purpose<'a> {
    Capture,
    Build,
    Ephemeral,
    Pool(&'a str),
    Run,
}

pub(crate) fn probe() -> Result<()> {
    probe_hypervisor(Hypervisor::Whp).context("Windows Hypervisor Platform is unavailable")
}

pub(crate) fn random() -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(bytes)
}

// OpenVMM cannot retract native rules while running. A grant deadline or emergency
// block must therefore end the VM, including in a build or disposable run.
fn guard_egress(
    worker: &Process,
    marker: PathBuf,
    expiry: Option<time::OffsetDateTime>,
    lease: fs::File,
) -> Result<()> {
    let Opened::Running(process) = Process::open(worker.reference())? else {
        bail!("networked VM exited before the network guard was ready");
    };
    std::thread::Builder::new()
        .name("cdsbx-network-guard".into())
        .spawn(move || {
            let _lease = lease;
            loop {
                if !matches!(marker.try_exists(), Ok(false))
                    || expiry.is_some_and(|t| time::OffsetDateTime::now_utc() >= t)
                {
                    eprintln!(
                        "cdsbx: stopping VM: emergency network block or native grant expiration"
                    );
                    if let Err(e) = process.kill() {
                        eprintln!("cdsbx: cannot stop networked VM: {e}");
                    } else {
                        return;
                    }
                }
                match process.wait(Instant::now() + Duration::from_millis(100)) {
                    Ok(Some(_)) => return,
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("cdsbx: network guard lost VM status: {e}");
                        if let Err(err) = process.kill() {
                            eprintln!("cdsbx: cannot stop networked VM: {err}");
                        }
                        return;
                    }
                }
            }
        })?;
    Ok(())
}

pub(crate) struct Channel {
    link: Connection,
    decoder: Decoder,
}
impl Channel {
    pub fn new(link: Connection) -> Self {
        Self {
            link,
            decoder: Decoder::default(),
        }
    }
    pub fn send(&mut self, msg: Message, deadline: Instant) -> Result<()> {
        self.link.send(&msg.encode()?, Some(deadline))?;
        Ok(())
    }
    pub fn read(&mut self, deadline: Instant) -> Result<Option<Message>> {
        loop {
            if let Some(msg) = self.decoder.take()? {
                if let Message::Error(err) = msg {
                    bail!("guest: {err}")
                }
                return Ok(Some(msg));
            }
            match self.link.receive(Some(deadline)) {
                Ok(bytes) => self.decoder.push(&bytes)?,
                Err(e) if e.kind() == ConnectionErrorKind::TimedOut => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }
    fn hello(&mut self, deadline: Instant) -> Result<GuestRestoreReady> {
        self.send(Message::Hello(ABI.into()), deadline)?;
        let Some(Message::Ready(tx)) = self.read(deadline)? else {
            bail!("guest failed readiness handshake")
        };
        Ok(GuestRestoreReady {
            transaction: tx.map(TransactionId::from_bytes),
        })
    }
    pub fn request(&mut self, msg: Message, deadline: Instant) -> Result<()> {
        let stopping = matches!(msg, Message::Stop);
        self.send(msg, deadline)?;
        loop {
            match self.read(deadline)? {
                Some(Message::Ok) => return Ok(()),
                Some(Message::Exec(..) | Message::Port(..))
                    if stopping && Instant::now() < deadline => {}
                _ => bail!("missing guest acknowledgement"),
            }
        }
    }
    pub fn execute(
        &mut self,
        argv: &[String],
        io: &mut dyn Streams,
        ports: &mut Ports,
    ) -> Result<i32> {
        self.execute_controlled(argv, io, ports, || Ok(None), |_| Ok(()))
    }
    pub fn execute_controlled(
        &mut self,
        argv: &[String],
        io: &mut dyn Streams,
        ports: &mut Ports,
        mut freeze: impl FnMut() -> Result<Option<bool>>,
        mut applied: impl FnMut(bool) -> Result<()>,
    ) -> Result<i32> {
        ensure!(!argv.is_empty(), "missing guest command");
        let piped = io.stdin() && io.terminal().is_none();
        self.send(
            Message::Exec(
                0,
                Exec::Start {
                    argv: argv.to_vec(),
                    terminal: io.terminal(),
                    stdin: piped,
                },
            ),
            Instant::now() + TIMEOUT,
        )?;
        let mut feed = piped.then(Feed::new);
        let mut cancelled = None;
        let mut next = Instant::now() + Duration::from_millis(50);
        let mut pending = None;
        let mut paused = false;
        let mut exited = None;
        loop {
            for packet in ports.pump()? {
                self.send(packet, Instant::now() + TIMEOUT)?;
            }
            if pending.is_none() && cancelled.is_none() && Instant::now() >= next {
                next = Instant::now() + Duration::from_millis(50);
                if let Some(value) = freeze()? {
                    self.send(
                        Message::Freeze(value),
                        Instant::now() + Duration::from_secs(5),
                    )?;
                    pending = Some((value, Instant::now() + TIMEOUT));
                }
            }
            if let Some((_, deadline)) = pending {
                ensure!(
                    Instant::now() < deadline,
                    "pause/resume acknowledgement timed out"
                );
            }
            let blocked = paused || matches!(pending, Some((true, _)));
            if let Some(deadline) = cancelled {
                ensure!(
                    Instant::now() < deadline,
                    "guest did not cancel the command"
                );
            } else if let Some(event) = io.poll()?.and_then(|event| match event {
                // Piped input is data, never dropped: the guest holds it in the
                // pipe while the sandbox is paused.
                Input::Keys(_) | Input::Close if piped => Some(event),
                Input::Close => None,
                Input::Keys(bytes) if blocked && bytes == [3] => Some(Input::Cancel),
                Input::Cancel => Some(Input::Cancel),
                _ if blocked => None,
                other => Some(other),
            }) {
                let msg = match (event, feed.as_mut()) {
                    (Input::Keys(bytes), Some(feed)) => {
                        if let Err(e) = feed.push(bytes) {
                            let _ = self.send(
                                Message::Exec(0, Exec::Cancel),
                                Instant::now() + Duration::from_secs(5),
                            );
                            return Err(e);
                        }
                        None
                    }
                    (Input::Close, Some(feed)) => {
                        feed.close();
                        None
                    }
                    (Input::Keys(bytes), None) => Some(Exec::Input(bytes)),
                    (Input::Resize(c, r), _) => Some(Exec::Resize(c, r)),
                    (Input::Close, None) => None,
                    (Input::Cancel, _) => {
                        cancelled = Some(Instant::now() + Duration::from_secs(5));
                        Some(Exec::Cancel)
                    }
                };
                if let Some(msg) = msg {
                    self.send(
                        Message::Exec(0, msg),
                        Instant::now() + Duration::from_secs(5),
                    )?;
                }
            }
            if let (Some(feed), None) = (feed.as_mut(), cancelled) {
                feed.check(Instant::now())?;
                while let Some(msg) = feed.next(Instant::now()) {
                    self.send(Message::Exec(0, msg), Instant::now() + TIMEOUT)?;
                }
            }
            match self.read(
                Instant::now()
                    + Duration::from_millis(if ports.active() {
                        2
                    } else if io.terminal().is_some() || piped {
                        5
                    } else {
                        50
                    }),
            )? {
                None => continue,
                Some(Message::Port(id, packet)) => {
                    if let Some(close) = ports.receive(id, packet) {
                        self.send(close, Instant::now() + TIMEOUT)?;
                    }
                }
                Some(Message::Exec(0, data @ (Exec::Stdout(_) | Exec::Stderr(_)))) => {
                    match data {
                        Exec::Stdout(b) => io.output(false, &b)?,
                        Exec::Stderr(b) => io.output(true, &b)?,
                        _ => unreachable!(),
                    }
                    self.send(Message::Exec(0, Exec::Ack), Instant::now() + TIMEOUT)?;
                }
                Some(Message::Exec(0, Exec::Ack)) => match feed.as_mut() {
                    Some(feed) => feed.ack()?,
                    None => bail!("unexpected guest response"),
                },
                Some(Message::Exec(0, Exec::Error(err))) => {
                    bail!("guest: {}", Feed::explain(feed.as_ref(), err))
                }
                Some(Message::Exec(0, Exec::Exit(code))) if pending.is_some() => {
                    exited = Some(code)
                }
                Some(Message::Exec(0, Exec::Exit(code))) => return Ok(code),
                Some(Message::Ok) => {
                    paused = pending
                        .take()
                        .context("unsolicited pause acknowledgement")?
                        .0;
                    applied(paused)?;
                    if let Some(code) = exited {
                        return Ok(code);
                    }
                }
                _ => bail!("unexpected guest response"),
            }
        }
    }
}

/// At most this much piped input waits on the host for the guest to read it.
pub(crate) const MAX_QUEUED_INPUT: usize = 1024 * 1024;
const UNSUPPORTED_INPUT: &str =
    "this sandbox's runtime does not support piped stdin; restart the sandbox to update it";

/// Host side of piped stdin flow control (see `cdsbx_protocol::Exec`): splits
/// input into `CHUNK`s, keeps at most `WINDOW` of them unacknowledged, and
/// probes with an empty chunk so a guest that ignores `stdin` fails cleanly
/// instead of receiving `CloseInput`, which it cannot decode.
pub(crate) struct Feed {
    queue: VecDeque<u8>,
    inflight: usize,
    probe: Option<Instant>,
    confirmed: bool,
    close: bool,
    closed: bool,
}

impl Feed {
    pub fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            inflight: 0,
            probe: None,
            confirmed: false,
            close: false,
            closed: false,
        }
    }

    pub fn push(&mut self, bytes: Vec<u8>) -> Result<()> {
        ensure!(!self.close, "input after end of input");
        ensure!(
            self.queue.len() < MAX_QUEUED_INPUT,
            "the guest command is not reading its input (more than 1 MiB queued)"
        );
        self.queue.extend(bytes);
        Ok(())
    }

    pub fn close(&mut self) {
        self.close = true;
    }

    pub fn ack(&mut self) -> Result<()> {
        ensure!(self.inflight > 0, "unexpected guest input acknowledgement");
        self.inflight -= 1;
        self.confirmed = true;
        Ok(())
    }

    /// The next message to send to the guest, if the window allows one.
    pub fn next(&mut self, now: Instant) -> Option<Exec> {
        if self.probe.is_none() {
            self.probe = Some(now + TIMEOUT);
            self.inflight += 1;
            return Some(Exec::Input(Vec::new()));
        }
        if !self.queue.is_empty() && self.inflight < cdsbx_protocol::WINDOW {
            let size = self.queue.len().min(cdsbx_protocol::CHUNK);
            self.inflight += 1;
            return Some(Exec::Input(self.queue.drain(..size).collect()));
        }
        if self.close && !self.closed && self.confirmed && self.queue.is_empty() {
            self.closed = true;
            return Some(Exec::CloseInput);
        }
        None
    }

    /// Fails if the guest never acknowledged the probe.
    pub fn check(&self, now: Instant) -> Result<()> {
        ensure!(
            self.confirmed || self.probe.is_none_or(|deadline| now < deadline),
            UNSUPPORTED_INPUT
        );
        Ok(())
    }

    /// Explains a guest exec error, recognizing a guest without piped stdin.
    pub fn explain(feed: Option<&Self>, err: String) -> String {
        match feed {
            Some(feed) if !feed.confirmed && err == "unexpected exec input" => {
                UNSUPPORTED_INPUT.into()
            }
            _ => err,
        }
    }
}

pub(crate) fn stop(
    process: &Process,
    outputs: &VmOutputs,
    mut channel: Option<&mut Channel>,
) -> Result<()> {
    let grace = Instant::now()
        + if channel.is_some() {
            Duration::from_secs(15)
        } else {
            Duration::ZERO
        };
    let mut failure = None;
    let stopped = vm::stop(
        process,
        outputs,
        |d| {
            if let Some(link) = channel.as_mut() {
                match link.request(Message::Stop, d) {
                    Ok(()) => return true,
                    Err(e) => failure = Some(e),
                }
            }
            false
        },
        grace,
        grace + Duration::from_secs(15),
    )?;
    if let Some(e) = failure {
        return Err(e.context("stopping guest"));
    }
    ensure!(
        !stopped.forced,
        "guest did not exit cleanly; forced termination"
    );
    let report = stopped.report?.context("missing VM outcome")?;
    ensure!(
        report.status_code == Some(0) && report.teardown_complete == Some(true),
        "guest failed: {report:?}"
    );
    Ok(())
}

fn capture_diagnostics(dir: &Path) -> String {
    let outcome = fs::read_to_string(dir.join("outcome.json"))
        .map(|text| text.chars().take(4096).collect::<String>())
        .unwrap_or_else(|error| format!("<unavailable: {error}>"));
    let log = fs::read_to_string(dir.join("openvmm.log"))
        .map(|text| {
            text.lines()
                .rev()
                .take(24)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_else(|error| format!("<unavailable: {error}>"));
    format!("capture diagnostics:\noutcome.json:\n{outcome}\nopenvmm.log (last 24 lines):\n{log}")
}

pub(crate) struct Machine {
    pub dir: PathBuf,
    pub launched: Option<Launched>,
    pub channel: Option<Channel>,
    pub identity: RuntimeIdentity,
    pub mode: Launch,
    pub job: Option<Job>,
}

#[cfg(windows)]
pub(crate) type Job = std::os::windows::io::OwnedHandle;
#[cfg(not(windows))]
pub(crate) type Job = ();

// A live network grant must not outlast the listener: another process could acquire its port.
#[cfg(windows)]
fn bind_lifetime(process: &Process, name: Option<&str>) -> Result<Job> {
    use std::{
        os::windows::io::{AsRawHandle, FromRawHandle},
        ptr::null,
    };
    use windows_sys::Win32::{
        Foundation::{CompareObjectHandles, GetLastError, ERROR_ALREADY_EXISTS},
        System::{
            JobObjects::*,
            Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
                PROCESS_TERMINATE,
            },
        },
    };
    let verified = process.exit_handle()?.context("missing VM handle")?;
    let name = name.map(wide);
    // Both handles are owned locally. Compare the process objects before assigning the job.
    unsafe {
        let handle = OpenProcess(
            PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            process.reference().pid,
        );
        if handle.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let worker = Job::from_raw_handle(handle);
        ensure!(
            CompareObjectHandles(verified.as_raw_handle(), worker.as_raw_handle()) != 0,
            "VM process changed"
        );
        let raw = CreateJobObjectW(null(), name.as_ref().map_or(null(), |s| s.as_ptr()));
        if raw.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let existed = name.is_some() && GetLastError() == ERROR_ALREADY_EXISTS;
        let job = Job::from_raw_handle(raw);
        ensure!(!existed, "job name already in use");
        kill_on_close(&job, true)?;
        if AssignProcessToJobObject(raw, worker.as_raw_handle()) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(job)
    }
}

#[cfg(windows)]
fn kill_on_close(job: &Job, enabled: bool) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::JobObjects::*;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    if enabled {
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            std::mem::size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn kill_on_close(_: &Job, _: bool) -> Result<()> {
    bail!("Windows required")
}

#[cfg(not(windows))]
fn bind_lifetime(_: &Process, _: Option<&str>) -> Result<Job> {
    bail!("Windows required")
}

#[cfg(windows)]
fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain([0]).collect()
}

#[cfg(windows)]
pub(crate) fn acquire_job(name: &str) -> Result<Job> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::System::{
        JobObjects::OpenJobObjectW, SystemServices::JOB_OBJECT_QUERY,
    };
    // The pool holds the first handle until the claimant has opened this one.
    let handle = unsafe { OpenJobObjectW(JOB_OBJECT_QUERY, 0, wide(name).as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { Job::from_raw_handle(handle) })
}

#[cfg(not(windows))]
pub(crate) fn acquire_job(_: &str) -> Result<Job> {
    bail!("Windows required")
}

impl Drop for Machine {
    fn drop(&mut self) {
        if let Some(vm) = &self.launched {
            if !vm.process.has_exited().unwrap_or(false) {
                if let Err(e) = stop(&vm.process, &vm.outputs, self.channel.as_mut()) {
                    eprintln!("cdsbx cleanup: {e:#}");
                }
            }
            if vm.process.has_exited().unwrap_or(false) {
                self.channel.take();
                self.launched.take();
                if self.dir.exists() {
                    if let Err(e) = remove_run(&self.dir) {
                        eprintln!("cdsbx cleanup {}: {e}", self.dir.display());
                    }
                }
            }
        }
    }
}

pub(crate) fn remove_run(dir: &Path) -> Result<()> {
    let parent = dir.parent().context("no run directory")?;
    fs::remove_dir_all(dir)?;
    let ephemeral = parent.join("ephemeral.json");
    if ephemeral.try_exists()? {
        fs::remove_file(ephemeral)?;
    }
    fs::remove_dir(parent)?;
    Ok(())
}

impl Machine {
    pub fn detach_offline(&self) -> Result<()> {
        kill_on_close(self.job.as_ref().context("missing worker job")?, false)
    }
    pub fn channel(&mut self) -> Result<&mut Channel> {
        self.channel.as_mut().context("guest is disconnected")
    }
    pub fn shutdown(&mut self) -> Result<()> {
        let vm = self.launched.as_ref().context("not running")?;
        stop(&vm.process, &vm.outputs, self.channel.as_mut())
    }
    fn handshake(&mut self, mut restore: Option<RestoreMachine>, deadline: Instant) -> Result<()> {
        let vm = self.launched.as_mut().context("missing VM")?;
        if let Some(machine) = &mut restore {
            machine.input(RestoreInput::Spawned(vm.process.reference().clone()));
            while let Some(action) = machine.next_action() {
                let input = match action {
                    RestoreAction::Done => return Ok(()),
                    RestoreAction::Fail(error) => return Err(error.into()),
                    RestoreAction::AwaitReadyEvent => {
                        let mut bytes = vec![];
                        let listener = vm.ready.as_mut().context("missing restore listener")?;
                        while bytes.len() < 26
                            && listener.receive(
                                &vm.process,
                                &mut bytes,
                                26,
                                deadline.saturating_duration_since(Instant::now()),
                            )?
                        {
                            ensure!(Instant::now() < deadline, "restore timed out");
                        }
                        RestoreInput::ReadyEvent(bytes)
                    }
                    RestoreAction::Connect => {
                        self.channel = Some(Channel::new(vm.connect(deadline)?));
                        RestoreInput::Connected
                    }
                    RestoreAction::RequestReady => RestoreInput::GuestReady(
                        self.channel
                            .as_mut()
                            .context("no connection")?
                            .hello(deadline)?,
                    ),
                    _ => bail!("unsupported restore action"),
                };
                machine.input(input);
            }
            bail!("restore ended before readiness")
        }
        let mut link = Channel::new(vm.connect(deadline)?);
        ensure!(
            link.hello(deadline)?.transaction.is_none(),
            "unexpected restored guest"
        );
        self.channel = Some(link);
        Ok(())
    }
}

pub(crate) fn exports(mounts: &[crate::Mount]) -> Option<ExportPlan> {
    if mounts.is_empty() {
        return None;
    }
    Some(ExportPlan {
        owner: Owner::Vmm,
        children: mounts
            .iter()
            .map(|m| ExportChild {
                root: m.host.clone(),
                file: false,
                writable: m.writable,
                denied: vec![],
                allowed: vec![],
                write: vec![],
            })
            .collect(),
        binds: mounts
            .iter()
            .enumerate()
            .map(|(child, m)| Bind {
                child,
                source: String::new(),
                target: m.guest.clone(),
                read_only: !m.writable,
            })
            .collect(),
    })
}

fn geometry(length: u64) -> BlockGeometry {
    BlockGeometry {
        length,
        logical_block_size: 512,
        physical_block_size: 4096,
    }
}

impl Host {
    pub(crate) fn image(&self, profile: Profile) -> PathBuf {
        self.pack.join(format!("{}.erofs", profile.name()))
    }
    pub(crate) fn runtime(&self, profile: Profile, check: bool) -> Result<Runtime> {
        let sums: BTreeMap<String, String> = serde_json::from_slice(
            &fs::read(self.pack.join("runtime.json")).with_context(|| {
                format!(
                    "missing runtime at {}; run scripts\\cdsbx\\build.ps1",
                    self.pack.display()
                )
            })?,
        )?;
        let artifact = |name: &str| -> Result<ArtifactIdentity> {
            let digest = sums
                .get(name)
                .with_context(|| format!("missing {name} in runtime manifest"))?;
            let path = self.pack.join(name);
            ensure!(path.is_file(), "missing {}", path.display());
            if check {
                ensure!(
                    digest == &crate::hash(fs::File::open(path)?)?,
                    "integrity check failed for {name}"
                );
            }
            Ok(ArtifactIdentity::sha256(digest)?)
        };
        let kernel = if profile == Profile::Docker {
            "vmlinux-docker"
        } else {
            "vmlinux"
        };
        let image = artifact(&format!("{}.erofs", profile.name()))?;
        Ok(Runtime {
            openvmm: self.pack.join("openvmm.exe"),
            kernel: self.pack.join(kernel),
            initramfs: self.pack.join("initramfs.gz"),
            identity: RuntimeIdentity::new(
                artifact("openvmm.exe")?,
                artifact(kernel)?,
                artifact("initramfs.gz")?,
                CompatibilityIdentity::new(format!(
                    "{ABI}-{}",
                    image.as_str().trim_start_matches("sha256:")
                ))?,
            ),
            hypervisor: Hypervisor::Whp,
            cpu_profile: None,
            windows_breakaway: false,
            options: Default::default(),
        })
    }
    fn template(&self, config: &Config, network: bool) -> PathBuf {
        self.root.join("templates").join(format!(
            "{}-{}",
            config.template_key(),
            if network { "nic" } else { "offline" }
        ))
    }
    pub fn prepare(&self, profile: Profile, network: bool) -> Result<()> {
        self.prepare_config(
            &Config {
                profile,
                ..Default::default()
            },
            network,
        )
    }
    pub fn prepare_config(&self, config: &Config, network: bool) -> Result<()> {
        config.check_grants()?;
        ensure!(
            !config.lockdown || !network,
            "lockdown requires an offline template"
        );
        let clean = Config {
            profile: config.profile,
            resources: config.resources.clone(),
            image: config.image.clone(),
            ..Default::default()
        };
        self.doctor(config.profile)?;
        let path = self.template(config, network);
        let _lock = self.lock(&format!("prepare-{}-{network}", config.template_key()))?;
        let (mut vm, ctx) = self.launch(
            &clean,
            Launch::Cold,
            None,
            network.then(Attachment::capture),
            Purpose::Capture,
        )?;
        // The worker has to commit up to 8 GiB of RAM before exiting.
        let deadline = Instant::now() + Duration::from_secs(180);
        vm.channel()?.request(Message::Capture, deadline)?;
        let process = &vm.launched.as_ref().context("missing capture VM")?.process;
        let exited = process
            .wait(deadline)
            .context("waiting for template capture VM")?
            .with_context(|| format!("capture did not exit; {}", capture_diagnostics(&vm.dir)))?;
        snapshot::finish_capture(
            &VmDir::open(&vm.dir)?,
            &ctx.context("no capture context")?,
            &exited,
        )
        .with_context(|| capture_diagnostics(&vm.dir))?;
        let stage = vm.dir.join("template");
        vm::create_private_dir(&stage)?;
        for name in [
            snapshot::KEY_FILE,
            snapshot::DESCRIPTION_FILE,
            snapshot::OPENVMM_DIR,
        ] {
            fs::rename(vm.dir.join(name), stage.join(name))?;
        }
        Snapshot::open(&stage)?;
        let publish = self.lock_file(&format!("template-{}-{network}", config.template_key()))?;
        publish.lock()?;
        let previous = vm.dir.join("previous");
        if path.try_exists()? {
            fs::rename(&path, &previous)?;
        }
        if let Err(e) = fs::rename(stage, &path) {
            if previous.try_exists()? {
                fs::rename(previous, path)?;
            }
            return Err(e.into());
        }
        Ok(())
    }

    pub(crate) fn launch(
        &self,
        config: &Config,
        mode: Launch,
        disk: Option<(&Path, bool)>,
        network: Option<Attachment>,
        purpose: Purpose<'_>,
    ) -> Result<(Machine, Option<snapshot::CaptureContext>)> {
        config.validate_command()?;
        let capture = matches!(purpose, Purpose::Capture);
        let builder = matches!(purpose, Purpose::Build);
        let blocked = self.root.join("network.block");
        let lease = if !capture && (network.is_some() || !config.publish.is_empty()) {
            let file = self.lock_file("network-active")?;
            file.lock_shared()?;
            ensure!(!blocked.try_exists()?, "network emergency block is active");
            Some(file)
        } else {
            None
        };
        // A stock snapshot has the bundled disk geometry, not this image's.
        let mode = if config.image.is_some() {
            ensure!(
                matches!(mode, Launch::Auto | Launch::Cold),
                "managed images require cold or auto launch"
            );
            Launch::Cold
        } else {
            mode
        };
        let image = self.root_image(config)?;
        let profile = config.profile;
        let runtime = self.runtime(profile, false)?;
        let template = self.template(config, network.is_some());
        let read_lock = if matches!(mode, Launch::Auto | Launch::Restore) {
            let file = self.lock_file(&format!(
                "template-{}-{}",
                config.template_key(),
                network.is_some()
            ))?;
            file.lock_shared()?;
            Some(file)
        } else {
            None
        };
        let snapshot = match mode {
            Launch::Pool => bail!("no matching warm guest"),
            Launch::Cold => None,
            Launch::Auto if !template.try_exists()? => None,
            _ => {
                let snapshot = Snapshot::open(&template)
                    .context("open template; run cdsbx prepare for this profile and network")?;
                if snapshot.key().runtime() != &runtime.identity {
                    ensure!(
                        mode == Launch::Auto,
                        "runtime changed; run cdsbx prepare for this profile and network"
                    );
                    None
                } else {
                    Some(snapshot)
                }
            }
        };
        let memory = config.memory_mib();
        let cpus = config.cpus();
        let capacity = |boot| Capacity {
            boot,
            capacity: boot,
        };
        let capture_config = if capture {
            Some(CaptureConfig {
                disks: DiskCapture::Fresh {
                    image: geometry(image.metadata()?.len()),
                    scratch: geometry(config.disk_bytes()),
                },
                processors: capacity(cpus.into()),
                memory: capacity(memory),
                invariants: Invariants::new(),
            })
        } else {
            None
        };
        let spec = VmConfig {
            processors: cpus,
            memory_mib: memory,
            view: View {
                hostname: b"cdsbx".to_vec(),
                machine_id: MachineIdMode::Generated,
            },
            network: network.as_ref().map(|n| NetworkConfig {
                guest_network: None,
                policy: if capture {
                    NetworkPolicy::new(Access::Deny)
                } else {
                    n.policy.clone()
                },
            }),
            root: if capture {
                RootConfig::Blockless
            } else {
                RootConfig::Layered(LayeredRoot {
                    image,
                    format: RootImage::erofs(None),
                    gpt_first_partition_bound: None,
                    upper: match disk {
                        Some((p, _)) => UpperConfig::Scratch {
                            path: p.to_owned(),
                            journal: Journal::Allowed,
                        },
                        None => UpperConfig::Ram {
                            max_memory_percent: 50,
                        },
                    },
                    overlay: OverlayMode::TrustedLowers,
                })
            },
            filesystem: exports(&config.mounts),
            console: ConsoleAttachment::Disconnected,
            boot: snapshot.is_none().then_some(Boot {
                command_line: "nvx_sandbox=1".into(),
                memory_capacity_mib: None,
                capture: capture_config,
            }),
        };
        let cleanup = tempfile::tempdir_in(self.root.join("runs"))?;
        let dir = cleanup.path().join("vm");
        vm::create_private_dir(&dir)?;
        let mut prepared = vm::create(&runtime, &spec, snapshot.as_ref(), &VmDir::open(&dir)?)?;
        drop(read_lock);
        let context = prepared.capture_context().cloned();
        let restore = if snapshot.is_some() {
            let record = prepared.guest_restore_record(TransactionId::from_bytes(random()?))?;
            prepared.supply_activation_record(&record.encode())?;
            Some(RestoreMachine::new(&record))
        } else {
            None
        };
        let launched = vm::spawn(prepared)?;
        let _ = cleanup.keep();
        let mut machine = Machine {
            dir,
            launched: Some(launched),
            channel: None,
            identity: runtime.identity,
            mode: if restore.is_some() {
                Launch::Restore
            } else {
                Launch::Cold
            },
            job: None,
        };
        let name = if let Purpose::Pool(name) = purpose {
            Some(name)
        } else {
            None
        };
        machine.job = Some(bind_lifetime(
            &machine
                .launched
                .as_ref()
                .context("missing process")?
                .process,
            name,
        )?);
        if let Some(lease) = lease {
            let worker = &machine
                .launched
                .as_ref()
                .context("missing process")?
                .process;
            if let Some(network) = &network {
                network
                    .worker_pid
                    .set(worker.reference().pid)
                    .map_err(|_| anyhow::anyhow!("gateway already assigned to a VM"))?;
            }
            let expiry = network.as_ref().and_then(|a| a.native_expiry);
            guard_egress(worker, blocked, expiry, lease)?;
        }
        if matches!(purpose, Purpose::Ephemeral | Purpose::Build) {
            crate::store::track_ephemeral(&machine, profile)?;
        }
        let deadline = Instant::now() + TIMEOUT;
        if let Err(e) = machine.handshake(restore, deadline) {
            let log = fs::read_to_string(machine.dir.join("openvmm.log"))?;
            return Err(e.context(format!(
                "microVM startup failed: {}",
                log.lines().rev().take(8).collect::<Vec<_>>().join("\n")
            )));
        }
        if !capture {
            machine.channel()?.request(
                Message::Setup(Setup {
                    mounts: spec
                        .mapping_table()
                        .into_iter()
                        .map(|m| (m.source, m.target, m.read_only))
                        .collect(),
                    proxy: network.as_ref().and_then(|n| n.proxy),
                    policy_dns: network.as_ref().is_some_and(|n| n.policy_dns),
                    transparent: network.as_ref().is_some_and(|n| n.transparent),
                    trust_pem: network
                        .as_ref()
                        .map(|n| n.trust_pem.clone())
                        .unwrap_or_default(),
                    nic: network.is_some(),
                    dns: network.as_ref().and_then(|n| n.dns),
                    persistent: disk.is_some(),
                    format: disk.is_some_and(|(_, new)| new),
                    docker: profile == Profile::Docker && !builder,
                    builder,
                    import: config.workspace.is_some(),
                    git_clone: config.git_clone && config.workspace.is_some(),
                    env: {
                        let mut env = config.env.clone();
                        if let Some(network) = &network {
                            env.extend(network.env.clone());
                        }
                        env
                    },
                    user: config.user.clone(),
                    workdir: config.workdir.clone(),
                }),
                deadline,
            )?;
        }
        Ok((machine, context))
    }
}

#[cfg(test)]
mod tests {
    use super::{remove_run, Feed, MAX_QUEUED_INPUT, TIMEOUT};
    use cdsbx_protocol::{Exec, CHUNK, WINDOW};
    use std::{fs, time::Instant};

    fn drain(feed: &mut Feed, now: Instant, echoed: &mut Vec<u8>) -> usize {
        let mut closes = 0;
        while let Some(msg) = feed.next(now) {
            match msg {
                Exec::Input(b) => {
                    assert!(b.len() <= CHUNK);
                    echoed.extend(b);
                }
                Exec::CloseInput => closes += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
        closes
    }

    #[test]
    fn feed_probes_then_keeps_a_window_of_bounded_chunks() {
        let now = Instant::now();
        let mut feed = Feed::new();
        let input = (0..5 * CHUNK + 7).map(|i| i as u8).collect::<Vec<_>>();
        feed.push(input.clone()).unwrap();
        feed.close();
        let mut echoed = Vec::new();
        assert_eq!(drain(&mut feed, now, &mut echoed), 0);
        assert_eq!(echoed.len(), (WINDOW - 1) * CHUNK);
        let mut closes = 0;
        for _ in 0..16 {
            feed.ack().unwrap();
            closes += drain(&mut feed, now, &mut echoed);
            if closes > 0 {
                break;
            }
        }
        assert_eq!(closes, 1);
        assert_eq!(echoed, input);
        assert!(feed.next(now).is_none());
    }

    #[test]
    fn feed_never_closes_an_unconfirmed_guest_and_bounds_its_queue() {
        let now = Instant::now();
        let mut feed = Feed::new();
        feed.close();
        assert!(matches!(feed.next(now), Some(Exec::Input(b)) if b.is_empty()));
        assert!(feed.next(now).is_none());
        feed.check(now).unwrap();
        assert!(feed.check(now + TIMEOUT).is_err());
        assert_eq!(
            Feed::explain(Some(&feed), "unexpected exec input".into()),
            super::UNSUPPORTED_INPUT
        );
        feed.ack().unwrap();
        assert!(feed.ack().is_err());
        assert!(matches!(feed.next(now), Some(Exec::CloseInput)));
        assert_eq!(
            Feed::explain(Some(&feed), "unexpected exec input".into()),
            "unexpected exec input"
        );

        let mut feed = Feed::new();
        feed.push(vec![0; MAX_QUEUED_INPUT]).unwrap();
        assert!(feed.push(vec![0]).is_err());
    }

    #[test]
    fn remove_run_clears_ephemeral_tracking_file() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join(".tmp-run");
        let vm = parent.join("vm");
        fs::create_dir_all(&vm).unwrap();
        fs::write(parent.join("ephemeral.json"), "{}").unwrap();

        remove_run(&vm).unwrap();

        assert!(!parent.exists());
    }
}
