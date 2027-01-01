use crate::{
    machine::{self, Channel, Machine, Purpose, TIMEOUT},
    policy::Gateway,
    ports::{PortChange, Ports},
    supervisor::{Command, Endpoint, Request, Server},
    Config, Host, Launch, Profile, PublishedPort, Streams,
};
use anyhow::{ensure, Context, Result};
use cdsbx_protocol::Message;
use nvx::host::{
    process::{Opened, Process, ProcessRef},
    runtime::RuntimeIdentity,
    vm::{self, SavedVm, VmDir, VmOutputs},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Stopped,
    Running,
    Paused,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Info {
    pub name: String,
    pub config: Config,
    pub memory_mib: u64,
    pub state: State,
    pub launch: Option<Launch>,
    pub pid: Option<u32>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Active {
    dir: PathBuf,
    endpoint: String,
    secret: Vec<u8>,
    process: ProcessRef,
    runtime: RuntimeIdentity,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Record {
    pub info: Info,
    #[serde(default)]
    generation: Option<[u8; 16]>,
    formatted: bool,
    pub active: Option<Active>,
    #[serde(default)]
    pub supervisor: Option<Endpoint>,
}

impl Record {
    pub fn change_ports(
        &mut self,
        dir: &Path,
        ports: &mut Ports,
        change: PortChange,
    ) -> Result<Vec<Message>> {
        let mut config = self.info.config.clone();
        match change {
            PortChange::Publish(port) => {
                let root = dir
                    .parent()
                    .and_then(Path::parent)
                    .context("invalid sandbox directory")?;
                ensure!(
                    !root.join("network.block").try_exists()?,
                    "network emergency block is active"
                );
                config.publish.push(port);
            }
            PortChange::Unpublish(host) => {
                let index = config
                    .publish
                    .iter()
                    .position(|p| p.host == host)
                    .context("port not published")?;
                config.publish.remove(index);
                config.publish_auth.remove(&host);
            }
        }
        config.validate_ports()?;
        // A new listener cannot accept until the save commits; keep an old one
        // available until its removal commits, so a failed save changes nothing.
        if let PortChange::Publish(port) = change {
            if self.info.state == State::Running {
                ports.add(port)?;
            }
        }
        let previous = std::mem::replace(&mut self.info.config, config);
        if let Err(e) = save(dir, self) {
            self.info.config = previous;
            if let PortChange::Publish(port) = change {
                ports.remove(port.host);
            }
            return Err(e);
        }
        Ok(match change {
            PortChange::Unpublish(host) => ports.remove(host),
            PortChange::Publish(_) => Vec::new(),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Slot {
    active: Active,
    job: String,
}

#[derive(Serialize, Deserialize)]
struct Ephemeral {
    profile: Profile,
    active: Active,
}

#[cfg(windows)]
pub(crate) fn protect(bytes: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into()?,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // DPAPI allocates the result with LocalAlloc and binds it to the signed-in user.
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let value = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Ok(value)
    }
}

#[cfg(not(windows))]
pub(crate) fn protect(_: &[u8], _: bool) -> Result<Vec<u8>> {
    anyhow::bail!("Windows DPAPI required")
}

pub(crate) fn disk(path: &Path, bytes: u64) -> Result<()> {
    let file = File::create_new(path)?;
    #[cfg(windows)]
    {
        use std::{os::windows::io::AsRawHandle, ptr::null_mut};
        use windows_sys::Win32::System::{Ioctl::FSCTL_SET_SPARSE, IO::DeviceIoControl};
        let mut returned = 0;
        if unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                null_mut(),
                0,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    file.set_len(bytes)?;
    Ok(())
}

fn recovery_copy(
    from: &Path,
    to: &Path,
    size: u64,
    id: &str,
    restore: bool,
    authorized: impl Fn() -> bool,
) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    ensure!(
        from.symlink_metadata()
            .context("Disk or recovery point missing")?
            .is_file(),
        "Expected a regular disk file"
    );
    let mut input = File::open(from)?;
    let mut output_len = size;
    if restore {
        ensure!(
            input.metadata()?.len() == size + id.len() as u64,
            "Invalid recovery point size"
        );
        input.seek(SeekFrom::Start(size))?;
        let mut saved = vec![0; id.len()];
        input.read_exact(&mut saved)?;
        ensure!(
            saved == id.as_bytes(),
            "Recovery point belongs to a different sandbox configuration"
        );
        input.rewind()?;
    } else {
        ensure!(input.metadata()?.len() == size, "Unexpected disk size");
        output_len += id.len() as u64;
    }
    let stage = tempfile::tempdir_in(to.parent().context("Missing sandbox directory")?)?;
    let path = stage.path().join("disk");
    disk(&path, output_len)?;
    let mut out = File::options().write(true).open(&path)?;
    let mut buf = vec![0; 1024 * 1024];
    let mut pos = 0;
    while pos < size {
        ensure!(authorized(), "Snapshot cancelled");
        let n = (size - pos).min(buf.len() as u64) as usize;
        input.read_exact(&mut buf[..n])?;
        if buf[..n].iter().any(|&b| b != 0) {
            out.seek(SeekFrom::Start(pos))?;
            out.write_all(&buf[..n])?;
        }
        pos += n as u64;
    }
    // Keep the identity trailer in the same atomic replacement as the snapshot.
    if !restore {
        out.seek(SeekFrom::Start(size))?;
        out.write_all(id.as_bytes())?;
    }
    out.sync_all()?;
    drop(out);
    ensure!(authorized(), "Snapshot cancelled");
    fs::rename(path, to)?;
    Ok(())
}

#[test]
fn recovery_is_bound_to_grant_and_never_publishes_partial_disks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let data = dir.path().join("data");
    let point = dir.path().join("point");
    fs::write(&data, b"before")?;
    recovery_copy(&data, &point, 6, "alice", false, || true)?;
    fs::write(&data, b"after!")?;
    assert!(recovery_copy(&point, &data, 6, "other", true, || true).is_err());
    assert!(recovery_copy(&point, &data, 6, "alice", true, || false).is_err());
    assert_eq!(fs::read(&data)?, b"after!");
    recovery_copy(&point, &data, 6, "alice", true, || true)?;
    assert_eq!(fs::read(&data)?, b"before");
    Ok(())
}

pub(crate) fn local_dir(path: &Path) -> Result<PathBuf> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(prefix)) = path.components().next() {
            ensure!(
                matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
                    && path.is_absolute(),
                "use an absolute local drive path, not a UNC, device or drive-relative path"
            );
        }
    }
    let full = path.canonicalize()?;
    ensure!(full.is_dir(), "not a directory: {}", path.display());
    #[cfg(windows)]
    {
        let local = PathBuf::from(
            full.to_str()
                .and_then(|s| s.strip_prefix(r"\\?\"))
                .context("local drive required")?,
        );
        ensure!(
            local.is_absolute() && local.canonicalize()? == full,
            "ambiguous Windows directory"
        );
        Ok(local)
    }
    #[cfg(not(windows))]
    Ok(full)
}

/// The folders of `runtime.liveMountPaths` as the disk has them: a link or junction resolves to where it leads, as the
/// folders that are shared do. A folder that cannot be resolved stays as written.
fn resolved_roots(roots: &[String]) -> Vec<String> {
    roots
        .iter()
        .map(|root| {
            local_dir(Path::new(root)).map_or_else(|_| root.clone(), |dir| dir.display().to_string())
        })
        .collect()
}

pub(crate) fn sort_mounts(mounts: &mut [crate::Mount]) {
    mounts.sort_by(|left, right| {
        left.guest
            .matches('/')
            .count()
            .cmp(&right.guest.matches('/').count())
            .then(left.guest.cmp(&right.guest))
    });
}

pub(crate) fn valid(name: &str) -> Result<()> {
    ensure!(
        (1..=48).contains(&name.len())
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'),
        "use a lowercase sandbox name (a-z, 0-9 or -, up to 48 characters)"
    );
    Ok(())
}

pub(crate) fn save(dir: &Path, record: &Record) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(&serde_json::to_vec(record)?)?;
    file.as_file().sync_all()?;
    file.persist(dir.join("state.json"))?;
    Ok(())
}

impl Active {
    fn validate_dir(&self, host: &Host) -> Result<()> {
        let parent = self.dir.parent().context("invalid run path")?;
        ensure!(
            self.dir.file_name().is_some_and(|name| name == "vm")
                && parent.parent() == Some(&host.root.join("runs"))
                && parent
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(".tmp")),
            "invalid run directory"
        );
        Ok(())
    }
    fn from_vm(machine: &Machine) -> Result<Self> {
        let vm = machine.launched.as_ref().context("not running")?;
        Ok(Self {
            dir: machine.dir.clone(),
            process: vm.process.reference().clone(),
            endpoint: vm.outputs.endpoint.clone(),
            runtime: machine.identity.clone(),
            secret: protect(vm.capability.as_bytes(), true)?,
        })
    }
    fn saved(&self) -> Result<SavedVm> {
        Ok(SavedVm {
            vm_dir: VmDir::open(&self.dir)?,
            endpoint: self.endpoint.clone(),
            process: self.process.clone(),
            capability: protect(&self.secret, false)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid credential length"))?,
            runtime: self.runtime.clone(),
        })
    }
    fn connect(&self, host: &Host, profile: Profile) -> Result<Channel> {
        let runtime = host.runtime(profile, false)?;
        Ok(Channel::new(
            vm::attach(&self.saved()?, &runtime, Instant::now() + TIMEOUT)?.connection,
        ))
    }
    fn stop(&self, host: &Host, profile: Profile) -> Result<()> {
        let Opened::Running(process) = Process::open(&self.process)? else {
            return Ok(());
        };
        let outputs = VmOutputs {
            endpoint: self.endpoint.clone(),
            log: self.dir.join("openvmm.log"),
            outcome: self.dir.join("outcome.json"),
            console: None,
        };
        let mut channel = self
            .connect(host, profile)
            .map_err(|err| eprintln!("cdsbx: cannot attach for shutdown: {err:#}"))
            .ok();
        machine::stop(&process, &outputs, channel.as_mut())
    }

    fn stop_for_reset(&self, host: &Host, profile: Profile) -> Result<()> {
        self.validate_dir(host)?;
        match self.stop(host, profile) {
            Ok(()) => Ok(()),
            Err(_) if matches!(Process::open(&self.process)?, Opened::Exited(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

pub(crate) fn track_ephemeral(machine: &Machine, profile: Profile) -> Result<()> {
    let active = Active::from_vm(machine)?;
    save_ephemeral(&active, profile)
}

fn save_ephemeral(active: &Active, profile: Profile) -> Result<()> {
    let parent = active.dir.parent().context("invalid ephemeral run path")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&serde_json::to_vec(&Ephemeral {
        profile,
        active: Active {
            dir: active.dir.clone(),
            endpoint: active.endpoint.clone(),
            secret: active.secret.clone(),
            process: active.process.clone(),
            runtime: active.runtime.clone(),
        },
    })?)?;
    file.as_file().sync_all()?;
    file.persist(parent.join("ephemeral.json"))?;
    Ok(())
}

pub use crate::supervisor::Guard;

pub(crate) struct OperationLock {
    _gate: File,
    _operation: File,
}

struct ResetAware<'a> {
    root: &'a Path,
    inner: &'a mut dyn Streams,
}
impl Streams for ResetAware<'_> {
    fn terminal(&self) -> Option<(u16, u16)> {
        self.inner.terminal()
    }
    fn stdin(&self) -> bool {
        self.inner.stdin()
    }
    fn background(&self) -> bool {
        self.inner.background()
    }
    fn poll(&mut self) -> Result<Option<crate::Input>> {
        if self.root.join("reset.requested").exists() {
            Ok(Some(crate::Input::Cancel))
        } else {
            self.inner.poll()
        }
    }
    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        self.inner.output(stderr, bytes)
    }
}

impl Host {
    pub(crate) fn lock_file(&self, key: &str) -> Result<File> {
        Ok(File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join("locks").join(key))?)
    }
    fn read_gate(&self) -> Result<File> {
        let gate = self.lock_file("reset")?;
        gate.lock_shared()?;
        ensure!(
            !self.root.join("reset.requested").exists(),
            "a full reset is in progress"
        );
        Ok(gate)
    }
    pub(crate) fn lock(&self, key: &str) -> Result<OperationLock> {
        let gate = self.read_gate()?;
        let operation = self.lock_file(key)?;
        operation.try_lock().context("sandbox busy")?;
        ensure!(
            !self.root.join("reset.requested").exists(),
            "a full reset is in progress"
        );
        Ok(OperationLock {
            _gate: gate,
            _operation: operation,
        })
    }
    pub(crate) fn resolve(&self, name: &str) -> Result<PathBuf> {
        valid(name)?;
        Ok(self.root.join("sessions").join(format!("vm-{name}")))
    }
    /// The error for a missing runtime pack: where it was looked for and how to point elsewhere.
    pub(crate) fn missing_pack(&self) -> String {
        format!(
            "runtime pack not found at {}; set CDSBX_RUNTIME to the folder that holds runtime.json",
            self.pack.display()
        )
    }
    /// Run creation checks and resolve local paths before presenting a configuration for approval.
    pub fn validate(&self, config: &mut Config) -> Result<()> {
        config.check_grants()?;
        config.validate_command()?;
        config.network.validate()?;
        let root = local_dir(&self.root)?;
        let pack = local_dir(&self.pack).with_context(|| self.missing_pack())?;
        if let Some(path) = &mut config.workspace {
            *path = local_dir(path)?;
            ensure!(
                !path.starts_with(&root),
                "workspace cannot be inside cdsbx state"
            );
            ensure!(
                !config
                    .mounts
                    .iter()
                    .any(|m| matches!(m.guest.as_str(), "/workspace" | "/mnt/cdsbx-input")),
                "conflicting workspace mount"
            );
        }
        sort_mounts(&mut config.mounts);
        let roots = resolved_roots(&config.mount_paths);
        for m in &mut config.mounts {
            m.host = local_dir(&m.host).context("invalid mount source")?;
            ensure!(
                m.host.is_dir() && m.host.parent().is_some(),
                "share an existing subdirectory, not a drive"
            );
            ensure!(
                cdsbx_spec::paths::allows(&roots, &m.host.to_string_lossy()),
                "{}",
                cdsbx_spec::paths::refusal(&config.mount_paths, &m.host.display().to_string())
            );
            ensure!(
                !root.starts_with(&m.host) && !m.host.starts_with(&root),
                "a mount must not expose cdsbx state"
            );
            ensure!(
                !pack.starts_with(&m.host) && !m.host.starts_with(&pack),
                "a mount must not expose the runtime"
            );
            ensure!(
                m.guest == "/workspace" || m.guest.starts_with("/mnt/"),
                "mount to /workspace or below /mnt"
            );
        }
        for (i, m) in config.mounts.iter().enumerate() {
            for other in &config.mounts[..i] {
                ensure!(
                    !Path::new(&m.guest).starts_with(&other.guest),
                    "overlapping mount targets"
                );
                ensure!(
                    !(m.host.starts_with(&other.host) || other.host.starts_with(&m.host))
                        || !(m.writable || other.writable),
                    "overlapping writable mount sources"
                );
            }
        }
        if let Some(plan) = machine::exports(&config.mounts) {
            plan.check(nvx::host::filesystem::ReservedTargets::CONTAINER_ROOT)?;
        }
        Ok(())
    }
    fn read(&self, name: &str) -> Result<Record> {
        let dir = self.resolve(name)?;
        let mut record: Record = serde_json::from_slice(
            &fs::read(dir.join("state.json"))
                .with_context(|| format!("cannot read sandbox {name}"))?,
        )?;
        if let Some(active) = &record.active {
            active.validate_dir(self)?;
            if matches!(Process::open(&active.process)?, Opened::Exited(_)) {
                record.info.state = State::Stopped;
                record.info.pid = None;
                record.supervisor = None;
            }
        }
        Ok(record)
    }
    pub fn inspect(&self, name: &str) -> Result<Info> {
        Ok(self.read(name)?.info)
    }
    /// The last `max` bytes of the VM log of sandbox `name`, starting at a line. Empty until the
    /// sandbox has started once.
    pub fn machine_log(&self, name: &str, max: u64) -> Result<String> {
        use std::io::{Read, Seek, SeekFrom};
        let dir = self.resolve(name)?;
        ensure!(
            dir.join("state.json").try_exists()?,
            "cannot read sandbox {name}"
        );
        let mut file = match File::open(dir.join("openvmm.log")) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(e.into()),
        };
        let start = file.metadata()?.len().saturating_sub(max);
        file.seek(SeekFrom::Start(start))?;
        let mut data = Vec::new();
        file.take(max).read_to_end(&mut data)?;
        let text = String::from_utf8_lossy(&data);
        // A cut can fall inside a line.
        Ok(match text.find('\n') {
            Some(i) if start > 0 => text[i + 1..].to_owned(),
            _ => text.into_owned(),
        })
    }
    pub fn list(&self) -> Result<Vec<Info>> {
        let mut all = Vec::new();
        for path in fs::read_dir(self.root.join("sessions"))? {
            let entry = path?;
            if let Some(name) = entry.file_name().to_string_lossy().strip_prefix("vm-") {
                all.push(self.inspect(name)?);
            }
        }
        all.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(all)
    }
    pub fn create(&self, name: &str, config: Config) -> Result<()> {
        self.create_snapshot(name, config, false)
    }
    /// Stage committed blobs without changing the user's index or checking out files on Windows.
    pub fn create_from_head(&self, name: &str, config: Config) -> Result<()> {
        ensure!(
            config.workspace.is_some() && !config.git_clone,
            "HEAD requires a workspace copy"
        );
        self.create_snapshot(name, config, true)
    }
    fn create_snapshot(&self, name: &str, mut config: Config, head: bool) -> Result<()> {
        let dir = self.resolve(name)?;
        let _lock = self.lock(&format!("vm-{name}"))?;
        let _images = config
            .image
            .as_ref()
            .map(|_| self.lock("profiles"))
            .transpose()?;
        if let Some(id) = &config.image {
            ensure!(
                self.list_images()?.contains(id),
                "profile image is no longer available"
            );
        }
        self.validate(&mut config)?;
        self.root_image(&config)?;
        ensure!(!dir.try_exists()?, "sandbox already exists");
        let stage = tempfile::tempdir_in(self.root.join("sessions"))?;
        if head {
            crate::workspace::stage_head(&config, stage.path())?;
        } else {
            crate::workspace::stage(&config, stage.path())?;
        }
        disk(&stage.path().join("data.ext4"), config.disk_bytes())?;
        let info = Info {
            name: name.into(),
            memory_mib: config.memory_mib(),
            config,
            state: State::Stopped,
            launch: None,
            pid: None,
        };
        let mut generation = [0; 16];
        getrandom::fill(&mut generation).map_err(|e| anyhow::anyhow!("instance identity: {e}"))?;
        save(
            stage.path(),
            &Record {
                info,
                generation: Some(generation),
                active: None,
                supervisor: None,
                formatted: false,
            },
        )?;
        fs::rename(stage.path(), dir)?;
        Ok(())
    }
    /// Retain the returned guard for networked, published or idle-managed VMs.
    /// Plain offline guests detach without a supervisor for backwards compatibility.
    pub fn start(&self, name: &str, mode: Launch) -> Result<Option<Guard>> {
        self.start_inner(name, mode, false, None)
    }
    /// Always supervise, including plain offline VMs, for parallel execs and live publishing.
    pub fn start_supervised(&self, name: &str, mode: Launch) -> Result<Guard> {
        self.start_inner(name, mode, true, None)?
            .context("missing sandbox supervisor")
    }
    pub fn start_checked(&self, name: &str, expected: &str) -> Result<Guard> {
        self.start_inner(name, Launch::Auto, true, Some(expected))?
            .context("missing sandbox supervisor")
    }
    fn start_inner(
        &self,
        name: &str,
        mode: Launch,
        supervised: bool,
        expected: Option<&str>,
    ) -> Result<Option<Guard>> {
        let dir = self.resolve(name)?;
        let lock = self.lock(&format!("vm-{name}"))?;
        let mut record = self.read(name)?;
        self.check_execution(&record, expected)?;
        ensure!(record.info.state == State::Stopped, "already running");
        if let Some(old) = record.active.take() {
            if old.dir.try_exists()? {
                machine::remove_run(&old.dir)?;
            }
        }
        let config = &record.info.config;
        config.check_grants()?;
        crate::credentials::inventory::ensure_usable(&config.network, &self.credentials())?;
        for m in &config.mounts {
            ensure!(local_dir(&m.host)? == m.host, "mount source changed");
        }
        let gateway = Gateway::for_config(self, config, Some(&dir))?;
        let server = if supervised
            || gateway.is_some()
            || !config.publish.is_empty()
            || config.idle_pause_secs.is_some()
            || config.idle_stop_secs.is_some()
        {
            let (server, endpoint) = Server::bind(config)?;
            record.supervisor = Some(endpoint);
            Some(server)
        } else {
            None
        };
        let mut boot = if !record.formatted {
            crate::workspace::with_import(config, &dir)?
        } else {
            config.clone()
        };
        if record.formatted {
            boot.workspace = None;
        }
        let (mut machine, _) = self.launch(
            &boot,
            mode,
            Some((&dir.join("data.ext4"), !record.formatted)),
            gateway.as_ref().map(Gateway::attachment),
            Purpose::Run,
        )?;
        let active = Active::from_vm(&machine)?;
        record.info.state = State::Running;
        record.info.launch = Some(machine.mode);
        record.info.pid = Some(active.process.pid);
        record.active = Some(active);
        record.formatted = true;
        save(&dir, &record)?;
        if let Some(server) = server {
            return Ok(Some(server.start(
                machine,
                gateway,
                lock,
                record,
                dir,
                self.root.join("reset.requested"),
            )?));
        }
        // Only a persisted, reattachable offline guest may outlive its creator.
        machine.detach_offline()?;
        machine.launched.take().context("lost process")?;
        Ok(None)
    }
    pub fn exec(&self, name: &str, argv: &[String], io: &mut dyn Streams) -> Result<i32> {
        self.exec_checked(name, argv, io, None)
    }
    /// Bind a grant to the persistent instance and its permissions, not a PID or reusable name.
    pub fn execution_id(&self, name: &str) -> Result<String> {
        self.instance_id(&self.read(name)?)
    }
    /// A single cold disk recovery point. Never roll back permissions, runtime or identity.
    pub fn recovery_checked(
        &self,
        name: &str,
        expected: &str,
        restore: bool,
        authorized: impl Fn() -> bool,
    ) -> Result<()> {
        let dir = self.resolve(name)?;
        let _lock = self.lock(&format!("vm-{name}"))?;
        let record = self.read(name)?;
        self.check_execution(&record, Some(expected))?;
        ensure!(
            record.info.state == State::Stopped,
            "Stop the sandbox first"
        );
        ensure!(
            record.formatted && record.generation.is_some(),
            "A previously started sandbox with a stable identity is required"
        );
        let data = dir.join("data.ext4");
        let point = dir.join("recovery.ext4");
        let (from, to) = if restore {
            (point, data)
        } else {
            (data, point)
        };
        recovery_copy(
            &from,
            &to,
            record.info.config.disk_bytes(),
            expected,
            restore,
            authorized,
        )
    }
    fn instance_id(&self, record: &Record) -> Result<String> {
        record.info.config.check_agent_mounts()?;
        let created = if record.generation.is_none() {
            Some(
                self.resolve(&record.info.name)?
                    .join("data.ext4")
                    .metadata()?
                    .created()?,
            )
        } else {
            None
        };
        crate::plan_id(&(
            record.generation,
            created,
            &record.info.name,
            &record.info.config,
        ))
    }
    fn check_execution(&self, record: &Record, expected: Option<&str>) -> Result<()> {
        if let Some(expected) = expected {
            ensure!(
                self.instance_id(record)? == expected,
                "sandbox changed; request a new agent file"
            );
        }
        Ok(())
    }
    pub fn exec_checked(
        &self,
        name: &str,
        argv: &[String],
        io: &mut dyn Streams,
        expected: Option<&str>,
    ) -> Result<i32> {
        ensure!(!argv.is_empty(), "missing guest command");
        let current = self.read(name)?;
        if let Some(endpoint) = &current.supervisor {
            self.check_execution(&current, expected)?;
            return endpoint.request(
                Request::Exec(Command::Start {
                    argv: argv.to_vec(),
                    terminal: io.terminal(),
                    stdin: io.stdin(),
                    background: io.background(),
                }),
                Some(io),
            );
        }
        // Without a supervisor an exec holds the VM lock for its whole lifetime,
        // which a long-lived helper must not do; pause/resume and idle handling
        // also need the supervisor.
        ensure!(
            !io.background(),
            "Start the sandbox from Container Desktop to use guest MCP servers"
        );
        let dir = self.resolve(name)?;
        let _lock = self.lock(&format!("vm-{name}"))?;
        let mut record = self.read(name)?;
        self.check_execution(&record, expected)?;
        ensure!(
            record.info.state == State::Running,
            "sandbox is not running"
        );
        let active = record.active.as_ref().context("missing worker")?;
        let mut channel = active.connect(self, record.info.config.profile)?;
        let request = active.dir.join("freeze");
        let mut io = ResetAware {
            root: &self.root,
            inner: io,
        };
        channel.execute_controlled(
            argv,
            &mut io,
            &mut Ports::default(),
            || match fs::read(&request) {
                Ok(data) => Ok(Some(serde_json::from_slice(&data)?)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            },
            |paused| {
                record.info.state = if paused {
                    State::Paused
                } else {
                    State::Running
                };
                save(&dir, &record)?;
                fs::remove_file(&request)?;
                Ok(())
            },
        )
    }
    pub fn pause(&self, name: &str) -> Result<()> {
        self.freeze(name, true)
    }
    pub fn resume(&self, name: &str) -> Result<()> {
        self.freeze(name, false)
    }
    fn freeze(&self, name: &str, value: bool) -> Result<()> {
        let dir = self.resolve(name)?;
        let _control = self.lock(&format!("control-{name}"))?;
        let mut record = self.read(name)?;
        ensure!(record.info.state != State::Stopped, "sandbox is stopped");
        if let Some(endpoint) = record.supervisor {
            endpoint.request(Request::Freeze(value), None)?;
            return Ok(());
        }
        let active = record.active.as_ref().context("missing worker")?;
        let expected = if value { State::Paused } else { State::Running };
        let deadline = Instant::now() + TIMEOUT;
        // NVX permits only one control connection. An active exec services the request on
        // its existing stream, publishing the state only after the cgroup acknowledges it.
        let request = active.dir.join("freeze");
        let mut tmp = tempfile::NamedTempFile::new_in(&active.dir)?;
        tmp.write_all(&serde_json::to_vec(&value)?)?;
        tmp.persist(&request)?;
        let lock = self.lock_file(&format!("vm-{name}"))?;
        loop {
            if !request.try_exists()? {
                ensure!(
                    self.inspect(name)?.state == expected,
                    "guest state changed during pause/resume"
                );
                return Ok(());
            }
            match lock.try_lock() {
                Ok(()) => {
                    if request.try_exists()? {
                        fs::remove_file(&request)?;
                    }
                    ensure!(
                        self.inspect(name)?.pid == record.info.pid,
                        "guest stopped during pause/resume"
                    );
                    active
                        .connect(self, record.info.config.profile)?
                        .request(Message::Freeze(value), deadline)?;
                    record.info.state = expected;
                    return save(&dir, &record);
                }
                Err(fs::TryLockError::WouldBlock) => {}
                Err(e) => return Err(e.into()),
            }
            if Instant::now() >= deadline {
                fs::remove_file(&request)?;
                anyhow::bail!("pause/resume was not confirmed");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    /// Change runtime limits without reimporting a workspace or replacing the private disk.
    pub fn update_limits(
        &self,
        name: &str,
        cpus: u32,
        memory_mib: u64,
        idle_pause: Option<u64>,
        idle_stop: Option<u64>,
        expected: &str,
    ) -> Result<()> {
        let _lock = self.lock(&format!("vm-{name}"))?;
        let mut record = self.read(name)?;
        ensure!(
            record.info.state == State::Stopped,
            "stop the sandbox before editing"
        );
        ensure!(
            crate::plan_id(&record.info.config)? == expected,
            "sandbox changed; refresh and review again"
        );
        let config = &mut record.info.config;
        config.resources.cpus = Some(cpus);
        config.resources.memory_mib = Some(memory_mib);
        config.idle_pause_secs = idle_pause;
        config.idle_stop_secs = idle_stop;
        config.check_grants()?;
        record.info.memory_mib = memory_mib;
        save(&self.resolve(name)?, &record)
    }
    pub fn stop(&self, name: &str) -> Result<()> {
        self.stop_checked(name, None)
    }
    pub fn stop_checked(&self, name: &str, expected: Option<&str>) -> Result<()> {
        let dir = self.resolve(name)?;
        let current = self.read(name)?;
        if let Some(endpoint) = &current.supervisor {
            self.check_execution(&current, expected)?;
            endpoint.request(Request::Stop, None)?;
            return Ok(());
        }
        let _lock = self.lock(&format!("vm-{name}"))?;
        let mut record = self.read(name)?;
        self.check_execution(&record, expected)?;
        if let Some(active) = record.active.take() {
            active.stop(self, record.info.config.profile)?;
            if active.dir.try_exists()? {
                machine::remove_run(&active.dir)?;
            }
        }
        record.info.state = State::Stopped;
        record.info.pid = None;
        save(&dir, &record)
    }
    pub fn apply_policy(&self, name: &str, policy: crate::Policy) -> Result<()> {
        let dir = self.resolve(name)?;
        let _lock = self.lock(&format!("vm-{name}"))?;
        let mut record = self.read(name)?;
        ensure!(
            record.info.state == State::Stopped,
            "stop the sandbox before changing its network policy"
        );
        let config = &mut record.info.config;
        if config.project.is_some() || config.profile_name.is_some() {
            config.restrict_network(policy.clone())?;
            ensure!(
                config.network == policy,
                "the replacement policy must include inherited restrictions"
            );
        } else {
            config.network = policy;
        }
        config.check_grants()?;
        save(&dir, &record)
    }

    /// Emergency stop without removing any saved sandbox, disk or approval.
    pub fn block_network(&self) -> Result<()> {
        let _lock = self.lock("network-block")?;
        File::create(self.root.join("network.block"))?.sync_all()?;
        let mut errors = Vec::new();
        for entry in fs::read_dir(self.root.join("sessions"))? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    errors.push(e.to_string());
                    continue;
                }
            };
            if let Some(name) = entry.file_name().to_string_lossy().strip_prefix("vm-") {
                if let Err(e) = self.block_worker(name) {
                    errors.push(format!("{name}: {e:#}"));
                }
            }
        }
        ensure!(
            errors.is_empty(),
            "network blocked; could not confirm shutdown: {}",
            errors.join("; ")
        );
        Ok(())
    }

    fn block_worker(&self, name: &str) -> Result<()> {
        let record = self.read(name)?;
        if record.info.state == State::Stopped
            || (!record.info.config.network.online() && record.info.config.publish.is_empty())
        {
            return Ok(());
        }
        let active = record.active.context("missing active worker")?;
        let stop = || -> Result<()> {
            let process = vm::verify(&active.saved()?, &active.runtime)?;
            process.kill()?;
            ensure!(
                process
                    .wait(Instant::now() + Duration::from_secs(5))?
                    .is_some(),
                "worker did not stop"
            );
            Ok(())
        };
        // The worker's own network guard may already have stopped it.
        if let Err(e) = stop() {
            if !matches!(Process::open(&active.process)?, Opened::Exited(_)) {
                return Err(e);
            }
        }
        Ok(())
    }

    pub fn unblock_network(&self) -> Result<()> {
        let _lock = self.lock("network-block")?;
        // A rapid unblock must not erase the signal before a concurrent launch,
        // disposable run or builder has observed it.
        let active = self.lock_file("network-active")?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match active.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => {
                    ensure!(
                        Instant::now() < deadline,
                        "network still blocked: waiting for workers to exit"
                    );
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => return Err(e.into()),
            }
        }
        fs::remove_file(self.root.join("network.block")).context("removing network block")
    }
    pub fn ports(&self, name: &str) -> Result<Vec<PublishedPort>> {
        Ok(self.inspect(name)?.config.publish)
    }
    pub fn publish(&self, name: &str, port: PublishedPort) -> Result<()> {
        let _lock = self.lock("network-block")?;
        ensure!(
            !self.root.join("network.block").try_exists()?,
            "network emergency block is active"
        );
        self.change_ports(name, PortChange::Publish(port))
    }
    pub fn unpublish(&self, name: &str, host: u16) -> Result<()> {
        self.change_ports(name, PortChange::Unpublish(host))
    }
    fn change_ports(&self, name: &str, change: PortChange) -> Result<()> {
        if let Some(endpoint) = self.read(name)?.supervisor {
            endpoint.request(Request::Ports(change), None)?;
            return Ok(());
        }
        let _lock = self.lock(&format!("vm-{name}"))?;
        let mut record = self.read(name)?;
        ensure!(
            record.info.state == State::Stopped,
            "restart with start_supervised to change live ports"
        );
        record.change_ports(&self.resolve(name)?, &mut Ports::default(), change)?;
        Ok(())
    }
    pub fn remove(&self, name: &str) -> Result<()> {
        let dir = self.resolve(name)?;
        let _lock = self.lock(&format!("vm-{name}"))?;
        let record = self.read(name)?;
        ensure!(
            record.info.state == State::Stopped,
            "stop the sandbox first"
        );
        if let Some(active) = record.active {
            if active.dir.try_exists()? {
                machine::remove_run(&active.dir)?;
            }
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    pub fn reset_all(&self) -> Result<()> {
        // The OS releases ownership on exit, so a new reset can recover a stale marker.
        let owner = self.lock_file("reset-owner")?;
        owner
            .try_lock()
            .context("another full reset is already in progress")?;
        let marker = self.root.join("reset.requested");
        File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&marker)?;

        let result = (|| {
            let gate = self.lock_file("reset")?;
            let deadline = Instant::now() + Duration::from_secs(120);
            loop {
                match gate.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock) => {
                        ensure!(
                            Instant::now() < deadline,
                            "timed out waiting for active cdsbx operations"
                        );
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            let pool_lock = self.lock_file("pool")?;
            let deadline = Instant::now() + Duration::from_secs(120);
            loop {
                match pool_lock.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock) => {
                        ensure!(
                            Instant::now() < deadline,
                            "timed out stopping the warm pool"
                        );
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            let pool = self.root.join("pool.json");
            if pool.try_exists()? {
                let slot: Slot = serde_json::from_slice(&fs::read(&pool)?)?;
                slot.active.stop_for_reset(self, Profile::Base)?;
                fs::remove_file(pool)?;
            }

            for info in self.list()? {
                let dir = self.resolve(&info.name)?;
                let _lock = self.lock_file(&format!("vm-{}", info.name))?;
                _lock.lock()?;
                let record = self.read(&info.name)?;
                if let Some(active) = record.active {
                    active.stop_for_reset(self, record.info.config.profile)?;
                }
                fs::remove_dir_all(dir)?;
            }

            for entry in fs::read_dir(self.root.join("runs"))? {
                let path = entry?.path();
                let bytes = match fs::read(path.join("ephemeral.json")) {
                    Ok(bytes) => bytes,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                };
                let ephemeral: Ephemeral = serde_json::from_slice(&bytes)?;
                ephemeral
                    .active
                    .stop_for_reset(self, ephemeral.profile)
                    .with_context(|| format!("stopping VM in {}", path.display()))?;
            }

            for name in [
                "sessions",
                "templates",
                "runs",
                "profiles",
                "approvals",
                "images",
            ] {
                let dir = self.root.join(name);
                for entry in fs::read_dir(&dir)? {
                    let path = entry?.path();
                    if path.is_dir() {
                        fs::remove_dir_all(path)?;
                    } else {
                        fs::remove_file(path)?;
                    }
                }
            }
            Ok(())
        })();
        let remove_marker = fs::remove_file(marker);
        result.and(remove_marker.map_err(Into::into))
    }

    pub fn run(
        &self,
        mut config: Config,
        mode: Launch,
        argv: &[String],
        io: &mut dyn Streams,
    ) -> Result<(i32, Launch)> {
        let gate = self.read_gate()?;
        self.validate(&mut config)?;
        ensure!(
            config.idle_pause_secs.is_none() && config.idle_stop_secs.is_none(),
            "idle timers require a named sandbox"
        );
        let mut ports = Ports::bind(&config)?;
        if matches!(mode, Launch::Auto | Launch::Pool)
            && config.profile == Profile::Base
            && config.is_plain_base()
            && config.image.is_none()
            && config.default_command()
            && !config.network.online()
            && config.mounts.is_empty()
            && config.workspace.is_none()
        {
            if let Some((active, _job)) = self.claim()? {
                save_ephemeral(&active, Profile::Base)?;
                drop(gate);
                let mut channel = match active.connect(self, Profile::Base) {
                    Ok(link) => link,
                    Err(e) => {
                        active.stop(self, Profile::Base)?;
                        machine::remove_run(&active.dir)?;
                        return Err(e);
                    }
                };
                let process = vm::verify(&active.saved()?, &active.runtime)?;
                let result = channel.execute(argv, io, &mut ports);
                let outputs = VmOutputs {
                    endpoint: active.endpoint,
                    log: active.dir.join("openvmm.log"),
                    outcome: active.dir.join("outcome.json"),
                    console: None,
                };
                machine::stop(&process, &outputs, Some(&mut channel))?;
                machine::remove_run(&active.dir)?;
                return Ok((result?, Launch::Pool));
            }
        }
        let gateway = Gateway::for_config(self, &config, None)?;
        let import = if config.workspace.is_some() {
            let dir = tempfile::tempdir_in(&self.root)?;
            crate::workspace::stage(&config, dir.path())?;
            Some(dir)
        } else {
            None
        };
        if let Some(dir) = &import {
            config = crate::workspace::with_import(&config, dir.path())?;
        }
        let scratch = if config.profile == Profile::Docker {
            let file = tempfile::tempdir_in(self.root.join("runs"))?;
            disk(&file.path().join("data.ext4"), config.disk_bytes())?;
            Some(file)
        } else {
            None
        };
        let path = scratch.as_ref().map(|dir| dir.path().join("data.ext4"));
        let (mut vm, _) = self.launch(
            &config,
            mode,
            path.as_deref().map(|p| (p, true)),
            gateway.as_ref().map(Gateway::attachment),
            Purpose::Ephemeral,
        )?;
        drop(gate);
        let result = vm.channel()?.execute(argv, io, &mut ports);
        vm.shutdown()?;
        Ok((result?, vm.mode))
    }

    /// Advisory only. A competing consumer can claim the slot before `run`.
    pub fn pool_ready(&self) -> Result<bool> {
        Ok(self.root.join("pool.json").try_exists()?)
    }

    fn claim(&self) -> Result<Option<(Active, machine::Job)>> {
        let ready = self.root.join("pool.json");
        if !ready.try_exists()? {
            return Ok(None);
        }
        let lock = self.lock_file("claim")?;
        lock.lock()?;
        if !ready.try_exists()? {
            return Ok(None);
        }
        let Slot { active, job } = serde_json::from_slice(&fs::read(&ready)?)?;
        active.validate_dir(self)?;
        if matches!(Process::open(&active.process)?, Opened::Exited(_)) {
            fs::remove_file(ready)?;
            machine::remove_run(&active.dir)?;
            return Ok(None);
        }
        let job = machine::acquire_job(&job)?;
        fs::remove_file(ready)?;
        Ok(Some((active, job)))
    }

    /// Publish a single unused offline base guest. A claim transfers ownership, never returns it.
    pub fn serve_pool(&self, cancel: impl Fn() -> bool) -> Result<()> {
        let _owner = self.lock("pool")?;
        let ready = self.root.join("pool.json");
        let reset = self.root.join("reset.requested");
        if let Some((stale, _job)) = self.claim()? {
            stale.stop(self, Profile::Base)?;
            machine::remove_run(&stale.dir)?;
        }
        while !cancel() && !reset.exists() {
            let job = format!(
                "Local\\cdsbx-{:032x}",
                u128::from_le_bytes(machine::random()?)
            );
            let (mut machine, _) = self.launch(
                &Config::default(),
                Launch::Auto,
                None,
                None,
                Purpose::Pool(&job),
            )?;
            let active = Active::from_vm(&machine)?;
            machine.channel.take();
            let slot = Slot { active, job };
            let mut file = tempfile::NamedTempFile::new_in(&self.root)?;
            file.write_all(&serde_json::to_vec(&slot)?)?;
            file.persist_noclobber(&ready)?;
            let expires = Instant::now() + Duration::from_secs(300);
            while ready.try_exists()? && !cancel() && !reset.exists() && Instant::now() < expires {
                std::thread::sleep(Duration::from_millis(25));
            }
            let claim = self.lock_file("claim")?;
            claim.lock()?;
            if ready.try_exists()? {
                fs::remove_file(&ready)?;
                machine.channel = Some(slot.active.connect(self, Profile::Base)?);
                machine.shutdown()?;
            } else {
                machine.launched.take();
            }
        }
        Ok(())
    }
}
