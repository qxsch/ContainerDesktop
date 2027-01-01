use anyhow::{ensure, Context, Result};
use cdsbx::{
    parse_size, plan_id, read_policy, Config, Host, Input, Launch, Mount, Policy, Profile,
    PublishedPort, Resources, State, Streams,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use crossterm::terminal;
use std::{
    io::{self, IsTerminal, Write},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Terminal;
mod check;
mod credentials;

#[derive(Parser)]
#[command(
    version,
    about = "Linux microVM sandboxes on Windows Hypervisor Platform"
)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Check sandbox, profile, network, credentials and provider YAML files without starting anything. Needs no runtime.
    Validate(check::ValidateArgs),
    /// Rewrite retired spellings to the current ones, keeping comments: `mode: hybrid|brokered|firewall`, `ro` and `rw`, `dns: true|false` and `lifecycle`.
    Fmt(check::FmtArgs),
    /// Print the JSON Schema of a file kind, for editors and agents.
    Schema {
        #[arg(value_enum, default_value = "sandbox")]
        kind: check::SchemaKind,
    },
    /// Print a starter file that validates cleanly: `cdsbx init NAME --profile dev` for a sandbox, or
    /// `cdsbx init profile|network NAME`.
    Init(check::InitArgs),
    /// Manage the named credentials that rules use (`credential: github`): where each secret comes from, where it may be sent, and the secrets kept in the operating system's credential store. Needs no runtime.
    Credential {
        #[command(subcommand)]
        action: credentials::Credentials,
    },
    /// List the providers that fetch a secret for a credential, such as the GitHub CLI. Needs no runtime.
    Provider {
        #[command(subcommand)]
        action: credentials::Providers,
    },
    /// Build and manage local profiles. No agent is bundled.
    Profile {
        #[command(subcommand)]
        action: Profiles,
    },
    /// Show the sandbox a file resolves to, each value marked as set here, inherited or default, without running it.
    Plan {
        #[command(flatten)]
        project: ProjectFile,
        /// Print the effective values, where each comes from, the full plan and its hash as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Start the approved project, creating its private disk on first use.
    Up(ProjectFile),
    /// Stop a project without deleting its private disk.
    Down(ProjectFile),
    /// Recreate a stopped project; permanently deletes its previous private disk.
    Rebuild {
        #[command(flatten)]
        project: ProjectFile,
        #[arg(long)]
        yes: bool,
    },
    /// Run the configured profile command in a running sandbox.
    Attach {
        name: Option<String>,
        #[arg(short, long, default_value = "cdsbx.yaml")]
        file: PathBuf,
    },
    /// Print an OpenSSH / VS Code Remote-SSH entry for an explicitly published SSH listener.
    SshConfig {
        name: String,
        #[arg(long, default_value = "22")]
        guest_port: u16,
        #[arg(long, default_value = "user")]
        user: String,
    },
    /// Validate, inspect or replace the host-enforced egress policy.
    Network {
        #[command(subcommand)]
        action: Networks,
    },
    /// Report logical storage usage in bytes (including sparse disk capacities).
    Df,
    /// Manage locally built profile images.
    Image {
        #[command(subcommand)]
        action: Images,
    },
    /// Remove unreferenced profile images; no sandbox disks are removed.
    Prune(Prune),
    /// Verify the installed runtime; optionally execute a disposable Linux command.
    Doctor {
        #[arg(long)]
        boot: bool,
        #[arg(long, default_value = "base")]
        profile: String,
    },
    /// Capture a clean local template. Use --network for proxy-enabled guests.
    Prepare {
        #[arg(default_value = "base")]
        profile: String,
        #[arg(long)]
        network: bool,
    },
    /// Keep a single disposable offline VM ready in this process.
    Pool {
        #[command(subcommand)]
        action: Pool,
    },
    /// Time command output and shutdown separately, including Windows process startup.
    Bench {
        #[arg(long, default_value = "base")]
        profile: String,
        #[arg(long, value_enum, default_value = "auto")]
        launch: Launch,
        /// Measure reattachment to a running sandbox instead of launching a new one.
        #[arg(long,conflicts_with_all=["profile","launch"])]
        exec: Option<String>,
        #[arg(long,default_value="100",value_parser=clap::value_parser!(u32).range(1..=10000))]
        runs: u32,
        #[arg(long)]
        json: bool,
    },
    /// Execute in a fresh disposable VM.
    Run {
        #[command(flatten)]
        config: Options,
        #[arg(long, value_enum, default_value = "auto")]
        launch: Launch,
        #[arg(last = true)]
        argv: Vec<String>,
    },
    /// Create a named sandbox and private disk without starting it.
    Create {
        name: String,
        #[command(flatten)]
        config: Options,
        /// Freeze after this many seconds without an exec or published connection.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        idle_pause_secs: Option<u64>,
        /// Stop after this many idle seconds (including time automatically paused).
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        idle_stop_secs: Option<u64>,
    },
    /// Start a named VM and its per-user supervisor in the background.
    Start {
        name: String,
        #[arg(long, value_enum, default_value = "auto")]
        launch: Launch,
    },
    #[command(hide = true)]
    Supervise {
        name: String,
        #[arg(long, value_enum)]
        launch: Launch,
    },
    /// List configured loopback TCP mappings.
    Ports {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Forward a Windows loopback TCP port to guest loopback.
    Publish {
        name: String,
        #[arg(value_name = "HOST:GUEST")]
        port: PublishedPort,
    },
    /// Remove a mapping and close its active connections.
    Unpublish {
        name: String,
        #[arg(value_parser = clap::value_parser!(u16).range(1..))]
        host: u16,
    },
    /// Execute a command in a running sandbox (put -- before the command).
    Exec {
        name: String,
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
    /// Open an interactive /bin/sh in a running sandbox.
    Shell {
        name: String,
    },
    /// List added, modified and deleted files in a running sandbox's private workspace.
    Diff {
        name: String,
    },
    /// Export committed HEAD history from a private clone to a new Git bundle.
    Bundle {
        name: String,
        #[arg(long)]
        to: PathBuf,
    },
    /// Copy a running sandbox's private workspace to a new local directory.
    Export {
        name: String,
        #[arg(long)]
        to: std::path::PathBuf,
    },
    /// Copy a local file into a running sandbox (a guest directory keeps the file name).
    Upload {
        name: String,
        local: PathBuf,
        guest: String,
    },
    /// Copy a file out of a running sandbox (a local directory keeps the file name).
    Download {
        name: String,
        guest: String,
        local: PathBuf,
    },
    /// Freeze the workload cgroup while retaining RAM and private disks.
    Pause {
        name: String,
    },
    /// Continue a paused sandbox's workload.
    Resume {
        name: String,
    },
    /// List named sandboxes and their current state.
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Show a named sandbox's configuration and runtime state.
    Inspect {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Shut down a sandbox but keep its private disk.
    Stop {
        name: String,
    },
    /// Permanently delete a stopped sandbox and its private disk.
    Rm {
        name: String,
        /// Confirm deletion of all unexported work.
        #[arg(long)]
        yes: bool,
    },
    /// Stop every guest and permanently remove all sandboxes, Docker data, templates and pool state.
    Reset {
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Args)]
struct ProjectFile {
    #[arg(short, long, default_value = "cdsbx.yaml")]
    file: PathBuf,
    /// Approve exactly the plan hash printed by `plan` (for unattended use).
    #[arg(long)]
    approve: Option<String>,
}

#[derive(Args)]
struct Prune {
    /// List unreferenced images without removing them.
    #[arg(long)]
    dry_run: bool,
    /// Remove unreferenced images.
    #[arg(long)]
    unused: bool,
    /// Only images at least this old (e.g. 7d or 24h).
    #[arg(long)]
    older_than: Option<String>,
}

#[derive(Subcommand)]
enum Images {
    /// List locally built image digests.
    Ls,
    /// Remove an unreferenced image by digest.
    Rm { id: String },
    /// Preview or remove unreferenced profile images.
    Prune(Prune),
}

#[derive(Subcommand)]
enum Profiles {
    /// Print an editable YAML recipe with its common options as comments.
    Init {
        name: String,
        #[arg(long, default_value = "dev")]
        extends: String,
    },
    /// Inspect build commands and permissions without building.
    Plan(RecipeFile),
    /// Install a local profile after reviewing the resolved recipe.
    Build(RecipeFile),
    /// Re-read and rebuild the installed recipe from its source.
    Update {
        name: String,
        #[arg(long)]
        approve: Option<String>,
    },
    /// List built-in and installed profiles with their resource limits.
    Ls,
    /// Print the resolved profile configuration as JSON.
    Inspect {
        name: String,
    },
    /// Print the resolved build identity and immutable image digest as YAML.
    Lock {
        name: String,
    },
    /// Unregister a local profile without deleting images or sandboxes.
    Rm {
        name: String,
    },
    /// Preview or remove unreferenced profile images.
    Prune(Prune),
}

#[derive(Args)]
struct RecipeFile {
    file: PathBuf,
    /// Override the parent to reuse this recipe on a different image.
    #[arg(long)]
    extends: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    approve: Option<String>,
}

#[derive(Subcommand)]
enum Networks {
    /// Print effective rules, sources and native budget after policy resolution.
    Explain {
        file: PathBuf,
    },
    /// Simulate a request offline against a policy file.
    Test {
        request: String,
        #[arg(short, long, default_value = "firewall.yaml")]
        file: PathBuf,
        #[arg(long)]
        method: Option<String>,
        #[arg(long)]
        resolved: Vec<std::net::IpAddr>,
    },
    /// Refresh hash-pinned feeds for a policy.
    Refresh {
        file: PathBuf,
    },
    /// Print suggested grants from reviewed audit observations, without applying them.
    Learn {
        name: String,
    },
    /// Verify the chained OCSF journal for a named sandbox.
    Verify {
        name: String,
    },
    /// Add a temporary HTTPS grant to a stopped hybrid sandbox.
    Grant {
        name: String,
        domain: String,
        #[arg(long = "for", value_parser = cdsbx::seconds, required_unless_present = "until", conflicts_with = "until")]
        duration: Option<u64>,
        /// Fixed RFC3339 expiry for repeatable noninteractive approval.
        #[arg(long)]
        until: Option<String>,
        #[arg(long, requires = "until")]
        approve: Option<String>,
    },
    /// Immediately stop networked VMs and deny future networking in this state directory.
    Block {
        #[arg(long, required = true)]
        all: bool,
    },
    /// Permit future networked starts again. Does not restart VMs.
    Unblock {
        #[arg(long, required = true)]
        all: bool,
    },
    /// Validate a network policy file and print its approval hash.
    Validate {
        file: PathBuf,
    },
    /// Show a sandbox's saved network policy and published ports as JSON.
    Inspect {
        name: String,
    },
    /// Replace a stopped sandbox's network policy after approval.
    Apply {
        name: String,
        file: PathBuf,
        #[arg(long)]
        approve: Option<String>,
    },
}

#[derive(Subcommand)]
enum Pool {
    /// Keep one offline base VM ready for disposable runs until Ctrl+C.
    Serve {
        #[arg(long,default_value="1",value_parser=clap::value_parser!(u8).range(1..=1))]
        size: u8,
        #[arg(long,default_value="base",value_parser=["base"])]
        profile: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Network {
    None,
    Allowlist,
    Denylist,
}

#[derive(Args)]
struct Options {
    #[arg(long, default_value = "base")]
    profile: String,
    #[arg(long, value_enum)]
    network: Option<Network>,
    /// Read a firewall policy within the profile's network permissions.
    #[arg(long, conflicts_with_all = ["network", "domain", "lockdown"])]
    firewall: Option<PathBuf>,
    #[arg(long, requires = "firewall")]
    approve: Option<String>,
    /// Require no NIC, no live mounts and no published ports.
    #[arg(long, conflicts_with_all = ["network", "domain"])]
    lockdown: bool,
    #[arg(long)]
    cpus: Option<u32>,
    #[arg(long, value_parser = parse_size)]
    memory: Option<u64>,
    #[arg(long, value_parser = parse_size)]
    disk: Option<u64>,
    /// Non-secret KEY=VALUE for guest commands. Saved in the sandbox record.
    #[arg(long, short = 'e')]
    env: Vec<String>,
    /// A DNS name or *.example.org. Repeat for multiple domains.
    #[arg(long)]
    domain: Vec<String>,
    /// Map Windows 127.0.0.1 to guest 127.0.0.1 over the control channel; repeatable.
    #[arg(long, value_name = "HOST:GUEST")]
    publish: Vec<PublishedPort>,
    /// Authenticate a published port with a scoped Windows credential alias.
    #[arg(long, value_name = "HOST:ALIAS", requires = "publish")]
    publish_auth: Vec<String>,
    /// Host directory, guest directory, and optional access, e.g. C:\src,/workspace,read-only.
    #[arg(long,value_name="HOST,GUEST[,read-only|read-write]",value_parser=parse_mount)]
    mount: Vec<Mount>,
    /// Copy tracked Git files into private storage, or mount the selected directory live.
    #[arg(long)]
    workspace: Option<std::path::PathBuf>,
    #[arg(long,requires="workspace",value_parser=["copy","clone","read-only","read-write","ro","rw"])]
    mode: Option<String>,
}
fn parse_mount(s: &str) -> Result<Mount> {
    let (s, writable) = match s.rsplit_once(',') {
        Some((rest, access)) if cdsbx::writable(access).is_some() => (rest, cdsbx::writable(access) == Some(true)),
        _ => (s, false),
    };
    let (host, guest) = s.rsplit_once(',').context("expected HOST,GUEST[,read-only|read-write]")?;
    ensure!(
        !host.is_empty() && !guest.is_empty(),
        "both mount paths are required"
    );
    Ok(Mount {
        host: host.into(),
        guest: guest.into(),
        writable,
    })
}
impl Options {
    fn config(self, host: &Host) -> Result<Config> {
        let mut config = host.profile(&self.profile)?;
        let policy = match self.network {
            None | Some(Network::None) => {
                ensure!(
                    self.domain.is_empty(),
                    "--domain requires --network allowlist or denylist"
                );
                if self.lockdown || self.network.is_some() {
                    Policy::None
                } else if let Some(file) = &self.firewall {
                    read_policy(file)?
                } else {
                    config.network.clone()
                }
            }
            Some(Network::Allowlist) => Policy::Allowlist(self.domain),
            Some(Network::Denylist) => Policy::Denylist(self.domain),
        };
        if self.firewall.is_some() || self.network.is_some() || self.lockdown {
            config.restrict_network(policy)?;
        }
        config.lockdown |= self.lockdown;
        config.resources.overlay(Resources {
            cpus: self.cpus,
            memory_mib: self.memory,
            disk_mib: self.disk,
        });
        for entry in self.env {
            let (key, value) = entry.split_once('=').context("use --env KEY=VALUE")?;
            config.env.insert(key.into(), value.into());
        }
        config.publish = self.publish;
        for value in self.publish_auth {
            config.set_publish_auth(&value)?;
        }
        config.mounts = self.mount;
        if let Some(workspace) = self.workspace {
            config.workspace_mode(workspace, self.mode.as_deref().unwrap_or("copy"))?;
        }
        config.check_grants()?;
        warn_policy_risks(&config.network);
        if self.firewall.is_some() {
            confirm(&config.network, self.approve.as_deref())?;
        }
        warn_publications(&config);
        Ok(config)
    }
}

fn show_plan(value: &impl serde::Serialize) -> Result<String> {
    let id = plan_id(value)?;
    eprintln!(
        "{}\nPlan SHA256: {id}",
        serde_json::to_string_pretty(value)?
    );
    Ok(id)
}

fn describe(config: &Config) {
    eprintln!(
        "{} ({}): {} CPUs, {} MiB RAM, {} MiB disk, guest {}",
        config.name(),
        config.profile.name(),
        config.cpus(),
        config.memory_mib(),
        config.disk_bytes() >> 20,
        config
            .user
            .as_deref()
            .unwrap_or(if config.profile == Profile::Docker {
                "root"
            } else {
                "user"
            }),
    );
    if config.lockdown {
        eprintln!("Lockdown: no NIC, live mounts or published ports.");
    }
    if config.git_clone {
        eprintln!("Clone includes tracked files and the entire history reachable from HEAD.");
    }
    describe_policy(&config.network);
    for mount in &config.mounts {
        eprintln!(
            "{} {:?} -> {:?}",
            if mount.writable { "WRITE" } else { "READ" },
            mount.host,
            mount.guest
        );
    }
    for port in &config.publish {
        eprintln!(
            "TCP 127.0.0.1:{} -> guest 127.0.0.1:{}",
            port.host, port.guest
        );
    }
    for endpoint in &config.required_https {
        eprintln!("Required HTTPS: {endpoint}:443");
    }
    warn_publications(config);
}

fn describe_policy(policy: &Policy) {
    for line in policy.describe() {
        eprintln!("Network: {line}");
    }
}

fn warn_policy_risks(policy: &Policy) {
    for line in policy
        .describe()
        .into_iter()
        .filter(|line| line.starts_with("WARNING:"))
    {
        eprintln!("{line}");
    }
}

fn warn_published_ports(ports: &[PublishedPort]) {
    if !ports.is_empty() {
        eprintln!(
            "WARNING: published TCP ports are reachable by other local processes, including other Windows users; authenticate sensitive services."
        );
    }
}

fn warn_publications(config: &Config) {
    if config
        .publish
        .iter()
        .any(|p| !config.publish_auth.contains_key(&p.host))
    {
        warn_published_ports(&config.publish);
    }
}

fn warn_runtime_risks(config: &Config) {
    warn_policy_risks(&config.network);
    warn_publications(config);
}

fn confirm(value: &impl serde::Serialize, approved: Option<&str>) -> Result<()> {
    let id = show_plan(value)?;
    if let Some(expected) = approved {
        ensure!(expected == id, "approval does not match this plan");
    } else {
        ensure!(
            io::stdin().is_terminal(),
            "review the plan and supply its exact --approve hash"
        );
        eprint!("Approve this configuration and its permissions? [y/N] ");
        io::stderr().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        ensure!(matches!(answer.trim(), "y" | "Y" | "yes"), "not approved");
    }
    Ok(())
}

fn profiles(host: &Host, action: Profiles) -> Result<()> {
    let (plan, approval, refresh) = match action {
        Profiles::Init { name, extends } => {
            print!("{}", cdsbx::profile_example(&name, &extends)?);
            return Ok(());
        }
        Profiles::Plan(args) => {
            let plan = host.plan_profile(&args.file, args.extends, args.name)?;
            describe(&plan.config);
            describe_policy(&plan.builder.network);
            show_plan(&plan)?;
            return Ok(());
        }
        Profiles::Build(args) => (
            host.plan_profile(&args.file, args.extends, args.name)?,
            args.approve,
            false,
        ),
        Profiles::Update { name, approve } => (host.plan_update(&name)?, approve, true),
        Profiles::Ls => {
            for name in host.profile_names()? {
                let config = host.profile(&name)?;
                println!(
                    "{name}\t{}\t{} CPUs\t{} MiB\t{} MiB disk",
                    config.profile.name(),
                    config.cpus(),
                    config.memory_mib(),
                    config.disk_bytes() >> 20
                );
            }
            return Ok(());
        }
        Profiles::Inspect { name } => {
            println!("{}", serde_json::to_string_pretty(&host.profile(&name)?)?);
            return Ok(());
        }
        Profiles::Lock { name } => {
            print!("{}", host.profile_lock(&name)?);
            return Ok(());
        }
        Profiles::Rm { name } => return host.remove_profile(&name),
        Profiles::Prune(args) => return prune(host, args),
    };
    describe(&plan.config);
    describe_policy(&plan.builder.network);
    confirm(&plan, approval.as_deref())?;
    let config = host.build_profile(plan, refresh)?;
    println!(
        "Installed {} ({})",
        config.name(),
        config.image.as_deref().unwrap_or(config.profile.name())
    );
    Ok(())
}

fn prune(host: &Host, args: Prune) -> Result<()> {
    ensure!(
        args.unused || args.dry_run,
        "use --dry-run to preview or --unused to remove unreferenced images"
    );
    for id in host.prune_images(args.older_than.as_deref(), args.dry_run, None)? {
        println!("{id}");
    }
    Ok(())
}

fn project_up(host: &Host, project: ProjectFile, rebuild: bool) -> Result<()> {
    let plan = host.plan(&project.file)?;
    if project.approve.is_some() || !host.approved(&plan)? {
        describe(&plan.config);
        confirm(&plan, project.approve.as_deref())?;
        host.approve(&plan)?;
    } else {
        warn_runtime_risks(&plan.config);
    }
    let name = &plan.name;
    let mut create = true;
    if let Some(old) = host.list()?.into_iter().find(|info| info.name == *name) {
        ensure!(
            old.config.project == plan.config.project,
            "name already belongs to another sandbox"
        );
        if rebuild {
            host.remove(name)?;
        } else {
            ensure!(
                plan_id(&old.config)? == plan_id(&plan.config)?,
                "configuration changed; export your work, stop and rebuild"
            );
            create = false;
            match old.state {
                State::Running => return Ok(()),
                State::Paused => return host.resume(name),
                State::Stopped => {}
            }
        }
    }
    if create {
        host.create(name, plan.config)?;
    }
    start_detached(host, name, Launch::Auto)
}

#[cfg(not(windows))]
struct Terminal;

#[cfg(not(windows))]
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

struct Console(Option<Terminal>);

impl Streams for Console {
    fn terminal(&self) -> Option<(u16, u16)> {
        self.0
            .as_ref()
            .map(|_| terminal::size().unwrap_or((80, 24)))
    }
    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        let mut out: Box<dyn Write> = if stderr {
            Box::new(io::stderr())
        } else {
            Box::new(io::stdout())
        };
        out.write_all(bytes)?;
        out.flush()?;
        Ok(())
    }
    fn poll(&mut self) -> Result<Option<Input>> {
        if INTERRUPTED.swap(false, Ordering::Relaxed) {
            return Ok(Some(Input::Cancel));
        }
        match &mut self.0 {
            Some(terminal) => terminal.poll(),
            None => Ok(None),
        }
    }
}

#[cfg(not(windows))]
impl Terminal {
    fn open() -> Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }

    fn poll(&mut self) -> Result<Option<Input>> {
        use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};

        if !event::poll(Duration::ZERO)? {
            return Ok(None);
        }
        let bytes = match event::read()? {
            Event::Resize(c, r) => return Ok(Some(Input::Resize(c, r))),
            Event::Key(k) if k.kind != KeyEventKind::Release => match k.code {
                KeyCode::Char(c) if k.modifiers.contains(KeyModifiers::CONTROL) && c.is_ascii() => {
                    vec![c as u8 & 31]
                }
                KeyCode::Char(c) => c.to_string().into_bytes(),
                KeyCode::Enter => vec![13],
                KeyCode::Backspace => vec![127],
                KeyCode::Tab => vec![9],
                KeyCode::Esc => vec![27],
                KeyCode::Left => b"\x1b[D".to_vec(),
                KeyCode::Right => b"\x1b[C".to_vec(),
                KeyCode::Up => b"\x1b[A".to_vec(),
                KeyCode::Down => b"\x1b[B".to_vec(),
                KeyCode::Home => b"\x1b[H".to_vec(),
                KeyCode::End => b"\x1b[F".to_vec(),
                KeyCode::Delete => b"\x1b[3~".to_vec(),
                _ => return Ok(None),
            },
            Event::Paste(text) => text.into_bytes(),
            _ => return Ok(None),
        };
        Ok(Some(Input::Keys(bytes)))
    }
}

fn start_detached(host: &Host, name: &str, launch: Launch) -> Result<()> {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    ensure!(
        host.inspect(name)?.state == cdsbx::State::Stopped,
        "already running"
    );
    let mode = launch.to_possible_value().context("invalid launch mode")?;
    let mut command = Command::new(std::env::current_exe()?);
    #[cfg(windows)]
    {
        use std::os::windows::{io::AsRawHandle, process::CommandExt};
        use windows_sys::Win32::Foundation::{
            SetHandleInformation, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        // Windows also passes inheritable handles other than the requested stdio.
        // A caller capturing `start` must get EOF without waiting for the VM to stop.
        for handle in [
            io::stdin().as_raw_handle(),
            io::stdout().as_raw_handle(),
            io::stderr().as_raw_handle(),
        ] {
            if !handle.is_null()
                && handle != INVALID_HANDLE_VALUE
                && unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command
        .args(["supervise", name, "--launch", mode.get_name()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut response = String::new();
    BufReader::new(child.stdout.take().context("missing startup pipe")?)
        .read_line(&mut response)?;
    if response.trim_end() != "READY" {
        let status = child.wait()?;
        anyhow::bail!(
            "supervisor startup failed ({status}): {}",
            response.trim_end()
        );
    }
    Ok(())
}

pub fn run() -> Result<i32> {
    let args = Cli::parse();
    // These read files and nothing else, so they work without a runtime and on any machine.
    let command = match args.command {
        Action::Validate(args) => return check::validate(args),
        Action::Fmt(args) => return check::fmt(args),
        Action::Schema { kind } => return check::schema(kind),
        Action::Init(args) => return check::init(args),
        Action::Credential { action } => return credentials::credential(action),
        Action::Provider { action } => return credentials::provider(action),
        other => other,
    };
    if let Action::Plan { project, .. } = &command {
        if let Some(code) = check::refuse_invalid(&project.file)? {
            return Ok(code);
        }
    }
    let host = Host::local()?;
    ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Relaxed))?;
    let mut console = Console(None);
    match command {
        Action::Validate(_)
        | Action::Fmt(_)
        | Action::Schema { .. }
        | Action::Init(_)
        | Action::Credential { .. }
        | Action::Provider { .. } => {
            unreachable!("handled above")
        }
        Action::Profile { action } => profiles(&host, action)?,
        Action::Plan { project, json } => {
            let explained = host.explain(&project.file)?;
            let approved = host.approved(&explained.plan)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&explained.json(approved)?)?);
            } else {
                print!("{}", explained.yaml());
                warn_runtime_risks(&explained.plan.config);
                eprintln!("Plan SHA256: {}", plan_id(&explained.plan)?);
                eprintln!(
                    "{}",
                    if approved {
                        "Approved: `cdsbx up` starts it without asking."
                    } else {
                        "Not approved yet: `cdsbx up` shows this plan and asks, or pass --approve with the hash."
                    }
                );
            }
        }
        Action::Up(project) => project_up(&host, project, false)?,
        Action::Rebuild { project, yes } => {
            ensure!(yes, "export any changes first; --yes permanently deletes the stopped project's private disk");
            project_up(&host, project, true)?;
        }
        Action::Down(project) => host.stop(&host.project_name(&project.file)?)?,
        Action::SshConfig {
            name,
            guest_port,
            user,
        } => {
            print!("{}", host.ssh_config(&name, guest_port, &user)?);
        }
        Action::Attach { name, file } => {
            let name = match name {
                Some(name) => name,
                None => host.project_name(&file)?,
            };
            let command = host.inspect(&name)?.config.command;
            ensure!(
                !command.is_empty(),
                "no runtime.command configured; use shell or exec"
            );
            if io::stdin().is_terminal() {
                console.0 = Some(Terminal::open()?);
            }
            return host.exec(&name, &command, &mut console);
        }
        Action::Network { action } => match action {
            Networks::Explain { file } => {
                let policy = read_policy(&file)?;
                println!("Source: {}", file.display());
                for line in policy.describe() {
                    println!("{line}");
                }
                println!("Plan SHA256: {}", plan_id(&policy)?);
            }
            Networks::Test {
                request,
                file,
                method,
                resolved,
            } => {
                let decision =
                    read_policy(&file)?.simulate(&request, method.as_deref(), &resolved)?;
                println!("{}", serde_json::to_string_pretty(&decision)?);
            }
            Networks::Refresh { file } => {
                for feed in cdsbx::policy::refresh_feeds(&file)? {
                    println!("{feed}");
                }
            }
            Networks::Learn { name } => {
                print!("{}", serde_yaml::to_string(&host.network_learn(&name)?)?)
            }
            Networks::Verify { name } => {
                println!("Verified {} records", host.verify_network_audit(&name)?)
            }
            Networks::Grant {
                name,
                domain,
                duration,
                until,
                approve,
            } => {
                let config = host.inspect(&name)?.config;
                let policy = match until {
                    Some(end) => config.network.temporary_https_until(&domain, &end)?,
                    None => {
                        ensure!(
                            io::stdin().is_terminal(),
                            "use --until RFC3339 for noninteractive grants"
                        );
                        config
                            .network
                            .temporary_https(&domain, duration.context("missing --for")?)?
                    }
                };
                confirm(&policy, approve.as_deref())?;
                host.apply_policy(&name, policy)?;
            }
            Networks::Block { all: _ } => host.block_network()?,
            Networks::Unblock { all: _ } => host.unblock_network()?,
            Networks::Validate { file } => {
                let policy = read_policy(&file)?;
                describe_policy(&policy);
                show_plan(&policy)?;
            }
            Networks::Inspect { name } => {
                let config = host.inspect(&name)?.config;
                warn_policy_risks(&config.network);
                let book = host.credentials();
                let mut credentials = std::collections::BTreeMap::new();
                for need in cdsbx::credentials::inventory::needs_of(&config.network) {
                    let status = match book.summary(&need.name) {
                        Some(summary) => serde_json::to_value(summary)?,
                        None => serde_json::json!({"name": need.name, "state": "undefined"}),
                    };
                    credentials.insert(need.name, status);
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "network": config.network, "requiredHttps": config.required_https,
                        "lockdown": config.lockdown, "publish": config.publish, "publishAuth": config.publish_auth, "credentials": credentials
                    }))?
                );
            }
            Networks::Apply {
                name,
                file,
                approve,
            } => {
                let policy = read_policy(&file)?;
                warn_policy_risks(&policy);
                confirm(&policy, approve.as_deref())?;
                host.apply_policy(&name, policy)?;
            }
        },
        Action::Df => {
            for (group, bytes) in host.storage_usage()? {
                println!("{group}\t{bytes}");
            }
        }
        Action::Image { action } => match action {
            Images::Ls => {
                for id in host.list_images()? {
                    println!("{id}");
                }
            }
            Images::Rm { id } => {
                host.prune_images(None, false, Some(&id))?;
            }
            Images::Prune(args) => prune(&host, args)?,
        },
        Action::Prune(args) => prune(&host, args)?,
        Action::Doctor { boot, profile } => {
            let config = host.profile(&profile)?;
            host.doctor(config.profile)?;
            println!(
                "WHP and {} runtime verified ({} MiB)",
                config.profile.name(),
                config.memory_mib()
            );
            if boot {
                let (status, _) = host.run(
                    config,
                    Launch::Cold,
                    &["/bin/echo".into(), "hello".into()],
                    &mut console,
                )?;
                ensure!(status == 0, "guest failed with status {status}");
            }
        }
        Action::Prepare { profile, network } => {
            let config = host.profile(&profile)?;
            host.prepare_config(&config, network || config.network.online())?;
        }
        Action::Pool {
            action: Pool::Serve { .. },
        } => host.serve_pool(|| INTERRUPTED.load(Ordering::Relaxed))?,
        Action::Bench {
            profile,
            launch,
            exec,
            runs,
            json,
        } => bench(&host, profile, launch, exec.as_deref(), runs, json)?,
        Action::Run {
            config,
            launch,
            argv,
        } => {
            let config = config.config(&host)?;
            let command = if argv.is_empty() {
                ensure!(
                    !config.command.is_empty(),
                    "supply -- COMMAND or select a profile with runtime.command"
                );
                if io::stdin().is_terminal() {
                    console.0 = Some(Terminal::open()?);
                }
                config.command.clone()
            } else {
                argv
            };
            return Ok(host.run(config, launch, &command, &mut console)?.0);
        }
        Action::Create {
            name,
            config,
            idle_pause_secs,
            idle_stop_secs,
        } => {
            let mut config = config.config(&host)?;
            config.idle_pause_secs = idle_pause_secs;
            config.idle_stop_secs = idle_stop_secs;
            host.create(&name, config)?;
        }
        Action::Start { name, launch } => {
            warn_runtime_risks(&host.inspect(&name)?.config);
            start_detached(&host, &name, launch)?;
        }
        Action::Supervise { name, launch } => {
            let guard = host.start_supervised(&name, launch).inspect_err(|e| {
                println!("ERROR: {e:#}");
            })?;
            writeln!(io::stdout(), "READY")?;
            io::stdout().flush()?;
            guard.wait()?;
        }
        Action::Ports { name, json } => {
            let ports = host.ports(&name)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&ports)?);
            } else {
                for port in ports {
                    println!("{port}");
                }
            }
        }
        Action::Publish { name, port } => {
            warn_published_ports(std::slice::from_ref(&port));
            host.publish(&name, port)?;
        }
        Action::Unpublish { name, host: port } => host.unpublish(&name, port)?,
        Action::Exec { name, argv } => {
            if io::stdin().is_terminal() && io::stdout().is_terminal() {
                console.0 = Some(Terminal::open()?);
            }
            return host.exec(&name, &argv, &mut console);
        }
        Action::Shell { name } => {
            console.0 = Some(Terminal::open()?);
            return host.exec(&name, &["/bin/sh".into(), "-i".into()], &mut console);
        }
        Action::Pause { name } => host.pause(&name)?,
        Action::Diff { name } => {
            for change in host.diff(&name)? {
                println!("{change}");
            }
        }
        Action::Export { name, to } => host.export(&name, &to)?,
        Action::Upload { name, local, guest } => {
            println!("{}", host.upload(&name, &local, &guest)?);
        }
        Action::Download { name, guest, local } => {
            println!("{}", host.download(&name, &guest, &local)?.display());
        }
        Action::Bundle { name, to } => host.export_commits(&name, &to)?,
        Action::Resume { name } => host.resume(&name)?,
        Action::Stop { name } => host.stop(&name)?,
        Action::Rm { name, yes } => {
            ensure!(yes, "use --yes to permanently delete the private disk");
            host.remove(&name)?;
        }
        Action::Reset { yes } => {
            if !yes {
                ensure!(
                    io::stdin().is_terminal(),
                    "non-interactive full reset requires --yes"
                );
                eprintln!(
                    "This stops all guests and permanently deletes every sandbox disk, Docker image and volume, local profile and image, approval, template and pool slot. The installed cdsbx runtime is kept."
                );
                eprint!("Type RESET to continue: ");
                io::stderr().flush()?;
                let mut answer = String::new();
                io::stdin().read_line(&mut answer)?;
                ensure!(answer.trim() == "RESET", "full reset cancelled");
            }
            host.reset_all()?;
            println!("All cdsbx user data has been removed. The installed runtime is unchanged.");
        }
        Action::Ls { json } => {
            let list = host.list()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for item in list {
                    println!(
                        "{}\t{}\t{:?}\t{} MiB",
                        item.name,
                        item.config.name(),
                        item.state,
                        item.memory_mib
                    );
                }
            }
        }
        Action::Inspect { name, json } => {
            let info = host.inspect(&name)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("{info:#?}");
            }
        }
    }
    Ok(0)
}

fn bench(
    host: &Host,
    mut profile: String,
    launch: Launch,
    exec: Option<&str>,
    runs: u32,
    json: bool,
) -> Result<()> {
    use std::{
        io::Read,
        process::{Command, Stdio},
        time::Instant,
    };
    let exe = std::env::current_exe()?;
    let mut first = Vec::new();
    let mut total = Vec::new();
    let mut waits = Vec::new();
    let mut failed = 0;
    let mut timeouts = 0;
    let mut command = Command::new(&exe);
    let mode = if let Some(name) = exec {
        let info = host.inspect(name)?;
        ensure!(
            info.state == cdsbx::State::Running,
            "sandbox is not running"
        );
        profile = info.config.name().to_string();
        command.args(["exec", name]);
        String::from("exec")
    } else {
        let mode = launch
            .to_possible_value()
            .context("invalid launch mode")?
            .get_name()
            .to_owned();
        host.profile(&profile)?;
        command.args(["run", "--profile", &profile, "--launch", &mode]);
        if launch == Launch::Pool {
            ensure!(
                profile == Profile::Base.name(),
                "pool requires the base profile"
            );
        }
        mode
    };
    command
        .args(["--", "/bin/echo", "hello"])
        .stdout(Stdio::piped());
    for _ in 0..runs {
        ensure!(
            !INTERRUPTED.load(Ordering::Relaxed),
            "benchmark interrupted"
        );
        if launch == Launch::Pool {
            let start = Instant::now();
            while !host.pool_ready()? {
                ensure!(
                    start.elapsed() < Duration::from_secs(10),
                    "pool unavailable; run cdsbx pool serve in another terminal"
                );
                ensure!(
                    !INTERRUPTED.load(Ordering::Relaxed),
                    "benchmark interrupted"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            waits.push(start.elapsed().as_secs_f64() * 1000.);
        }
        let start = Instant::now();
        let mut child = command.spawn()?;
        let mut stdout = child.stdout.take().context("missing stdout")?;
        let output = std::thread::spawn(move || -> io::Result<_> {
            let mut bytes = [0; 6];
            stdout.read_exact(&mut bytes[..1])?;
            let elapsed = start.elapsed().as_secs_f64() * 1000.;
            stdout.read_exact(&mut bytes[1..])?;
            Ok((elapsed, bytes))
        });
        let success = loop {
            if let Some(status) = child.try_wait()? {
                break status.success();
            }
            if start.elapsed() >= Duration::from_secs(120) || INTERRUPTED.load(Ordering::Relaxed) {
                child.kill()?;
                child.wait()?;
                timeouts += 1;
                break false;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let exit = start.elapsed().as_secs_f64() * 1000.;
        match output
            .join()
            .map_err(|_| anyhow::anyhow!("benchmark reader failed"))?
        {
            Ok((elapsed, bytes)) if success && &bytes == b"hello\n" => {
                first.push(elapsed);
                total.push(exit);
            }
            _ => failed += 1,
        }
    }
    let stats = |values: &mut Vec<f64>| {
        values.sort_by(f64::total_cmp);
        let percentile = |p: usize| values.get((values.len() * p).div_ceil(100).saturating_sub(1));
        serde_json::json!({"p50":percentile(50),"p95":percentile(95)})
    };
    let mut result = serde_json::json!({"profile":profile,"launch":mode,"runs":runs,"failures":failed,"timeouts":timeouts,"output_ms":stats(&mut first),"exit_ms":stats(&mut total)});
    if launch == Launch::Pool {
        result["pool_wait_ms"] = stats(&mut waits);
    }
    println!(
        "{}",
        if json {
            result.to_string()
        } else {
            serde_json::to_string_pretty(&result)?
        }
    );
    ensure!(failed == 0, "{failed} launches failed");
    Ok(())
}

#[test]
fn visible_commands_have_help() {
    use clap::CommandFactory;

    fn check(parent: &clap::Command) {
        for command in parent.get_subcommands().filter(|c| !c.is_hide_set()) {
            assert!(
                command
                    .get_about()
                    .is_some_and(|s| !s.to_string().trim().is_empty()),
                "missing help for {} {}",
                parent.get_name(),
                command.get_name()
            );
            check(command);
        }
    }
    check(&Cli::command());
}
