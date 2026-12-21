use anyhow::{ensure, Context, Result};
use cdsbx::{Config, Host, Input, Launch, Mount, Policy, Profile, Streams};
use clap::{Args, Parser, Subcommand, ValueEnum};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    terminal,
};
use std::{
    io::{self, IsTerminal, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

#[derive(Parser)]
#[command(
    version,
    about = "Experimental: Linux microVM sandboxes on Windows Hypervisor Platform"
)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Verify the installed runtime; optionally execute a disposable Linux command.
    Doctor {
        #[arg(long)]
        boot: bool,
        #[arg(long, value_enum, default_value = "base")]
        profile: Profile,
    },
    /// Capture a clean local template. Use --network for proxy-enabled guests.
    Prepare {
        #[arg(value_enum, default_value = "base")]
        profile: Profile,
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
        #[arg(long, value_enum, default_value = "base")]
        profile: Profile,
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
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
    Create {
        name: String,
        #[command(flatten)]
        config: Options,
    },
    Start {
        name: String,
        #[arg(long, value_enum, default_value = "auto")]
        launch: Launch,
    },
    Exec {
        name: String,
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
    Shell {
        name: String,
    },
    Diff {
        name: String,
    },
    Export {
        name: String,
        #[arg(long)]
        to: std::path::PathBuf,
    },
    /// Freeze the workload cgroup while retaining RAM and private disks.
    Pause {
        name: String,
    },
    Resume {
        name: String,
    },
    Ls {
        #[arg(long)]
        json: bool,
    },
    Inspect {
        name: String,
        #[arg(long)]
        json: bool,
    },
    Stop {
        name: String,
    },
    Rm {
        name: String,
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

#[derive(Subcommand)]
enum Pool {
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
    #[arg(long, value_enum, default_value = "base")]
    profile: Profile,
    #[arg(long, value_enum, default_value = "none")]
    network: Network,
    /// A DNS name or *.example.org. Repeat for multiple domains.
    #[arg(long)]
    domain: Vec<String>,
    /// Host directory, guest directory, and optional access, e.g. C:\src,/workspace,ro.
    #[arg(long,value_name="HOST,GUEST[,ro|rw]",value_parser=parse_mount)]
    mount: Vec<Mount>,
    /// Copy tracked Git files into private storage, or mount the selected directory live.
    #[arg(long)]
    workspace: Option<std::path::PathBuf>,
    #[arg(long,requires="workspace",value_parser=["copy","ro","rw"])]
    mode: Option<String>,
}
fn parse_mount(s: &str) -> Result<Mount> {
    let (s, writable) = if let Some(s) = s.strip_suffix(",rw") {
        (s, true)
    } else {
        (s.strip_suffix(",ro").unwrap_or(s), false)
    };
    let (host, guest) = s.rsplit_once(',').context("expected HOST,GUEST[,ro|rw]")?;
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
    fn config(self) -> Result<Config> {
        let network = match self.network {
            Network::None => {
                ensure!(
                    self.domain.is_empty(),
                    "--domain requires --network allowlist or denylist"
                );
                Policy::None
            }
            Network::Allowlist => Policy::Allowlist(self.domain),
            Network::Denylist => Policy::Denylist(self.domain),
        };
        let mut mounts = self.mount;
        let mut workspace = self.workspace;
        if matches!(self.mode.as_deref(), Some("ro" | "rw")) {
            mounts.push(Mount {
                host: workspace.take().context("missing workspace")?,
                guest: "/workspace".into(),
                writable: self.mode.as_deref() == Some("rw"),
            });
        }
        Ok(Config {
            profile: self.profile,
            mounts,
            network,
            workspace,
        })
    }
}

struct Console(bool);
impl Drop for Console {
    fn drop(&mut self) {
        if self.0 {
            let _ = terminal::disable_raw_mode();
        }
    }
}
impl Streams for Console {
    fn terminal(&self) -> Option<(u16, u16)> {
        self.0.then(|| terminal::size().unwrap_or((80, 24)))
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
        if !self.0 || !event::poll(Duration::ZERO)? {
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

pub fn run() -> Result<i32> {
    let args = Cli::parse();
    let host = Host::local()?;
    ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Relaxed))?;
    let mut console = Console(false);
    match args.command {
        Action::Doctor { boot, profile } => {
            host.doctor(profile)?;
            println!(
                "WHP and {} runtime verified ({} MiB)",
                profile.name(),
                profile.memory_mib()
            );
            if boot {
                let (status, _) = host.run(
                    Config {
                        profile,
                        ..Default::default()
                    },
                    Launch::Cold,
                    &["/bin/echo".into(), "hello".into()],
                    &mut console,
                )?;
                ensure!(status == 0, "guest failed with status {status}");
            }
        }
        Action::Prepare { profile, network } => host.prepare(profile, network)?,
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
        } => return Ok(host.run(config.config()?, launch, &argv, &mut console)?.0),
        Action::Create { name, config } => host.create(&name, config.config()?)?,
        Action::Start { name, launch } => {
            if let Some(guard) = host.start(&name, launch)? {
                eprintln!("cdsbx: network gateway active; use Ctrl+C or cdsbx stop {name} to exit");
                while !guard.exited(Duration::from_millis(250))? {
                    if INTERRUPTED.swap(false, Ordering::Relaxed) {
                        if let Err(err) = host.stop(&name) {
                            eprintln!("cdsbx: stop {name}: {err:#}");
                        }
                    }
                }
            }
        }
        Action::Exec { name, argv } => return host.exec(&name, &argv, &mut console),
        Action::Shell { name } => {
            terminal::enable_raw_mode()?;
            console.0 = true;
            return host.exec(&name, &["/bin/sh".into(), "-i".into()], &mut console);
        }
        Action::Pause { name } => host.pause(&name)?,
        Action::Diff { name } => {
            for change in host.diff(&name)? {
                println!("{change}");
            }
        }
        Action::Export { name, to } => host.export(&name, &to)?,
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
                    "This stops all guests and permanently deletes every sandbox disk, Docker image and volume, template and pool slot. The installed cdsbx runtime is kept."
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
                        item.config.profile.name(),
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
    mut profile: Profile,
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
        profile = info.config.profile;
        command.args(["exec", name]);
        String::from("exec")
    } else {
        let mode = launch
            .to_possible_value()
            .context("invalid launch mode")?
            .get_name()
            .to_owned();
        command.args(["run", "--profile", profile.name(), "--launch", &mode]);
        if launch == Launch::Pool {
            ensure!(profile == Profile::Base, "pool requires the base profile");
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
