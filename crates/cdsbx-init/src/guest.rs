use anyhow::{bail, ensure, Context, Result};
use cdsbx_protocol::{
    Decoder, Exec, Forward, Message, Packet, Setup, ABI, CHUNK, MAX_CONNECTIONS, MAX_EXECS, WINDOW,
};
use nix::mount::{mount as attach, MsFlags as Flags};
use nvx::{
    guest::{
        control::{Connection, Event},
        restore::{GuestRestore, GuestRestoreAction, GuestRestoreInput},
        snapshot::{capture, Captured, Devices, Disks},
        terminal::Terminal,
        time::TimeAbi,
    },
    protocol::root::{DISTRO_MMIO_BASE, SCRATCH_MMIO_BASE},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    ffi::CString,
    fs::{self, File},
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpStream},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

mod network;
mod trust;

const GROUP: &str = "/sys/fs/cgroup/workloads";

fn checked(cmd: &mut Command) -> Result<()> {
    let out = cmd.output().with_context(|| format!("running {cmd:?}"))?;
    ensure!(
        out.status.success(),
        "{cmd:?}: {} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn mount(kind: &str, target: &str) -> Result<()> {
    attach(
        Some("none"),
        target,
        Some(kind),
        Flags::empty(),
        None::<&str>,
    )
    .with_context(|| format!("mounting {target}"))
}

// Probe by MMIO address rather than assuming the two virtio disks enumerate in order.
fn disk(base: u64) -> Result<String> {
    let iomem = fs::read_to_string("/proc/iomem")?;
    let window = iomem
        .lines()
        .find_map(|line| {
            let (range, name) = line.trim().split_once(" : ")?;
            let addr = u64::from_str_radix(range.split_once('-')?.0, 16).ok()?;
            (addr == base && name.starts_with("virtio-mmio.")).then_some(name)
        })
        .context("missing virtio MMIO window")?;
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        for entry in fs::read_dir("/sys/block")? {
            let entry = entry?;
            if !entry.file_name().as_encoded_bytes().starts_with(b"vd") {
                continue;
            }
            let path = entry.path().canonicalize()?;
            let node = format!("/dev/{}", entry.file_name().to_string_lossy());
            if path.iter().any(|part| part == window) && Path::new(&node).exists() {
                return Ok(node);
            }
        }
        ensure!(Instant::now() < end, "missing disk at {base:x}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn bind(src: &str, dst: &str, recursive: bool) -> Result<()> {
    let flags = if recursive {
        Flags::MS_BIND | Flags::MS_REC
    } else {
        Flags::MS_BIND
    };
    attach(Some(src), dst, None::<&str>, flags, None::<&str>)
        .with_context(|| format!("binding {dst}"))
}

// Source files in init's /run are on tmpfs. Sealing uses a non-recursive bind
// of /guest and therefore sees the original files, not these mounts.
fn bind_runtime_file(src: &str, dst: &str) -> Result<()> {
    ensure!(
        fs::canonicalize(dst)? == Path::new(dst) && fs::metadata(dst)?.is_file(),
        "invalid runtime file target: {dst}"
    );
    bind(src, dst, false)?;
    attach(
        None::<&str>,
        dst,
        None::<&str>,
        Flags::MS_REMOUNT | Flags::MS_BIND | Flags::MS_RDONLY,
        None::<&str>,
    )?;
    Ok(())
}

fn setup(config: &Setup) -> Result<()> {
    if config.builder {
        ensure!(
            config.persistent
                && config.format
                && config.mounts.is_empty()
                && !config.import
                && !config.docker,
            "a builder requires a fresh private disk and no exports"
        );
    }
    let restricted = Flags::MS_NODEV | Flags::MS_NOSUID;
    for dir in ["/dev/pts", "/dev/shm", "/guest", "/lower", "/upper"] {
        fs::create_dir_all(dir)?;
    }
    mount("devpts", "/dev/pts")?;
    attach(
        Some("tmpfs"),
        "/dev/shm",
        Some("tmpfs"),
        restricted,
        Some("mode=1777"),
    )?;
    mount("cgroup2", "/sys/fs/cgroup")?;
    fs::create_dir_all(format!("{GROUP}/agent"))?;
    let controllers = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")?
        .split_whitespace()
        .map(|c| format!("+{c}"))
        .collect::<Vec<_>>()
        .join(" ");
    fs::write("/sys/fs/cgroup/cgroup.subtree_control", &controllers)?;
    fs::write(format!("{GROUP}/cgroup.subtree_control"), &controllers)?;
    attach(
        Some(disk(DISTRO_MMIO_BASE)?.as_str()),
        "/lower",
        Some("erofs"),
        Flags::MS_RDONLY,
        None::<&str>,
    )?;
    checked(Command::new("ip").args(["link", "set", "lo", "up"]))?;
    if config.proxy.is_some() || config.nic {
        checked(Command::new("ip").args(["addr", "add", "10.0.0.2/24", "dev", "eth0"]))?;
        checked(Command::new("ip").args(["link", "set", "eth0", "up"]))?;
        checked(Command::new("ip").args(["route", "add", "default", "via", "10.0.0.1"]))?;
    }
    if config.persistent {
        let scratch = disk(SCRATCH_MMIO_BASE)?;
        if config.format {
            checked(Command::new("mkfs.ext4").args([
                "-q",
                "-F",
                "-m",
                "0",
                "-E",
                "lazy_itable_init=1,lazy_journal_init=1,nodiscard",
                &scratch,
            ]))?;
        }
        attach(
            Some(scratch.as_str()),
            "/upper",
            Some("ext4"),
            Flags::empty(),
            None::<&str>,
        )?;
    } else {
        mount("tmpfs", "/upper")?;
    }
    for dir in ["/upper/data", "/upper/work"] {
        fs::create_dir_all(dir)?;
    }
    attach(
        Some("overlay"),
        "/guest",
        Some("overlay"),
        Flags::empty(),
        Some("lowerdir=/lower,upperdir=/upper/data,workdir=/upper/work"),
    )?;
    for dir in ["/dev", "/sys", "/proc"] {
        bind(dir, &format!("/guest{dir}"), true)?;
    }
    attach(
        Some("tmpfs"),
        "/guest/run",
        Some("tmpfs"),
        restricted,
        None::<&str>,
    )?;
    attach(
        Some("tmpfs"),
        "/guest/tmp",
        Some("tmpfs"),
        restricted,
        Some("mode=1777"),
    )?;
    let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?.replace('-', "");
    fs::write("/guest/etc/machine-id", &id)?;
    let hostname = format!("cdsbx-{}", &id[..12]);
    nix::unistd::sethostname(&hostname)?;
    fs::write(
        "/guest/etc/hosts",
        format!("127.0.0.1 localhost {hostname}\n"),
    )?;
    let dns = if config.policy_dns || config.transparent {
        let port = config
            .proxy
            .filter(|&p| p != 0)
            .context("policy DNS requires a broker")?;
        network::start(port, config.transparent)?;
        Some(network::DNS)
    } else {
        config.dns
    };
    if let Some(dns) = dns {
        let path = "/guest/etc/resolv.conf";
        ensure!(
            fs::canonicalize("/guest/etc")? == Path::new("/guest/etc"),
            "invalid /etc"
        );
        if Path::new(path).is_symlink() {
            fs::remove_file(path)?;
        }
        if !Path::new(path).exists() {
            File::create_new(path)?;
        }
        fs::write("/run/resolv.conf", format!("nameserver {dns}\n"))?;
        bind_runtime_file("/run/resolv.conf", path)?;
    }
    if !config.trust_pem.is_empty() {
        trust::install(&config.trust_pem)?;
    }
    if config.docker {
        fs::create_dir_all("/upper/docker")?;
        bind("/upper/docker", "/guest/var/lib/docker", false)?;
    }
    if !config.mounts.is_empty() {
        fs::create_dir_all("/exports")?;
        attach(
            Some("microvm"),
            "/exports",
            Some("virtiofs"),
            restricted,
            None::<&str>,
        )?;
    }
    for (source, target, ro) in &config.mounts {
        let dst = format!("/guest{target}");
        fs::create_dir_all(&dst)?;
        ensure!(
            fs::canonicalize(&dst)? == Path::new(&dst),
            "mount target is a link"
        );
        bind(&format!("/exports/{source}"), &dst, false)?;
        if *ro {
            attach(
                None::<&str>,
                dst.as_str(),
                None::<&str>,
                Flags::MS_REMOUNT | Flags::MS_BIND | Flags::MS_RDONLY | restricted,
                None::<&str>,
            )?;
        }
        if config.import && target == "/mnt/cdsbx-input" {
            checked(Command::new("cp").args([
                "-R",
                "/guest/mnt/cdsbx-input/.",
                "/guest/workspace/",
            ]))?;
            if config.git_clone {
                // Import only reachable HEAD history, not host remotes, hooks or credentials.
                for args in [
                    &["init", "-q", "-b", "sandbox"][..],
                    &["fetch", "--no-tags", ".cdsbx-history.bundle", "HEAD"],
                    &["reset", "-q", "--mixed", "FETCH_HEAD"],
                ] {
                    checked(
                        Command::new("chroot")
                            .args([
                                "/guest",
                                "/usr/bin/git",
                                "-c",
                                "safe.directory=/workspace",
                                "-C",
                                "/workspace",
                            ])
                            .args(args),
                    )?;
                }
                fs::remove_file("/guest/workspace/.cdsbx-history.bundle")?;
            }
            let owner = if config.docker && config.git_clone {
                "0:0"
            } else {
                "1000:1000"
            };
            checked(Command::new("chown").args(["-R", owner, "/guest/workspace"]))?;
            checked(Command::new("umount").arg(&dst))?;
        }
    }
    Ok(())
}

fn freeze(value: bool) -> Result<()> {
    fs::write(
        format!("{GROUP}/cgroup.freeze"),
        if value { "1" } else { "0" },
    )?;
    let expected = if value { "frozen 1" } else { "frozen 0" };
    let end = Instant::now() + Duration::from_secs(3);
    while !fs::read_to_string(format!("{GROUP}/cgroup.events"))?
        .lines()
        .any(|line| line == expected)
    {
        ensure!(Instant::now() < end, "cgroup freeze deadline");
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn command(config: &Setup, argv: &[String], tty: bool) -> Result<Command> {
    let root = match config.user.as_deref() {
        None => config.docker,
        Some("root") => true,
        Some("user") => false,
        _ => bail!("invalid guest user"),
    };
    let cwd = CString::new(config.workdir.as_deref().unwrap_or("/workspace"))?;
    let mut cmd = Command::new(argv.first().context("missing executable")?);
    cmd.args(&argv[1..])
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("TERM", "xterm-256color")
        .env("HOME", if root { "/root" } else { "/home/user" })
        .envs(&config.env);
    if let Some(port) = config.proxy {
        for key in ["HTTPS_PROXY", "https_proxy", "http_proxy", "HTTP_PROXY"] {
            cmd.env(key, format!("http://10.0.0.1:{port}"));
        }
        cmd.env("NO_PROXY", "127.0.0.1,localhost");
    }
    if !config.trust_pem.is_empty() {
        cmd.env("SSL_CERT_FILE", trust::BUNDLE)
            .env("NODE_EXTRA_CA_CERTS", trust::BUNDLE);
    }
    let group = File::options()
        .write(true)
        .open(format!("{GROUP}/agent/cgroup.procs"))?;
    // No allocation or locks after fork. Enter the workload cgroup before dropping privilege.
    unsafe {
        cmd.pre_exec(move || {
            if libc::write(group.as_raw_fd(), c"0".as_ptr().cast(), 1) != 1
                || libc::setsid() < 0
                || (tty && libc::ioctl(0, libc::TIOCSCTTY, 0) < 0)
                || libc::chroot(c"/guest".as_ptr()) != 0
                || libc::chdir(c"/".as_ptr()) != 0
                || (!root
                    && (libc::setgroups(0, std::ptr::null()) != 0
                        || libc::setgid(1000) != 0
                        || libc::setuid(1000) != 0
                        || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0))
                || libc::chdir(cwd.as_ptr()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(cmd)
}

fn start_engine(config: &Setup) -> Result<Child> {
    let log = File::create("/guest/run/dockerd.log")?;
    // Profile command overrides must never become the daemon's root environment.
    let engine = Setup {
        docker: true,
        proxy: config.proxy,
        ..Default::default()
    };
    let mut daemon = command(&engine, &["/usr/local/bin/dockerd".into()], false)?;
    if config.policy_dns || config.transparent {
        daemon.arg(format!("--dns={}", network::DNS));
    }
    if !config.trust_pem.is_empty() {
        daemon.env("SSL_CERT_FILE", trust::BUNDLE);
    }
    let mut child = daemon
        .args([
            "--host=unix:///run/docker.sock",
            "--cgroup-parent=/workloads",
            "--exec-opt=native.cgroupdriver=cgroupfs",
        ])
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    let end = Instant::now() + Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect("/guest/run/docker.sock").is_err() {
        if child.try_wait()?.is_some() || Instant::now() > end {
            if child.try_wait()?.is_none() {
                child.kill()?;
                child.wait()?;
            }
            let log = fs::read_to_string("/guest/run/dockerd.log")?;
            bail!(
                "dockerd failed: {}",
                log.lines().rev().take(6).collect::<Vec<_>>().join("\n")
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(child)
}

fn window(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize {
        ws_col: cols,
        ws_row: rows,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

struct Execution {
    child: Child,
    out: Option<File>,
    err: Option<File>,
    terminal: bool,
    input: VecDeque<u8>,
    outstanding: usize,
    // Piped stdin (non-terminal execs started with `stdin`): the write end of
    // the pipe, the unwritten bytes left of each unacknowledged input chunk,
    // and whether the host has ended the input.
    piped: bool,
    stdin: Option<File>,
    chunks: VecDeque<usize>,
    closing: bool,
}

impl Execution {
    fn spawn(
        config: &Setup,
        argv: &[String],
        terminal: Option<(u16, u16)>,
        stdin: bool,
    ) -> Result<Self> {
        let mut cmd = command(config, argv, terminal.is_some())?;
        if let Some((cols, rows)) = terminal {
            let (mut m, mut s) = (-1, -1);
            let (master, slave) = unsafe {
                if libc::openpty(
                    &mut m,
                    &mut s,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &window(cols, rows),
                ) != 0
                {
                    return Err(io::Error::last_os_error().into());
                }
                let pair = (File::from_raw_fd(m), File::from_raw_fd(s));
                if libc::fcntl(m, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    || libc::fcntl(s, libc::F_SETFD, libc::FD_CLOEXEC) < 0
                    || libc::fcntl(m, libc::F_SETFL, libc::O_NONBLOCK) < 0
                {
                    return Err(io::Error::last_os_error().into());
                }
                pair
            };
            let child = cmd
                .stdin(slave.try_clone()?)
                .stdout(slave.try_clone()?)
                .stderr(slave)
                .spawn()?;
            Ok(Self {
                child,
                out: Some(master),
                err: None,
                terminal: true,
                input: VecDeque::new(),
                outstanding: 0,
                piped: false,
                stdin: None,
                chunks: VecDeque::new(),
                closing: false,
            })
        } else {
            let mut child = cmd
                .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let out = child
                .stdout
                .take()
                .map(|x| File::from(std::os::fd::OwnedFd::from(x)));
            let err = child
                .stderr
                .take()
                .map(|x| File::from(std::os::fd::OwnedFd::from(x)));
            let mut exec = Self {
                child,
                out,
                err,
                terminal: false,
                input: VecDeque::new(),
                outstanding: 0,
                piped: stdin,
                stdin: None,
                chunks: VecDeque::new(),
                closing: false,
            };
            if let Some(pipe) = exec.child.stdin.take() {
                let pipe = File::from(std::os::fd::OwnedFd::from(pipe));
                // The pipe is close-on-exec already, so later execs cannot hold it open.
                if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                    let err = io::Error::last_os_error();
                    exec.cancel()?;
                    return Err(err.into());
                }
                exec.stdin = Some(pipe);
            }
            Ok(exec)
        }
    }

    // Queue one piped input chunk. Its `Ack` is returned once it has been written,
    // or immediately if the process has already closed its stdin.
    fn pipe(&mut self, link: &mut Link, id: u64, bytes: Vec<u8>) -> Result<()> {
        ensure!(!self.closing, "input after end of input");
        ensure!(
            bytes.len() <= CHUNK && self.chunks.len() < WINDOW,
            "piped input window exceeded"
        );
        if self.stdin.is_none() {
            return send(link, Message::Exec(id, Exec::Ack));
        }
        self.chunks.push_back(bytes.len());
        self.input.extend(bytes);
        self.credit(link, id, 0)
    }

    fn credit(&mut self, link: &mut Link, id: u64, mut written: usize) -> Result<()> {
        while let Some(left) = self.chunks.front_mut() {
            if *left > written {
                *left -= written;
                break;
            }
            written -= *left;
            self.chunks.pop_front();
            send(link, Message::Exec(id, Exec::Ack))?;
        }
        Ok(())
    }

    fn close_input(&mut self) {
        self.closing = true;
        if self.input.is_empty() {
            self.stdin = None;
        }
    }

    // A process that exits or closes its stdin must not stall or fail the host:
    // discard what it will never read and release the host's credits.
    fn discard_input(&mut self, link: &mut Link, id: u64) -> Result<()> {
        self.stdin = None;
        self.input.clear();
        for _ in self.chunks.drain(..) {
            send(link, Message::Exec(id, Exec::Ack))?;
        }
        Ok(())
    }

    fn write_input(&mut self, link: &mut Link, id: u64) -> Result<()> {
        while let (Some(pipe), false) = (&mut self.stdin, self.input.is_empty()) {
            match pipe.write(self.input.as_slices().0) {
                Ok(0) => break,
                Ok(n) => {
                    self.input.drain(..n);
                    self.credit(link, id, n)?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return self.discard_input(link, id),
            }
        }
        if self.closing && self.input.is_empty() {
            self.stdin = None;
        }
        Ok(())
    }

    fn cancel(&mut self) -> Result<()> {
        unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
        self.child.wait()?;
        Ok(())
    }

    fn service(&mut self, link: &mut Link, id: u64, ready: &[libc::pollfd]) -> Result<bool> {
        if ready[0].revents & libc::POLLOUT != 0 && self.terminal {
            if let Some(master) = &mut self.out {
                match master.write(self.input.as_slices().0) {
                    Ok(n) => {
                        self.input.drain(..n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        if ready[2].revents != 0 {
            self.write_input(link, id)?;
        }
        for (file, fd, stderr) in [
            (&mut self.out, ready[0], false),
            (&mut self.err, ready[1], true),
        ] {
            if fd.revents & !libc::POLLOUT != 0 && self.outstanding < WINDOW {
                if let Some(data) = stream(file, stderr)? {
                    send(link, Message::Exec(id, data))?;
                    self.outstanding += 1;
                }
            }
        }
        if self.out.is_none() && self.err.is_none() {
            if let Some(status) = self.child.try_wait()? {
                let code = status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
                send(link, Message::Exec(id, Exec::Exit(code)))?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

type Link = Connection<Terminal>;
fn send(link: &mut Link, msg: Message) -> Result<()> {
    link.send(&msg.encode()?)?;
    Ok(())
}

fn seal(link: &mut Link) -> Result<()> {
    fs::write(format!("{GROUP}/cgroup.kill"), "1")?;
    let end = Instant::now() + Duration::from_secs(5);
    while !fs::read_to_string(format!("{GROUP}/cgroup.events"))?
        .lines()
        .any(|line| line == "populated 0")
    {
        ensure!(Instant::now() < end, "builder workloads still running");
        std::thread::sleep(Duration::from_millis(10));
    }

    // A non-recursive bind sees the merged root, not its live /dev, /proc, /sys, /run or /tmp.
    fs::create_dir("/image")?;
    bind("/guest", "/image", false)?;
    let path = "/upper/root.erofs";
    checked(Command::new("/usr/bin/mkfs.erofs").args([
        "-T",
        "0",
        "-U",
        "11111111-1111-1111-1111-111111111111",
        "-z",
        "lz4",
        "-d0",
        "--quiet",
        "--exclude-path=etc/machine-id",
        "--exclude-path=etc/hosts",
        path,
        "/image",
    ]))?;
    checked(Command::new("/usr/bin/fsck.erofs").args(["--extract", path]))?;

    let mut image = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let size = image.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
        send(link, Message::ImageChunk(buffer[..size].to_vec()))?;
    }
    send(link, Message::Sealed(format!("{:x}", hash.finalize())))
}

fn stream(file: &mut Option<File>, stderr: bool) -> Result<Option<Exec>> {
    let mut b = [0; CHUNK];
    let f = file.as_mut().context("missing stream")?;
    match f.read(&mut b) {
        Ok(0) => *file = None,
        Err(e) if e.raw_os_error() == Some(libc::EIO) => *file = None,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e.into()),
        Ok(n) => {
            return Ok(Some(if stderr {
                Exec::Stderr(b[..n].to_vec())
            } else {
                Exec::Stdout(b[..n].to_vec())
            }))
        }
    }
    Ok(None)
}

#[derive(Default)]
struct Session {
    config: Option<Setup>,
    engine: Option<Child>,
    execs: BTreeMap<u64, Execution>,
    ports: BTreeMap<u64, Forward>,
    paused: bool,
    restore: Option<GuestRestore>,
}

impl Session {
    fn reset_streams(&mut self) -> Result<()> {
        self.ports.clear();
        for (_, mut exec) in std::mem::take(&mut self.execs) {
            exec.cancel()?;
        }
        Ok(())
    }

    fn execution(&mut self, link: &mut Link, id: u64, msg: Exec) -> Result<()> {
        if let Exec::Start {
            argv,
            terminal,
            stdin,
        } = msg
        {
            ensure!(!self.paused, "sandbox paused");
            ensure!(
                !self.execs.contains_key(&id) && self.execs.len() < MAX_EXECS,
                "exec unavailable"
            );
            let cfg = self.config.as_ref().context("not configured")?;
            if cfg.docker && self.engine.is_none() {
                self.engine = Some(start_engine(cfg)?);
            }
            self.execs.insert(
                id,
                Execution::spawn(cfg, &argv, terminal, stdin && terminal.is_none())?,
            );
            return Ok(());
        }
        // Input and credits may already be in flight at exit.
        let Some(exec) = self.execs.get_mut(&id) else {
            return Ok(());
        };
        match msg {
            Exec::Ack if exec.outstanding > 0 => exec.outstanding -= 1,
            // Piped input is accepted while paused: it waits in the pipe until thawed.
            Exec::Input(bytes) if exec.piped => exec.pipe(link, id, bytes)?,
            Exec::CloseInput if exec.piped => exec.close_input(),
            Exec::CloseInput => {}
            Exec::Input(bytes) if exec.terminal && !self.paused => {
                ensure!(
                    exec.input.len() + bytes.len() <= WINDOW * CHUNK,
                    "terminal input full"
                );
                exec.input.extend(bytes);
            }
            Exec::Resize(c, r) if exec.terminal => {
                if let Some(f) = &exec.out {
                    if unsafe { libc::ioctl(f.as_raw_fd(), libc::TIOCSWINSZ, &window(c, r)) } < 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                }
            }
            Exec::Cancel => {
                exec.cancel()?;
                self.execs.remove(&id);
                send(link, Message::Exec(id, Exec::Exit(130)))?;
            }
            _ => bail!("unexpected exec input"),
        }
        Ok(())
    }

    fn port(&mut self, link: &mut Link, id: u64, packet: Packet) -> Result<()> {
        let closed = matches!(packet, Packet::Close);
        match packet {
            Packet::Open(port)
                if self.config.is_some()
                    && !self.paused
                    && self.ports.len() < MAX_CONNECTIONS
                    && !self.ports.contains_key(&id)
                    && port != 0 =>
            {
                let addr = (Ipv4Addr::LOCALHOST, port).into();
                // A full localhost listen backlog must not stall control indefinitely.
                if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(50))
                    .and_then(Forward::new)
                {
                    self.ports.insert(id, stream);
                    return Ok(());
                }
            }
            Packet::Open(_) => {
                self.ports.remove(&id);
            }
            packet => {
                let Some(stream) = self.ports.get_mut(&id) else {
                    return Ok(());
                };
                if stream.receive(packet) {
                    return Ok(());
                }
                self.ports.remove(&id);
            }
        }
        if !closed {
            send(link, Message::Port(id, Packet::Close))?;
        }
        Ok(())
    }

    fn pump_ports(&mut self, link: &mut Link) -> Result<()> {
        for (&id, stream) in &mut self.ports {
            match stream.pump() {
                Ok(packets) => {
                    for packet in packets {
                        send(link, Message::Port(id, packet))?;
                    }
                }
                Err(_) => {
                    send(link, Message::Port(id, Packet::Close))?;
                    self.ports.remove(&id);
                    break;
                }
            }
        }
        self.ports.retain(|_, stream| !stream.finished());
        Ok(())
    }

    fn request(&mut self, link: &mut Link, msg: Message) -> Result<bool> {
        match msg {
            Message::Hello(version) => {
                ensure!(version == ABI, "protocol mismatch");
                let mut tx = None;
                if let Some(restore) = &mut self.restore {
                    let GuestRestoreAction::Ready(ready) =
                        restore.input(Instant::now(), GuestRestoreInput::Ready)?
                    else {
                        bail!("restore not ready")
                    };
                    tx = ready.transaction.map(|x| *x.as_bytes());
                }
                send(link, Message::Ready(tx))?;
            }
            Message::Capture if self.config.is_none() && self.restore.is_none() => {
                let devices = Devices {
                    distro: DISTRO_MMIO_BASE,
                    scratch: SCRATCH_MMIO_BASE,
                    filesystem_tag: "microvm".into(),
                };
                send(link, Message::Ok)?;
                let timeout = Duration::from_secs(30);
                let Captured::Restored(repaired) =
                    capture(&devices, Disks::Fresh, Instant::now() + timeout)?
                else {
                    bail!("capture did not commit")
                };
                let mut restore = GuestRestore::new(&repaired, timeout, Instant::now());
                let record = restore.accept(Instant::now(), repaired.activation_record())?;
                ensure!(record.restore().is_some(), "missing activation");
                restore.complete(Instant::now(), Ok(()))?;
                self.restore = Some(restore);
            }
            Message::Setup(cfg) if self.config.is_none() => {
                setup(&cfg)?;
                self.config = Some(cfg);
                send(link, Message::Ok)?;
            }
            Message::Seal
                if self.config.as_ref().is_some_and(|cfg| cfg.builder)
                    && self.execs.is_empty()
                    && self.ports.is_empty()
                    && !self.paused =>
            {
                seal(link)?;
            }
            Message::Exec(id, exec) => {
                if let Err(e) = self.execution(link, id, exec) {
                    if let Some(mut exec) = self.execs.remove(&id) {
                        exec.cancel()?;
                    }
                    send(link, Message::Exec(id, Exec::Error(format!("{e:#}"))))?;
                }
            }
            Message::Port(id, packet) => self.port(link, id, packet)?,
            Message::Freeze(value) => {
                freeze(value)?;
                self.ports.clear();
                self.paused = value;
                send(link, Message::Ok)?;
            }
            Message::Stop => {
                if self.paused {
                    freeze(false)?;
                }
                self.reset_streams()?;
                if let Some(engine) = &mut self.engine {
                    unsafe { libc::kill(engine.id() as i32, libc::SIGTERM) };
                    engine.wait()?;
                }
                if self.config.is_some() {
                    fs::write(format!("{GROUP}/cgroup.kill"), "1")?;
                }
                send(link, Message::Ok)?;
                return Ok(true);
            }
            _ => bail!("request not valid in this state"),
        }
        Ok(false)
    }
}

pub fn run() -> Result<()> {
    ensure!(std::process::id() == 1, "must be PID 1");
    std::env::set_var("PATH", "/lower/sbin:/bin:/usr/sbin:/usr/bin");
    mount("proc", "/proc")?;
    mount("sysfs", "/sys")?;
    mount("devtmpfs", "/dev")?;
    mount("tmpfs", "/run")?;
    fs::write("/proc/sys/kernel/modules_disabled", "1")?;
    let time = TimeAbi::new();
    let daemon = time.start_daemon(time.cold_boot()?)?;
    let tty = Terminal::open(Path::new("/dev/hvc2"))?;
    tty.configure_raw()?;
    let mut link = Connection::attach(tty)?;
    let mut decoder = Decoder::default();
    let mut session = Session::default();
    loop {
        let poll = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let fd = |file: Option<&File>| file.map_or(-1, AsRawFd::as_raw_fd);
        let mut fds = vec![poll(link.get_ref().as_fd().as_raw_fd())];
        let mut timeout = if session.ports.is_empty() { 1000 } else { 2 };
        let ids = session.execs.keys().copied().collect::<Vec<_>>();
        for exec in session.execs.values() {
            let read = exec.outstanding < WINDOW;
            let mut out = poll(if read || !exec.input.is_empty() {
                fd(exec.out.as_ref())
            } else {
                -1
            });
            if !read {
                out.events = 0;
            }
            if !exec.input.is_empty() {
                out.events |= libc::POLLOUT;
            }
            fds.push(out);
            fds.push(poll(if read { fd(exec.err.as_ref()) } else { -1 }));
            let mut stdin = poll(if exec.input.is_empty() || exec.terminal {
                -1
            } else {
                fd(exec.stdin.as_ref())
            });
            stdin.events = libc::POLLOUT;
            fds.push(stdin);
            if exec.out.is_none() && exec.err.is_none() {
                timeout = timeout.min(10);
            }
        }
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        if fds[0].revents != 0 {
            match link.receive()? {
                Event::Reset => {
                    session.reset_streams()?;
                    if let Some(restore) = &mut session.restore {
                        restore.input(Instant::now(), GuestRestoreInput::Reset)?;
                    }
                    decoder = Decoder::default();
                    link.acknowledge()?;
                }
                Event::Data(bytes) => decoder.push(&bytes)?,
            }
            while let Some(msg) = decoder.take()? {
                let critical = matches!(
                    msg,
                    Message::Capture | Message::Setup(_) | Message::Hello(_)
                );
                match session.request(&mut link, msg) {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    Err(e) => {
                        send(&mut link, Message::Error(format!("{e:#}")))?;
                        if critical {
                            return Err(e);
                        }
                    }
                }
            }
        }
        for (id, ready) in ids.into_iter().zip(fds[1..].as_chunks::<3>().0) {
            if let Some(exec) = session.execs.get_mut(&id) {
                match exec.service(&mut link, id, ready) {
                    Ok(false) => continue,
                    Ok(true) => {}
                    Err(e) => {
                        exec.cancel()?;
                        send(&mut link, Message::Exec(id, Exec::Error(format!("{e:#}"))))?;
                    }
                }
                session.execs.remove(&id);
            }
        }
        session.pump_ports(&mut link)?;
        if session.execs.is_empty() {
            loop {
                let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
                if pid <= 0 {
                    break;
                }
                ensure!(pid as u32 != daemon, "time daemon exited");
                if session
                    .engine
                    .as_ref()
                    .is_some_and(|e| e.id() == pid as u32)
                {
                    session.engine = None;
                }
            }
        }
    }
}
