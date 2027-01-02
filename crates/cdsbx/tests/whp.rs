//! Run with CDSBX_RUNTIME pointing at the built pack and `cargo test -p cdsbx --test whp -- --ignored`.
#![cfg(windows)]
use anyhow::{ensure, Context, Result};
use cdsbx::{Config, Host, Input, Launch, Mount, Policy, Profile, PublishedPort, State, Streams};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Output {
    out: Vec<u8>,
    err: Vec<u8>,
    terminal: bool,
    input: Option<Input>,
}
impl Streams for Output {
    fn terminal(&self) -> Option<(u16, u16)> {
        self.terminal.then_some((80, 24))
    }
    fn poll(&mut self) -> Result<Option<Input>> {
        Ok(self.input.take())
    }
    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        if stderr {
            self.err.extend(bytes);
        } else {
            self.out.extend(bytes);
        }
        Ok(())
    }
}

fn host(dir: &tempfile::TempDir) -> Result<Host> {
    Host::open(
        &dir.path().join("state"),
        &PathBuf::from(std::env::var_os("CDSBX_RUNTIME").context("set CDSBX_RUNTIME")?),
    )
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn repeated_template_capture_reports_usable_templates() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    for iteration in 0..5 {
        host.prepare(Profile::Base, false)
            .with_context(|| format!("template capture iteration {}", iteration + 1))?;
    }
    Ok(())
}

fn shell(s: &str) -> Vec<String> {
    vec!["/bin/sh".into(), "-ec".into(), s.into()]
}

fn wait_for(mut condition: impl FnMut() -> bool) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(10);
    while !condition() {
        ensure!(Instant::now() < end, "timed out waiting for guest activity");
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

fn http(port: u16) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.write_all(b"GET / HTTP/1.0\r\n\r\n")?;
    stream.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply)?;
    Ok(reply)
}

#[test]
#[ignore = "requires Windows WHP and a built dev guest"]
fn offline_publish_concurrent_terminal_and_lifecycle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let mapping = PublishedPort {
        host: port,
        guest: 3000,
    };
    host.create(
        "web",
        Config {
            profile: Profile::Dev,
            publish: vec![mapping],
            ..Default::default()
        },
    )?;
    let guard = host.start("web", Launch::Cold)?.context("no supervisor")?;
    let mut output = Output::default();
    let script = "test ! -e /sys/class/net/eth0; dd if=/dev/zero of=index.html bs=65536 count=4; httpd -p 127.0.0.1:3000 -h /workspace";
    ensure!(
        host.exec("web", &shell(script), &mut output)? == 0,
        "{}",
        String::from_utf8_lossy(&output.err)
    );

    // Stall one consumer past its output window while a terminal and a socket run.
    struct Slow {
        ready: std::sync::mpsc::SyncSender<()>,
        resume: std::sync::mpsc::Receiver<()>,
        bytes: usize,
    }
    impl Streams for Slow {
        fn output(&mut self, _: bool, bytes: &[u8]) -> Result<()> {
            if self.bytes == 0 {
                self.ready.send(())?;
                self.resume.recv_timeout(Duration::from_secs(15))?;
            }
            self.bytes += bytes.len();
            Ok(())
        }
    }
    std::thread::scope(|scope| -> Result<()> {
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        let (release, resume) = std::sync::mpsc::sync_channel(1);
        let mut slow = Slow {
            ready,
            resume,
            bytes: 0,
        };
        let other = &host;
        let exec = scope.spawn(move || -> Result<_> {
            let code = other.exec("web", &shell("cat index.html"), &mut slow)?;
            Ok((code, slow.bytes))
        });
        started.recv_timeout(Duration::from_secs(5))?;
        let mut terminal = Output {
            terminal: true,
            input: Some(Input::Keys(b"echo interactive; exit 19\r".to_vec())),
            ..Default::default()
        };
        assert_eq!(
            host.exec("web", &["/bin/sh".into(), "-i".into()], &mut terminal)?,
            19
        );
        assert!(String::from_utf8_lossy(&terminal.out).contains("interactive"));
        assert!(http(port)?.ends_with(&vec![0; 262144]));
        release.send(())?;
        assert_eq!(exec.join().unwrap()?, (0, 262144));
        Ok(())
    })?;

    host.pause("web")?;
    let collision = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    assert!(host.resume("web").is_err());
    assert_eq!(host.inspect("web")?.state, State::Paused);
    drop(collision);
    host.resume("web")?;
    assert!(http(port)?.ends_with(&vec![0; 262144]));
    host.unpublish("web", port)?;
    let collision = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    assert!(host.publish("web", mapping).is_err());
    assert!(host.ports("web")?.is_empty());
    drop(collision);
    host.publish("web", mapping)?;
    assert!(http(port)?.ends_with(&vec![0; 262144]));
    host.stop("web")?;
    guard.wait()?;
    assert_eq!(host.ports("web")?, [mapping]);
    assert_eq!(host.inspect("web")?.state, State::Stopped);
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn detached_networked_start_and_idle_shutdown() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.create(
        "idle",
        Config {
            network: Policy::Allowlist(vec!["example.org".into()]),
            idle_pause_secs: Some(1),
            idle_stop_secs: Some(3),
            ..Default::default()
        },
    )?;
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_cdsbx"))
        .env("CDSBX_HOME", dir.path().join("state"))
        .args(["start", "idle", "--launch", "cold"])
        .output()?;
    ensure!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let check = (|| -> Result<()> {
        assert_eq!(
            host.exec(
                "idle",
                &shell("test -e /sys/class/net/eth0"),
                &mut Output::default()
            )?,
            0
        );
        wait_for(|| host.inspect("idle").is_ok_and(|i| i.state == State::Paused))?;
        wait_for(|| {
            host.inspect("idle")
                .is_ok_and(|i| i.state == State::Stopped)
        })?;
        Ok(())
    })();
    host.reset_all()?;
    check
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn private_clones_and_terminal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.prepare(Profile::Base, false)?;
    let mut ids = vec![];
    for mode in [Launch::Cold, Launch::Restore, Launch::Restore] {
        let mut io = Output::default();
        let (status,actual)=host.run(Config::default(),mode,&shell("test ! -e mark; test ! -e /sys/class/net/eth0; touch mark; cat /etc/machine-id; printf '\\000\\377' >&2; exit 23"),&mut io)?;
        assert_eq!((status, actual), (23, mode));
        assert_eq!(io.err, [0, 255]);
        assert_eq!(io.out.len(), 33);
        assert!(!ids.contains(&io.out));
        ids.push(io.out);
    }
    let mut io = Output {
        terminal: true,
        input: Some(Input::Keys(b"echo tty-ok; exit 29\r".to_vec())),
        ..Default::default()
    };
    let (status, _) = host.run(
        Config::default(),
        Launch::Restore,
        &["/bin/sh".into(), "-i".into()],
        &mut io,
    )?;
    assert_eq!(status, 29);
    assert!(String::from_utf8_lossy(&io.out).contains("tty-ok"));
    let mut io = Output {
        input: Some(Input::Cancel),
        ..Default::default()
    };
    assert_eq!(
        host.run(Config::default(), Launch::Auto, &shell("sleep 15"), &mut io)?
            .0,
        130
    );
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn pause_resume_and_cancel_active_command() -> Result<()> {
    use std::sync::atomic::AtomicUsize;
    #[derive(Default)]
    struct Counter {
        bytes: AtomicUsize,
        cancel: AtomicBool,
    }
    impl Streams for &Counter {
        fn output(&mut self, _: bool, bytes: &[u8]) -> Result<()> {
            self.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
            Ok(())
        }
        fn poll(&mut self) -> Result<Option<Input>> {
            Ok(self.cancel.load(Ordering::Relaxed).then_some(Input::Cancel))
        }
    }
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.create("active", Config::default())?;
    host.start("active", Launch::Cold)?;
    let counter = Counter::default();
    let bytes = || counter.bytes.load(Ordering::Relaxed);
    let result = std::thread::scope(|scope| -> Result<()> {
        let exec = scope.spawn(|| {
            host.exec(
                "active",
                &shell("while :; do echo tick; sleep 0.05; done"),
                &mut &counter,
            )
        });
        let check = (|| -> Result<()> {
            wait_for(|| bytes() > 0)?;
            host.pause("active")?;
            ensure!(
                host.inspect("active")?.state == State::Paused,
                "pause not persisted"
            );
            std::thread::sleep(Duration::from_millis(100));
            let paused = bytes();
            std::thread::sleep(Duration::from_millis(300));
            ensure!(bytes() == paused, "workload ran while paused");
            host.resume("active")?;
            wait_for(|| bytes() > paused)?;
            host.pause("active")
        })();
        counter.cancel.store(true, Ordering::Relaxed);
        ensure!(exec.join().unwrap()? == 130, "command not cancelled");
        check?;
        host.resume("active")?;
        ensure!(
            host.exec("active", &shell("true"), &mut Output::default())? == 0,
            "guest no longer usable"
        );
        Ok(())
    });
    host.stop("active")?;
    result
}

/// Piped stdin without a terminal, as used for guest MCP servers.
struct Piped {
    inputs: std::sync::mpsc::Receiver<Input>,
    out: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    background: bool,
    closed: bool,
}
impl Piped {
    fn new(background: bool) -> (Self, std::sync::mpsc::Sender<Input>) {
        let (send, inputs) = std::sync::mpsc::channel();
        let io = Self {
            inputs,
            out: Default::default(),
            background,
            closed: false,
        };
        (io, send)
    }
}
impl Streams for Piped {
    fn stdin(&self) -> bool {
        true
    }
    fn background(&self) -> bool {
        self.background
    }
    fn poll(&mut self) -> Result<Option<Input>> {
        use std::sync::mpsc::TryRecvError;
        Ok(match self.inputs.try_recv() {
            Ok(input) => Some(input),
            Err(TryRecvError::Empty) => None,
            // Never leave a failed test blocked on a reader waiting for EOF.
            Err(TryRecvError::Disconnected) => {
                (!std::mem::replace(&mut self.closed, true)).then_some(Input::Close)
            }
        })
    }
    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        if !stderr {
            self.out.lock().unwrap().extend(bytes);
        }
        Ok(())
    }
}

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 7 + seed) % 251) as u8).collect()
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn piped_stdin_without_a_supervisor() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.create("direct", Config::default())?;
    ensure!(host.start("direct", Launch::Cold)?.is_none(), "supervised");
    let result = (|| -> Result<()> {
        let (mut io, _input) = Piped::new(true);
        let err = host
            .exec("direct", &["/bin/cat".into()], &mut io)
            .expect_err("background exec without a supervisor");
        ensure!(format!("{err:#}").contains("Container Desktop"), "{err:#}");

        // Larger than the guest window, followed by end of input.
        let (mut io, input) = Piped::new(false);
        let mut expected: Vec<u8> = Vec::new();
        for (len, seed) in [(5, 1), (100 * 1024, 2), (3, 3), (200 * 1024, 4)] {
            let data = pattern(len, seed);
            expected.extend(&data);
            input.send(Input::Keys(data))?;
        }
        input.send(Input::Close)?;
        let out = io.out.clone();
        ensure!(
            host.exec("direct", &["/bin/cat".into()], &mut io)? == 0,
            "cat failed"
        );
        ensure!(*out.lock().unwrap() == expected, "echo mismatch");

        // A reader that exits early must not stall or fail the remaining input.
        let (mut io, input) = Piped::new(false);
        input.send(Input::Keys(pattern(300 * 1024, 5)))?;
        input.send(Input::Close)?;
        let out = io.out.clone();
        let argv = shell("head -c 10");
        ensure!(host.exec("direct", &argv, &mut io)? == 0, "head failed");
        ensure!(*out.lock().unwrap() == pattern(10, 5), "head mismatch");
        Ok(())
    })();
    host.stop("direct")?;
    result
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn background_piped_exec_echoes_resumes_and_lets_the_sandbox_idle() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.create(
        "mcp",
        Config {
            idle_pause_secs: Some(2),
            idle_stop_secs: Some(6),
            ..Default::default()
        },
    )?;
    let guard = host.start_supervised("mcp", Launch::Cold)?;
    let state = || host.inspect("mcp").map(|i| i.state).ok();
    let result = std::thread::scope(|scope| -> Result<()> {
        let (mut io, input) = Piped::new(true);
        let out = io.out.clone();
        let other = &host;
        let exec = scope.spawn(move || other.exec("mcp", &["/bin/cat".into()], &mut io));
        let mut expected: Vec<u8> = Vec::new();
        for (len, seed) in [(6, 1), (90 * 1024, 2), (1, 3), (150 * 1024, 4), (17, 5)] {
            let data = pattern(len, seed);
            expected.extend(&data);
            input.send(Input::Keys(data))?;
        }
        wait_for(|| out.lock().unwrap().len() >= expected.len())?;
        ensure!(*out.lock().unwrap() == expected, "echo mismatch");

        // A connected background exec does not keep the sandbox awake ...
        wait_for(|| state() == Some(State::Paused))?;
        // ... and its input transparently resumes it.
        let data = pattern(70 * 1024, 6);
        expected.extend(&data);
        input.send(Input::Keys(data))?;
        wait_for(|| out.lock().unwrap().len() >= expected.len())?;
        ensure!(
            *out.lock().unwrap() == expected,
            "echo after resume mismatch"
        );
        ensure!(state() == Some(State::Running), "not resumed");
        input.send(Input::Close)?;
        ensure!(exec.join().unwrap()? == 0, "cat did not exit cleanly");

        // An idle background exec ends when the sandbox idles out.
        let (mut io, _input) = Piped::new(true);
        let idle = scope.spawn(move || other.exec("mcp", &["/bin/cat".into()], &mut io));
        wait_for(|| state() == Some(State::Paused))?;
        wait_for(|| state() == Some(State::Stopped))?;
        ensure!(
            idle.join().unwrap().is_err(),
            "background exec outlived the VM"
        );
        Ok(())
    });
    if state() != Some(State::Stopped) {
        host.stop("mcp")?;
    }
    guard.wait()?;
    result
}

#[test]
#[ignore = "requires Windows WHP, Git and a built guest"]
fn copied_workspace_is_private_and_export_is_explicit() -> Result<()> {
    use std::{fs, process::Command};
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src"))?;
    fs::write(repo.join("src").join("file"), "original")?;
    fs::write(repo.join("untracked"), "private")?;
    for args in [["init", "-q"], ["add", "src"]] {
        ensure!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()?
                .success(),
            "git failed"
        );
    }
    host.create(
        "copy",
        Config {
            workspace: Some(repo.clone()),
            ..Default::default()
        },
    )?;
    host.start("copy", Launch::Cold)?;
    let result = (|| -> Result<()> {
        let mut io = Output::default();
        ensure!(host.exec("copy",&shell("test ! -e untracked; test ! -e .git; grep original src/file; echo changed > src/file; touch added"),&mut io)?==0,"{}",String::from_utf8_lossy(&io.err));
        ensure!(
            host.diff("copy")? == ["A added", "M src/file"],
            "unexpected diff"
        );
        ensure!(
            host.export("copy", &repo).is_err(),
            "overwrote existing target"
        );
        let export = dir.path().join("review");
        host.export("copy", &export)?;
        ensure!(
            fs::read(repo.join("src").join("file"))? == b"original",
            "host changed"
        );
        ensure!(
            fs::read(export.join("src").join("file"))? == b"changed\n",
            "export missing"
        );
        ensure!(
            host.exec("copy", &shell("ln -s src/file link"), &mut io)? == 0,
            "symlink creation failed"
        );
        let unsafe_target = dir.path().join("bad");
        ensure!(
            host.export("copy", &unsafe_target).is_err() && !unsafe_target.exists(),
            "export accepted a link"
        );
        Ok(())
    })();
    host.stop("copy")?;
    result
}

#[test]
#[ignore = "requires Windows WHP, the dev guest and public HTTPS"]
fn proxy_policies_on_restored_guest() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.prepare(Profile::Dev, true)?;
    for network in [
        Policy::Allowlist(vec!["example.org".into()]),
        Policy::Denylist(vec!["example.com".into()]),
    ] {
        let mut io = Output::default();
        let script = r#"
            curl -fsS --max-time 15 https://example.org -o /dev/null
            test "$(curl -s --max-time 5 -o /dev/null -w '%{http_connect}' https://example.com || true)" = 403
            if curl --noproxy '*' --max-time 2 -ks https://1.1.1.1 -o /dev/null; then exit 1; fi
        "#;
        let (code, _) = host.run(
            Config {
                profile: Profile::Dev,
                network,
                ..Default::default()
            },
            Launch::Restore,
            &shell(script),
            &mut io,
        )?;
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&io.err));
    }
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP, the dev guest and public HTTP and HTTPS"]
fn brokered_and_native_firewall_policies_on_a_real_guest() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.prepare(Profile::Dev, true)?;
    let yaml = |text: &str| Policy::from_yaml(serde_yaml::from_str(text).unwrap());
    let brokered = yaml(
        "{mode: brokered, default: deny, rules: [
            {action: allow, protocol: https, domains: [example.org]},
            {action: allow, protocol: http, domains: [example.com], ports: [80], methods: [GET], paths: ['/']}]}",
    )?;
    let brokered_script = r#"
        curl -fsS --max-time 15 https://example.org -o /dev/null
        curl -fsS --max-time 15 http://example.com/ -o /dev/null
        test "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' http://example.com/blocked)" = 403
        test "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X POST http://example.com/)" = 403
        test "$(curl -s --max-time 5 -o /dev/null -w '%{http_connect}' https://example.com || true)" = 403
        if curl --noproxy '*' --max-time 2 -ks https://1.1.1.1 -o /dev/null; then exit 1; fi
    "#;
    let firewall = yaml(
        "{mode: firewall, default: deny, dns: true, rules: [
            {name: https, action: allow, protocol: tcp, ports: [443]}]}",
    )?;
    let firewall_script = r#"
        test -z "${HTTPS_PROXY:-}"
        grep -qx 'nameserver 10.0.0.1' /etc/resolv.conf
        curl -fsS --max-time 15 https://example.org -o /dev/null
        if curl --max-time 4 -s http://example.org -o /dev/null; then exit 1; fi
        if curl --max-time 4 -ks https://192.168.0.1 -o /dev/null; then exit 1; fi
    "#;
    for (network, script) in [(brokered, brokered_script), (firewall, firewall_script)] {
        let mut io = Output::default();
        let (code, _) = host.run(
            Config {
                profile: Profile::Dev,
                network,
                ..Default::default()
            },
            Launch::Auto,
            &shell(script),
            &mut io,
        )?;
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&io.err));
    }
    Ok(())
}

#[test]
#[ignore = "requires WHP, the dev guest and public HTTPS"]
fn hybrid_gateway_is_scoped_on_cold_and_restored_guests() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let policy = cdsbx::read_policy(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("hybrid.yaml"),
    )?;
    let decoy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    decoy.set_nonblocking(true)?;
    let port = decoy.local_addr()?.port();
    let script = format!(
        r#"
        curl -fsS --max-time 25 https://github.com/ -o /dev/null -w 'received=%{{size_download}} speed=%{{speed_download}}\n'
        test "$(curl -s --max-time 4 -o /dev/null -w '%{{http_connect}}' https://example.org || true)" = 403
        test ! -s /etc/resolv.conf
        for target in 10.0.0.1:{port} 10.0.0.1:53 169.254.169.254:80 192.168.0.1:443 1.1.1.1:443; do
            if curl --noproxy '*' -s -o /dev/null --connect-timeout 1 --max-time 2 "http://$target"; then exit 1; fi
        done
    "#
    );
    host.prepare(Profile::Dev, true)?;
    for mode in [Launch::Cold, Launch::Restore] {
        let mut io = Output::default();
        let (code, actual) = host.run(
            Config {
                profile: Profile::Dev,
                network: policy.clone(),
                ..Default::default()
            },
            mode,
            &shell(&script),
            &mut io,
        )?;
        ensure!(
            actual == mode && code == 0,
            "{mode:?} status {code}: {} {}",
            String::from_utf8_lossy(&io.err),
            String::from_utf8_lossy(&io.out)
        );
        eprintln!("{actual:?}: {}", String::from_utf8_lossy(&io.out));
        assert_eq!(
            decoy.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires WHP, rebuilt dev guest and public HTTPS"]
fn hybrid_direct_tcp_is_independent_and_other_brokers_are_unreachable() -> Result<()> {
    use std::net::ToSocketAddrs;
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let ip = ("example.org.", 443)
        .to_socket_addrs()?
        .find(|addr| addr.is_ipv4())
        .context("example.org IPv4")?
        .ip();
    let first = Policy::from_yaml(serde_yaml::from_str(
        "mode: hybrid\ndomains: [example.org]",
    )?)?;
    host.create(
        "first",
        Config {
            profile: Profile::Dev,
            network: first,
            ..Default::default()
        },
    )?;
    let guard = host.start_supervised("first", Launch::Cold)?;
    let mut output = Output::default();
    assert_eq!(
        host.exec("first", &shell("printf '%s' \"$HTTPS_PROXY\""), &mut output)?,
        0
    );
    let proxy = std::str::from_utf8(&output.out)?;
    let port: u16 = proxy
        .strip_prefix("http://10.0.0.1:")
        .context("missing broker")?
        .parse()?;
    let second = Policy::from_yaml(serde_yaml::from_str(&format!(
        r#"
mode: hybrid
dns: policy
rules:
  - {{action: allow, protocol: tcp, destinations: [{ip}], ports: [443]}}
  - {{action: deny, domains: [example.org]}}
"#
    ))?)?;
    let script = format!(
        r#"
        if nslookup example.org; then exit 1; fi
        test "$(curl --max-time 3 -s -o /dev/null -w '%{{http_connect}}' https://example.org/ || true)" = 403
        test "$(curl -x http://10.0.0.1:{port} --max-time 3 -s -o /dev/null -w '%{{http_connect}}' https://example.org/ || true)" = 000
        curl --noproxy '*' --max-time 15 --resolve example.org:443:{ip} -fsS https://example.org/ -o /dev/null
        if curl --noproxy '*' --max-time 3 -s http://{ip}/ -o /dev/null; then exit 1; fi
        if curl --noproxy '*' --max-time 3 -s 'http://[::ffff:127.0.0.1]:{port}/' -o /dev/null; then exit 1; fi
    "#
    );
    let mut io = Output::default();
    let result = host.run(
        Config {
            profile: Profile::Dev,
            network: second,
            ..Default::default()
        },
        Launch::Cold,
        &shell(&script),
        &mut io,
    );
    host.stop("first")?;
    guard.wait()?;
    ensure!(result?.0 == 0, "{}", String::from_utf8_lossy(&io.err));
    assert!(host
        .network_events("first", 0)?
        .0
        .iter()
        .all(|e| e.action == cdsbx::policy::EventAction::Apply));
    Ok(())
}

#[test]
#[ignore = "requires WHP and rebuilt guest"]
fn hybrid_native_deadline_stops_worker_and_restarts_without_expired_grant() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let end = time::OffsetDateTime::now_utc() + time::Duration::seconds(9);
    let network = Policy::from_yaml(serde_yaml::from_str(&format!(
        r#"
mode: hybrid
rules:
  - {{action: allow, protocol: udp, destinations: [10.20.40.20], ports: [123], private: true, expires: '{}'}}
"#,
        end.format(&time::format_description::well_known::Rfc3339)?
    ))?)?;
    host.create(
        "lease",
        Config {
            network,
            ..Default::default()
        },
    )?;
    let guard = host.start_supervised("lease", Launch::Cold)?;
    assert_eq!(host.inspect("lease")?.state, State::Running);
    wait_for(|| {
        host.inspect("lease")
            .is_ok_and(|s| s.state == State::Stopped)
    })?;
    let _ = guard.wait();
    assert!(time::OffsetDateTime::now_utc() >= end);
    let guard = host.start_supervised("lease", Launch::Cold)?;
    let rules = host
        .inspect("lease")?
        .config
        .network
        .native_rules()?
        .unwrap();
    assert!(!rules.allow.iter().any(|rule| rule.contains("10.20.40.20")));
    host.stop("lease")?;
    guard.wait()
}

#[test]
#[ignore = "requires WHP, rebuilt dev guest and public HTTP/HTTPS"]
fn hybrid_policy_dns_transparent_streams_and_inspection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let network = Policy::from_yaml(serde_yaml::from_str(
        r#"
mode: hybrid
dns: policy
transparent: true
auditLog: true
rules:
  - {name: tls, action: allow, protocol: https, domains: [github.com]}
  - {name: basic, action: allow, protocol: http, domains: [example.com], methods: [GET], paths: ['/']}
  - {name: inspect, action: allow, protocol: https, domains: [example.org], inspect: true, methods: [GET], paths: ['/']}
  - {name: pin, action: allow, protocol: https, domains: [api.github.com], destinations: [93.184.216.0/24]}
  - {action: deny, destinations: [192.168.0.0/16]}
"#,
    )?)?;
    host.create(
        "transparent",
        Config {
            profile: Profile::Dev,
            network,
            ..Config::default()
        },
    )?;
    let guard = host.start_supervised("transparent", Launch::Cold)?;
    let mut io = Output::default();
    let script = r#"
        set -x
        grep -qx 'nameserver 10.0.0.53' /etc/resolv.conf
        nslookup github.com | grep '198\.18\.'
        if nslookup blocked.example; then exit 1; fi
        if nslookup dns.google; then exit 1; fi
        if nslookup api.github.com; then exit 1; fi
        unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy
        curl --max-time 20 -fsS https://github.com/ -o /dev/null
        curl --max-time 20 -fsS http://example.com/ -o /dev/null
        curl --max-time 20 -fsS https://example.org/ -o /dev/null
        if curl --max-time 5 -fs https://example.org/private -o /dev/null; then exit 1; fi
        if curl --max-time 5 -fs -H 'Host: example.com' https://example.org/ -o /dev/null; then exit 1; fi
        if curl --max-time 5 -fs -H 'Host: example.org' http://example.com/ -o /dev/null; then exit 1; fi
        if curl --max-time 5 -fks --connect-to denied.example:443:github.com:443 https://denied.example/ -o /dev/null; then exit 1; fi
    "#;
    let status = host.exec("transparent", &shell(script), &mut io);
    host.stop("transparent")?;
    guard.wait()?;
    let events = host.network_events("transparent", 0)?.0;
    assert_eq!(
        host.verify_network_audit("transparent")?,
        events.len() as u64
    );
    ensure!(
        status? == 0,
        "{}\n{}\n{:?}",
        String::from_utf8_lossy(&io.err),
        String::from_utf8_lossy(&io.out),
        events
            .iter()
            .filter(|e| e.action != cdsbx::policy::EventAction::Apply)
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
    );
    assert!(events
        .iter()
        .any(|e| e.action == cdsbx::policy::EventAction::Dns
            && e.host.as_deref() == Some("blocked.example")
            && e.reason
                .as_deref()
                .is_some_and(|s| s.starts_with("NXDOMAIN"))));
    assert!(events
        .iter()
        .any(|e| e.rule.as_deref() == Some("inspect") && e.bytes_in > 0));
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn persistent_disk_and_live_mounts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let ro = dir.path().join("source");
    let rw = dir.path().join("result");
    std::fs::create_dir(&ro)?;
    std::fs::create_dir(&rw)?;
    std::fs::write(ro.join("file"), "data")?;
    host.create(
        "example",
        Config {
            mounts: vec![
                Mount {
                    host: ro.clone(),
                    guest: "/mnt/input".into(),
                    writable: false,
                },
                Mount {
                    host: rw.clone(),
                    guest: "/mnt/output".into(),
                    writable: true,
                },
            ],
            ..Default::default()
        },
    )?;
    host.start("example", Launch::Cold)?;
    let mut io = Output::default();
    let test = (|| -> Result<()> {
        assert_eq!(
            host.exec(
                "example",
                &shell(
                    "! touch /mnt/input/no; cp /mnt/input/file /mnt/output/file; echo saved > mark"
                ),
                &mut io
            )?,
            0
        );
        assert!(!ro.join("no").exists());
        assert_eq!(std::fs::read(rw.join("file"))?, b"data");
        host.pause("example")?;
        assert_eq!(host.inspect("example")?.state, State::Paused);
        assert!(host.exec("example", &shell("true"), &mut io).is_err());
        host.resume("example")?;
        host.stop("example")?;
        host.start("example", Launch::Cold)?;
        assert_eq!(
            host.exec("example", &shell("grep -q saved mark"), &mut io)?,
            0
        );
        Ok(())
    })();
    host.stop("example")?;
    host.remove("example")?;
    test
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn single_use_pool() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.prepare(Profile::Base, false)?;
    let quit = AtomicBool::new(false);
    std::thread::scope(|scope| -> Result<()> {
        let server = scope.spawn(|| host.serve_pool(|| quit.load(Ordering::Acquire)));
        let result = (|| -> Result<()> {
            wait_for(|| host.pool_ready().unwrap_or(false))?;
            let mut io = Output::default();
            let (code, mode) = host.run(
                Config {
                    env: [("CUSTOM".into(), "ok".into())].into(),
                    ..Default::default()
                },
                Launch::Auto,
                &shell(r#"test "$CUSTOM" = ok"#),
                &mut io,
            )?;
            ensure!(
                code == 0 && mode == Launch::Restore,
                "pool ignored command settings"
            );
            let mut ids = Vec::new();
            for _ in 0..3 {
                let start = Instant::now();
                while !host.pool_ready()? {
                    ensure!(
                        start.elapsed() < Duration::from_secs(10) && !server.is_finished(),
                        "pool unavailable"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                let mut io = Output::default();
                let (code, mode) = host.run(
                    Config::default(),
                    Launch::Auto,
                    &shell("test ! -f mark; touch mark; cat /etc/machine-id"),
                    &mut io,
                )?;
                ensure!(
                    code == 0 && mode == Launch::Pool && !ids.contains(&io.out),
                    "pool guest not fresh"
                );
                ids.push(io.out);
            }
            Ok(())
        })();
        quit.store(true, Ordering::Release);
        server.join().unwrap()?;
        result
    })
}

#[test]
#[ignore = "requires Windows WHP and rebuilt Docker guest"]
fn hybrid_docker_bridge_reaches_only_the_granted_host_service() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    server.set_nonblocking(true)?;
    let port = server.local_addr()?.port();
    let network = Policy::from_yaml(serde_yaml::from_str(&format!(
        r#"
mode: hybrid
transparent: true
rules:
  - name: local
    action: allow
    protocol: tcp
    host: true
    ports: [{port}]
    limits: {{requestsPerMinute: 1, uploadBytes: 4096, bytesPerSecond: 8192}}
"#
    ))?)?;
    let script = format!(
        r#"
        mkdir -p build/bin build/lib
        cp /bin/busybox build/bin/busybox
        cp /lib/ld-musl-x86_64.so.1 build/lib
        printf 'FROM scratch\nCOPY . /\n' > build/Dockerfile
        docker build -q --provenance=false -t local:1 build
        docker run --rm local:1 /bin/busybox wget -T 5 -qO- http://host.cdsbx.internal:{port}/ | grep '^granted$'
        if curl --max-time 5 -fs --noproxy '*' http://host.cdsbx.internal:{port}/; then exit 1; fi
        if curl --max-time 3 -fs --noproxy '*' http://10.0.0.1:{port}/; then exit 1; fi
    "#
    );
    let mut io = Output::default();
    host.create(
        "bridge",
        Config {
            profile: Profile::Docker,
            network,
            ..Default::default()
        },
    )?;
    let guard = host.start_supervised("bridge", Launch::Cold)?;
    let done = AtomicBool::new(false);
    let status = std::thread::scope(|scope| -> Result<i32> {
        let handler = scope.spawn(|| -> Result<usize> {
            let mut count = 0;
            while !done.load(Ordering::Acquire) {
                match server.accept() {
                    Ok((mut socket, _)) => {
                        count += 1;
                        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
                        let mut data = [0; 1024];
                        let n = socket.read(&mut data)?;
                        ensure!(data[..n].starts_with(b"GET / "), "not HTTP");
                        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ngranted\n")?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(10)),
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(count)
        });
        let code = host.exec("bridge", &shell(&script), &mut io);
        done.store(true, Ordering::Release);
        let count = handler.join().unwrap()?;
        ensure!(
            count == 1,
            "{count} connections: {}",
            String::from_utf8_lossy(&io.err)
        );
        code
    });
    host.stop("bridge")?;
    guard.wait()?;
    ensure!(status? == 0, "{}", String::from_utf8_lossy(&io.err));
    assert!(host
        .network_events("bridge", 0)?
        .0
        .iter()
        .any(|e| e.reason.as_deref() == Some("request limit reached")));
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP, rebuilt dev guest and session-only test credential storage"]
fn hybrid_authenticated_peer_reaches_only_the_named_publication() -> Result<()> {
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredWriteW, CREDENTIALW, CRED_PERSIST_SESSION, CRED_TYPE_GENERIC,
    };
    struct TestCredential(Vec<u16>);
    impl Drop for TestCredential {
        fn drop(&mut self) {
            if unsafe { CredDeleteW(self.0.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
                eprintln!(
                    "could not remove test credential: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
    let random = || -> Result<String> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(format!("{:032x}", u128::from_ne_bytes(bytes)))
    };
    let alias = format!("test-{}", random()?);
    let mut target: Vec<_> = format!("cdsbx:publish:{alias}\0").encode_utf16().collect();
    let mut token = zeroize::Zeroizing::new(random()?.encode_utf16().collect::<Vec<_>>());
    let entry = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        CredentialBlob: token.as_mut_ptr().cast(),
        CredentialBlobSize: (token.len() * 2) as u32,
        Persist: CRED_PERSIST_SESSION,
        ..Default::default()
    };
    if unsafe { CredWriteW(&entry, 0) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let _credential = TestCredential(target);
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let mut config = Config {
        profile: Profile::Dev,
        publish: vec![PublishedPort {
            host: port,
            guest: 3000,
        }],
        ..Default::default()
    };
    config.set_publish_auth(&format!("{port}:{alias}"))?;
    host.create("web", config)?;
    let publisher = host.start_supervised("web", Launch::Cold)?;
    let mut io = Output::default();
    assert_eq!(
        host.exec(
            "web",
            &shell("echo peer-ok > /tmp/index.html; httpd -p 127.0.0.1:3000 -h /tmp"),
            &mut io
        )?,
        0
    );
    let network = Policy::from_yaml(serde_yaml::from_str(&format!(
        r#"
mode: hybrid
transparent: true
rules:
  - {{action: allow, protocol: tcp, peers: [web], ports: [{port}]}}
"#
    ))?)?;
    let command = format!(
        r#"
        curl --noproxy '*' --max-time 8 -fsS http://web.peer.cdsbx.internal:{port}/ | grep '^peer-ok$'
        if nslookup other.peer.cdsbx.internal; then exit 1; fi
        if curl --noproxy '*' --max-time 3 -fs http://host.cdsbx.internal:{port}/; then exit 1; fi
    "#
    );
    let result = host.run(
        Config {
            profile: Profile::Dev,
            network,
            ..Default::default()
        },
        Launch::Cold,
        &shell(&command),
        &mut io,
    );
    host.unpublish("web", port)?;
    assert!(host.inspect("web")?.config.publish_auth.is_empty());
    host.stop("web")?;
    publisher.wait()?;
    ensure!(result?.0 == 0, "{}", String::from_utf8_lossy(&io.err));
    Ok(())
}

#[test]
#[ignore = "requires WHP and rebuilt dev guest"]
fn hybrid_expiring_broker_grant_revokes_an_open_stream_without_stopping_the_vm() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let end = time::OffsetDateTime::now_utc() + time::Duration::seconds(9);
    let network = Policy::from_yaml(serde_yaml::from_str(&format!(
        r#"
mode: hybrid
transparent: true
rules:
  - {{action: allow, protocol: tcp, host: true, ports: [{port}], expires: '{}'}}
"#,
        end.format(&time::format_description::well_known::Rfc3339)?
    ))?)?;
    host.create(
        "lease",
        Config {
            profile: Profile::Dev,
            network,
            ..Default::default()
        },
    )?;
    let guard = host.start_supervised("lease", Launch::Cold)?;
    // Leave the test-owned listener unanswered. Only the broker should end the stream.
    let script =
        format!("curl --noproxy '*' --max-time 15 -fsS http://host.cdsbx.internal:{port}/");
    let mut io = Output::default();
    let status = host.exec("lease", &shell(&script), &mut io)?;
    assert_ne!(status, 0);
    assert_ne!(status, 28, "curl timed out instead of observing revocation");
    assert!(time::OffsetDateTime::now_utc() >= end);
    assert_eq!(host.inspect("lease")?.state, State::Running);
    host.stop("lease")?;
    guard.wait()?;
    assert!(host
        .network_events("lease", 0)?
        .0
        .iter()
        .any(|event| event.action == cdsbx::policy::EventAction::Revoke));
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP and rebuilt guest"]
fn hybrid_emergency_block_covers_paused_vm_and_preserves_offline_access() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let network = Policy::from_yaml(serde_yaml::from_str(
        "mode: hybrid\ndomains: [example.org]",
    )?)?;
    host.create(
        "online",
        Config {
            network,
            ..Default::default()
        },
    )?;
    host.create("offline", Config::default())?;
    let guard = host.start_supervised("online", Launch::Cold)?;
    host.pause("online")?;
    host.block_network()?;
    wait_for(|| {
        host.inspect("online")
            .is_ok_and(|s| s.state == State::Stopped)
    })?;
    // An emergency kill can disconnect the supervisor before normal shutdown.
    let _ = guard.wait();
    assert!(host.start("online", Launch::Cold).is_err());
    let offline = host.start_supervised("offline", Launch::Cold)?;
    assert!(host.publish("offline", "8999:8000".parse()?).is_err());
    host.stop("offline")?;
    offline.wait()?;
    host.unblock_network()?;
    let guard = host.start_supervised("online", Launch::Cold)?;
    host.stop("online")?;
    guard.wait()
}

#[test]
#[ignore = "requires Windows WHP and the Docker guest"]
fn private_engine_and_compose() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.prepare(Profile::Docker, false)?;
    let mut io = Output::default();
    let script = r#"
        mkdir -p build/bin build/lib
        cp /bin/busybox build/bin/sh
        cp /lib/ld-musl-x86_64.so.1 build/lib
        printf 'FROM scratch\nCOPY . /\nCMD ["/bin/sh","-c","echo ok"]\n' > build/Dockerfile
        docker build -q --provenance=false -t local:1 build
        docker run --rm -p 8080 local:1
        printf 'services:\n  first:\n    image: local:1\n  second:\n    image: local:1\n' > compose.yaml
        docker compose up --no-build --pull never
        test "$(docker compose ps -aq --filter status=exited | wc -l)" = 2
        docker compose down
    "#;
    let (status, _) = host.run(
        Config {
            profile: Profile::Docker,
            ..Default::default()
        },
        Launch::Restore,
        &shell(script),
        &mut io,
    )?;
    assert_eq!(status, 0, "{}", String::from_utf8_lossy(&io.err));
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP and the Docker guest with erofs-utils"]
fn built_docker_image_retains_private_engine_offline() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let build = Config {
        profile: Profile::Docker,
        env: [("MARKER".into(), "ready".into())].into(),
        ..Default::default()
    };
    let id = host.build_image(
        &build,
        &[
            shell(r#"test ! -e /sys/class/net/eth0; printf '#!/bin/sh\necho %s\n' "$MARKER" > /usr/local/bin/marker"#),
            vec!["chmod".into(), "+x".into(), "/usr/local/bin/marker".into()],
        ],
    )?;
    let mut io = Output::default();
    let (status, actual) = host.run(
        Config {
            profile: Profile::Docker,
            image: Some(id),
            ..Default::default()
        },
        Launch::Auto,
        &shell(
            r#"
            test ! -e /sys/class/net/eth0
            test -z "${HTTPS_PROXY-}${MARKER-}"
            test "$(marker)" = ready
            docker info >/dev/null
        "#,
        ),
        &mut io,
    )?;
    assert_eq!(actual, Launch::Cold);
    assert_eq!(status, 0, "{}", String::from_utf8_lossy(&io.err));
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP and a built guest with erofs-utils"]
fn built_images_are_cached_immutable_and_chainable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let err = host
        .build_image(&Config::default(), &[shell("touch partial; exit 23")])
        .unwrap_err();
    assert!(err.to_string().contains("status 23"), "{err:#}");
    for subdir in ["images", "runs"] {
        assert!(std::fs::read_dir(dir.path().join("state").join(subdir))?
            .next()
            .is_none());
    }

    let commands = [shell(
        "test ! -e partial; echo base > /usr/local/bin/mark; touch /tmp/transient",
    )];
    let id = host.build_image(&Config::default(), &commands)?;
    let modified = host.image_modified(&id)?;
    assert_eq!(host.build_image(&Config::default(), &commands)?, id);
    assert_eq!(host.image_modified(&id)?, modified);
    host.remove_image(&id)?;
    assert_eq!(host.build_image(&Config::default(), &commands)?, id);
    let child = host.build_image(
        &Config {
            image: Some(id.clone()),
            user: Some("user".into()),
            workdir: Some("/home/user".into()),
            ..Default::default()
        },
        &[shell(
            "test $(id -u) = 1000; cat /usr/local/bin/mark > saved",
        )],
    )?;
    host.remove_image(&id)?;
    assert_eq!(host.list_images()?, std::slice::from_ref(&child));
    let config = Config {
        image: Some(child),
        workdir: Some("/home/user".into()),
        env: [("VALUE".into(), "two words".into())].into(),
        ..Default::default()
    };
    host.create("built", config.clone())?;
    host.start("built", Launch::Auto)?;
    let result = (|| -> Result<()> {
        let mut io = Output::default();
        let script = r#"
            test "$(id -u):$HOME:$PWD:$VALUE" = '1000:/home/user:/home/user:two words'
            test ! -e /tmp/transient
            grep -q base saved
            echo changed > saved
            echo project > /workspace/project
        "#;
        assert_eq!(
            host.exec("built", &shell(script), &mut io)?,
            0,
            "{}",
            String::from_utf8_lossy(&io.err)
        );
        assert_eq!(host.diff("built")?, ["A project"]);
        host.stop("built")?;
        host.start("built", Launch::Cold)?;
        assert_eq!(
            host.exec("built", &shell("grep -q changed saved"), &mut io)?,
            0
        );
        Ok(())
    })();
    host.stop("built")?;
    result?;
    let mut io = Output::default();
    let (status, _) = host.run(
        config,
        Launch::Cold,
        &shell("grep -q base saved; test ! -e /workspace/project"),
        &mut io,
    )?;
    assert_eq!(status, 0, "{}", String::from_utf8_lossy(&io.err));
    host.reset_all()?;
    assert!(host.list_images()?.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP, the dev guest and public Alpine/npm HTTPS"]
fn built_packages_work_without_build_network() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let registry = std::env::var("CDSBX_TEST_NPM_REGISTRY")
        .unwrap_or_else(|_| "https://registry.npmjs.org/".into());
    let domain = registry
        .strip_prefix("https://")
        .and_then(|url| url.split('/').next())
        .context("use an HTTPS test registry")?;
    let mut domains = vec!["dl-cdn.alpinelinux.org".into(), domain.into()];
    if let Ok(extra) = std::env::var("CDSBX_TEST_NPM_DOMAINS") {
        domains.extend(extra.split(',').map(str::to_owned));
    }
    let id = host.build_image(
        &Config {
            profile: Profile::Dev,
            network: Policy::Allowlist(domains),
            env: [("npm_config_registry".into(), registry)].into(),
            ..Default::default()
        },
        &[
            shell("apk add --no-cache nodejs npm"),
            shell("npm install --ignore-scripts --no-audit --no-fund --fetch-retries=0 --fetch-timeout=15000 is-number@7.0.0"),
        ],
    )?;
    let mut io = Output::default();
    let (status, _) = host.run(
        Config {
            profile: Profile::Dev,
            image: Some(id),
            ..Default::default()
        },
        Launch::Auto,
        &shell("test ! -e /sys/class/net/eth0; node --version; test -f node_modules/is-number/index.js"),
        &mut io,
    )?;
    assert_eq!(status, 0, "{}", String::from_utf8_lossy(&io.err));
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP, the dev guest and public Alpine/PyPI HTTPS"]
fn python_profile_runs_build_commands_and_imports_offline() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("python.yaml");
    let index = std::env::var("CDSBX_TEST_PYPI_INDEX")
        .unwrap_or_else(|_| "https://pypi.org/simple/".into());
    let url = reqwest::Url::parse(&index)?;
    ensure!(
        url.scheme() == "https" && url.username().is_empty() && url.password().is_none() && url.query().is_none(),
        "use a credential-free HTTPS test index"
    );
    let domain = url.host_str().context("missing Python index host")?;
    let mut domains = vec!["dl-cdn.alpinelinux.org".to_owned(), domain.to_owned()];
    if domain == "pypi.org" {
        domains.push("files.pythonhosted.org".into());
    }
    if let Ok(extra) = std::env::var("CDSBX_TEST_PYPI_DOMAINS") {
        domains.extend(extra.split(',').map(str::to_owned));
    }
    let rules: Vec<_> = domains.iter().map(|d| serde_json::json!({"allow": format!("https://{d}")})).collect();
    let recipe = serde_json::json!({
        "version": 1, "kind": "Profile", "name": "python-tools", "extends": "dev",
        "build": {
            "pypi": ["six==1.17.0"],
            "environment": {"PIP_INDEX_URL": index},
            "commands": [["python3", "-c", "import six; open('/opt/version', 'w').write(six.__version__)"]],
            "network": {"mode": "rules", "rules": rules}
        },
        "network": {"mode": "none"}
    });
    std::fs::write(&path, serde_yaml::to_string(&recipe)?)?;
    let config = host.build_profile(host.plan_profile(&path, None, None)?, false)?;
    let mut io = Output::default();
    let (status, _) = host.run(
        config,
        Launch::Cold,
        &shell("test ! -e /sys/class/net/eth0; python3 -c 'import six; assert six.__version__ == open(\"/opt/version\").read() == \"1.17.0\"'"),
        &mut io,
    )?;
    assert_eq!(status, 0, "{}", String::from_utf8_lossy(&io.err));
    Ok(())
}

#[test]
fn reset_recovers_after_interruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("state");
    let host = Host::open(&state, &dir.path().join("missing-runtime"))?;
    std::fs::write(state.join("reset.requested"), b"")?;
    std::fs::write(state.join("templates/partial"), b"")?;
    host.reset_all()?;
    assert!(!state.join("reset.requested").exists());
    assert!(!state.join("templates/partial").exists());
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn fixed_https_operation_does_not_grant_a_general_proxy() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let network = Policy::from_yaml(serde_yaml::from_str(
        "mode: services\nservices: [{name: EXAMPLE, domain: example.org, method: GET, path: /}]",
    )?)?;
    let mut output = Output::default();
    let script = r#"
        test -n "$CDSBX_EXAMPLE_URL"
        curl --noproxy '*' -fsS --max-time 15 "$CDSBX_EXAMPLE_URL" -o /dev/null
        if curl --noproxy '*' -fs --max-time 5 "${CDSBX_EXAMPLE_URL}other"; then exit 1; fi
        if curl -fs --max-time 5 https://example.org; then exit 1; fi
        if curl --noproxy '*' -fs --max-time 3 https://example.org; then exit 1; fi
    "#;
    let (status, _) = host.run(
        Config {
            profile: Profile::Dev,
            network,
            ..Default::default()
        },
        Launch::Cold,
        &shell(script),
        &mut output,
    )?;
    ensure!(status == 0, "{}", String::from_utf8_lossy(&output.err));
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn docker_profile_layers_preserve_engine_and_lockdown() -> Result<()> {
    use std::fs;
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let file = dir.path().join("layer.yaml");
    fs::write(
        &file,
        r#"
version: 1
kind: Profile
name: local-agent
build:
  commands:
    - [/bin/sh, -ec, 'echo installed >/opt-marker']
runtime:
  command: [/bin/sh, -ec, 'test ! -e /sys/class/net/eth0; grep installed /opt-marker; docker info >/dev/null']
lockdown: true
"#,
    )?;
    let plan = host.plan_profile(&file, Some("docker".into()), None)?;
    let built = host.build_profile(plan, false)?;
    assert_eq!(built.memory_mib(), 8192);
    let id = built.image.clone().context("missing image")?;
    host.create("demo", built.clone())?;
    host.remove_profile("local-agent")?;
    ensure!(
        host.prune_images(None, true, None)?.is_empty(),
        "named guest lost image reference"
    );
    let guard = host.start_supervised("demo", Launch::Cold)?;
    let result = (|| -> Result<()> {
        ensure!(
            host.publish("demo", "8100:3000".parse()?).is_err(),
            "live publish bypassed lockdown"
        );
        let mut io = Output::default();
        let code = host.exec("demo", &built.command, &mut io)?;
        ensure!(code == 0, "{}", String::from_utf8_lossy(&io.err));
        Ok(())
    })();
    host.stop("demo")?;
    guard.wait()?;
    result?;
    host.remove("demo")?;
    assert_eq!(host.prune_images(None, false, None)?, [id]);
    assert!(host.list_images()?.is_empty());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn profile_cli_approves_one_plan_and_launches_its_exact_configuration() -> Result<()> {
    use std::{fs, process::Command};
    let dir = tempfile::tempdir()?;
    let home = dir.path().join("state");
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_cdsbx"))
            .current_dir(dir.path())
            .env("CDSBX_HOME", &home)
            .env(
                "CDSBX_RUNTIME",
                std::path::absolute(
                    std::env::var_os("CDSBX_RUNTIME").context("set CDSBX_RUNTIME")?,
                )?,
            )
            .args(args)
            .output()
            .map_err(anyhow::Error::from)
    };
    let recipe = dir.path().join("local.yaml");
    let yaml = r#"
version: 1
kind: Profile
name: local
extends: base
lockdown: true
resources: {cpus: 2, memory: 768MiB}
environment: {EXPECTED: approved}
runtime:
  command: [/bin/sh, -ec, 'test ! -e /sys/class/net/eth0; test "$(grep -c ^processor /proc/cpuinfo)" = 2; echo "$EXPECTED"']
"#;
    fs::write(&recipe, yaml)?;
    let plan = cli(&["profile", "plan", "local.yaml"])?;
    let output = String::from_utf8(plan.stderr)?;
    let hash = output
        .rsplit_once("Plan SHA256: ")
        .context(output.clone())?
        .1
        .trim();
    fs::write(&recipe, yaml.replace("approved", "changed"))?;
    assert!(
        !cli(&["profile", "build", "local.yaml", "--approve", hash])?
            .status
            .success()
    );
    fs::write(&recipe, yaml)?;
    let build = cli(&["profile", "build", "local.yaml", "--approve", hash])?;
    ensure!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    for args in [
        &["prepare", "local"][..],
        &["run", "--profile", "local", "--launch", "restore"],
    ] {
        let result = cli(args)?;
        ensure!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        if args[0] == "run" {
            assert_eq!(result.stdout, b"approved\n");
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires Windows WHP and Git"]
fn clone_keeps_history_private_and_exports_without_host_changes() -> Result<()> {
    use std::{fs, process::Command};
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let repo = dir.path().join("repo");
    fs::create_dir(&repo)?;
    fs::write(repo.join("tracked"), "first")?;
    for args in [
        &["init", "-q"][..],
        &["add", "tracked"],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit",
            "-qm",
            "initial",
        ],
    ] {
        ensure!(
            Command::new("git")
                .current_dir(&repo)
                .args(args)
                .status()?
                .success(),
            "Git setup failed"
        );
    }
    fs::write(repo.join("tracked"), "modified")?;
    fs::write(repo.join("private"), "not tracked")?;
    let mut config = Config {
        profile: Profile::Dev,
        ..Default::default()
    };
    config.workspace_mode(repo.clone(), "clone")?;
    host.create("clone", config)?;
    host.start("clone", Launch::Cold)?;
    let result = (|| -> Result<()> {
        let mut io = Output::default();
        let command = "test ! -e private; test ! -e .cdsbx-history.bundle; git show HEAD:tracked | grep first; grep modified tracked; echo guest > tracked; git -c user.name=Test -c user.email=test@example.org commit -qam guest";
        ensure!(
            host.exec("clone", &shell(command), &mut io)? == 0,
            "{}",
            String::from_utf8_lossy(&io.err)
        );
        assert_eq!(host.diff("clone")?, ["M tracked"]);
        let target = dir.path().join("changes.bundle");
        host.export_commits("clone", &target)?;
        ensure!(
            Command::new("git")
                .current_dir(&repo)
                .args(["bundle", "verify"])
                .arg(target)
                .output()?
                .status
                .success(),
            "invalid bundle"
        );
        assert_eq!(fs::read(repo.join("tracked"))?, b"modified");
        Ok(())
    })();
    host.stop("clone")?;
    result
}

#[test]
#[ignore = "requires Windows WHP and a built guest"]
fn full_reset_stops_sandboxes_and_pool() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    host.prepare(Profile::Base, false)?;
    host.create("reset-me", Config::default())?;
    host.start("reset-me", Launch::Cold)?;

    let pool_host = host.clone();
    let pool = std::thread::spawn(move || pool_host.serve_pool(|| false));
    wait_for(|| host.pool_ready().unwrap_or(false))?;
    host.reset_all()?;
    pool.join().expect("pool thread panicked")?;

    ensure!(host.list()?.is_empty(), "sandboxes remain after full reset");
    ensure!(!host.pool_ready()?, "pool slot remains after full reset");
    ensure!(
        !dir.path().join("state/templates/base-offline").exists(),
        "snapshot remains after full reset"
    );
    ensure!(
        std::fs::read_dir(dir.path().join("state/runs"))?
            .next()
            .is_none(),
        "VM run files remain after full reset"
    );
    Ok(())
}
