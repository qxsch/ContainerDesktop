//! One owner of the NVX connection, gateway and publication sockets per named VM.
#[cfg(windows)]
mod pipe;

use crate::{
    machine::{self, Channel, Feed, Machine, TIMEOUT},
    policy::Gateway,
    ports::{PortChange, Ports},
    store::{protect, save, OperationLock, Record},
    Config, Input, State, Streams,
};
use anyhow::{bail, ensure, Context, Result};
use cdsbx_protocol::{encode, Decoder, Exec, Message, CHUNK, MAX_EXECS, WINDOW};
use nvx::host::process::ProcessRef;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

// The host backend requires WHP and DPAPI; do not substitute a TCP control listener.
#[cfg(not(windows))]
mod pipe {
    use super::*;
    pub type Stream = std::fs::File;
    pub struct Listener;
    impl Listener {
        pub fn bind(_: &Endpoint) -> Result<Self> {
            bail!("Windows named pipes required")
        }
        pub fn accept(&mut self) -> Result<Option<Stream>> {
            bail!("Windows named pipes required")
        }
    }
    pub fn connect(_: &Endpoint) -> Result<Stream> {
        bail!("Windows named pipes required")
    }
    pub fn identity() -> Result<ProcessRef> {
        bail!("Windows named pipes required")
    }
    pub fn readable(_: &Stream) -> std::io::Result<bool> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Endpoint {
    id: [u8; 16],
    owner: ProcessRef,
    secret: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Request {
    Auth([u8; 16]),
    Exec(Command),
    Freeze(bool),
    Ports(PortChange),
    Stop,
}

/// The client-to-supervisor subset of `Exec`, with the same wire names so that
/// clients and supervisors of different app versions interoperate. `Start`
/// adds host-only fields that older supervisors ignore.
#[derive(Serialize, Deserialize)]
pub(crate) enum Command {
    Start {
        argv: Vec<String>,
        terminal: Option<(u16, u16)>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        stdin: bool,
        /// A long-lived helper that must not keep an idle sandbox awake.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        background: bool,
    },
    Input(Vec<u8>),
    Resize(u16, u16),
    Cancel,
    Ack,
    CloseInput,
}

impl Command {
    fn input(msg: Exec) -> Result<Self> {
        Ok(match msg {
            Exec::Input(bytes) => Self::Input(bytes),
            Exec::Resize(cols, rows) => Self::Resize(cols, rows),
            Exec::Cancel => Self::Cancel,
            Exec::Ack => Self::Ack,
            Exec::CloseInput => Self::CloseInput,
            _ => bail!("not an exec input"),
        })
    }
}

struct Peer {
    stream: pipe::Stream,
    decoder: Decoder,
    queue: VecDeque<Vec<u8>>,
    offset: usize,
}

impl Peer {
    fn new(stream: pipe::Stream) -> Self {
        Self {
            stream,
            decoder: Decoder::default(),
            queue: VecDeque::new(),
            offset: 0,
        }
    }

    fn receive<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        // Read until one whole frame is buffered, so a large frame does not
        // take one service round per pipe read.
        loop {
            if let Some(msg) = self.decoder.take_as()? {
                return Ok(Some(msg));
            }
            if !pipe::readable(&self.stream)? {
                return Ok(None);
            }
            let mut buf = [0; CHUNK];
            let n = self.stream.read(&mut buf)?;
            ensure!(n != 0, "supervisor connection closed");
            self.decoder.push(&buf[..n])?;
        }
    }

    fn flush(&mut self) -> Result<bool> {
        while let Some(bytes) = self.queue.front() {
            let n = self.stream.write(&bytes[self.offset..])?;
            self.offset += n;
            if self.offset != bytes.len() {
                return Ok(false);
            }
            self.offset = 0;
            self.queue.pop_front();
        }
        Ok(true)
    }

    fn send(&mut self, msg: &impl Serialize) -> Result<()> {
        self.queue.push_back(encode(msg)?);
        let start = Instant::now();
        while !self.flush()? {
            ensure!(start.elapsed() < TIMEOUT, "supervisor write timed out");
            thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }
}

impl Endpoint {
    pub fn request(&self, request: Request, mut io: Option<&mut dyn Streams>) -> Result<i32> {
        let mut peer =
            Peer::new(pipe::connect(self).context("cannot connect to sandbox supervisor")?);
        let token = protect(&self.secret, false)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid supervisor credential"))?;
        let (mut feed, background) = match &request {
            Request::Exec(Command::Start {
                stdin,
                terminal,
                background,
                ..
            }) => ((*stdin && terminal.is_none()).then(Feed::new), *background),
            _ => (None, false),
        };
        peer.send(&Request::Auth(token))?;
        peer.send(&request)?;
        let mut deadline = io.is_none().then(|| Instant::now() + TIMEOUT);
        let mut active = Instant::now();
        loop {
            if let Some(end) = deadline {
                ensure!(Instant::now() < end, "supervisor response timed out");
            } else if let Some(sink) = &mut io {
                if let Some(event) = sink.poll()? {
                    active = Instant::now();
                    let input = match (event, feed.as_mut()) {
                        (Input::Keys(bytes), Some(feed)) => {
                            feed.push(bytes)?;
                            None
                        }
                        (Input::Close, Some(feed)) => {
                            feed.close();
                            None
                        }
                        (Input::Keys(bytes), None) => Some(Command::Input(bytes)),
                        (Input::Resize(cols, rows), _) => Some(Command::Resize(cols, rows)),
                        (Input::Close, None) => None,
                        (Input::Cancel, _) => {
                            deadline = Some(Instant::now() + TIMEOUT);
                            Some(Command::Cancel)
                        }
                    };
                    if let Some(input) = input {
                        peer.send(&Request::Exec(input))?;
                    }
                }
                if let (Some(feed), None) = (feed.as_mut(), deadline) {
                    feed.check(Instant::now())?;
                    while let Some(msg) = feed.next(Instant::now()) {
                        peer.send(&Request::Exec(Command::input(msg)?))?;
                    }
                }
            }
            match peer
                .receive::<Exec>()
                .context("sandbox stopped or supervisor connection lost")?
            {
                Some(Exec::Exit(code)) => return Ok(code),
                Some(Exec::Error(e)) => bail!("{}", Feed::explain(feed.as_ref(), e)),
                Some(Exec::Ack) => {
                    active = Instant::now();
                    feed.as_mut()
                        .context("invalid supervisor response")?
                        .ack()?;
                }
                Some(output) => {
                    active = Instant::now();
                    let sink = io.as_mut().context("unexpected supervisor output")?;
                    match output {
                        Exec::Stdout(bytes) => sink.output(false, &bytes)?,
                        Exec::Stderr(bytes) => sink.output(true, &bytes)?,
                        _ => bail!("invalid supervisor response"),
                    }
                    peer.send(&Request::Exec(Command::Ack))?;
                }
                // A quiet background helper may live for hours; poll it gently.
                None => thread::sleep(Duration::from_millis(
                    if background && active.elapsed() > Duration::from_secs(1) {
                        20
                    } else {
                        2
                    },
                )),
            }
        }
    }
}

/// Keep alive until the supervised sandbox exits. Dropping it stops the VM.
pub struct Guard {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<()>>>,
}

impl Guard {
    pub fn exited(&self, timeout: Duration) -> Result<bool> {
        let start = Instant::now();
        while self.worker.as_ref().is_some_and(|t| !t.is_finished()) {
            if start.elapsed() >= timeout {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(10).min(timeout.saturating_sub(start.elapsed())));
        }
        Ok(true)
    }

    pub fn wait(mut self) -> Result<()> {
        self.join()
    }

    fn join(&mut self) -> Result<()> {
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("supervisor panicked"))??;
        }
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Err(err) = self.join() {
            eprintln!("cdsbx supervisor: {err:#}");
        }
    }
}

#[derive(PartialEq)]
enum Phase {
    Auth,
    Ready,
    Running,
    Done,
}

struct Client {
    peer: Peer,
    phase: Phase,
    since: Instant,
    outstanding: usize,
    piped: bool,
    background: bool,
    inflight: usize,
}

impl Client {
    fn new(peer: Peer) -> Self {
        Self {
            peer,
            phase: Phase::Auth,
            since: Instant::now(),
            outstanding: 0,
            piped: false,
            background: false,
            inflight: 0,
        }
    }

    fn reply(&mut self, reply: Exec) -> Result<()> {
        match reply {
            Exec::Stdout(ref bytes) | Exec::Stderr(ref bytes) => {
                ensure!(
                    self.outstanding < WINDOW && (1..=CHUNK).contains(&bytes.len()),
                    "guest exceeded exec credit"
                );
                self.outstanding += 1;
            }
            // Input credit returned by the guest; a stray one is harmless.
            Exec::Ack if self.piped && self.inflight > 0 => self.inflight -= 1,
            Exec::Ack => return Ok(()),
            _ => {
                self.phase = Phase::Done;
                self.since = Instant::now();
            }
        }
        self.peer.queue.push_back(encode(&reply)?);
        Ok(())
    }

    fn control(&mut self, result: Result<()>) -> Result<()> {
        self.reply(match result {
            Ok(()) => Exec::Exit(0),
            Err(e) => Exec::Error(format!("{e:#}")),
        })
    }
}

pub(crate) struct Server {
    listener: pipe::Listener,
    token: [u8; 16],
    ports: Ports,
    clients: BTreeMap<u64, Client>,
    next: u64,
    idle: Instant,
}

impl Server {
    pub fn bind(config: &Config) -> Result<(Self, Endpoint)> {
        let token = machine::random()?;
        let endpoint = Endpoint {
            id: machine::random()?,
            owner: pipe::identity()?,
            secret: protect(&token, true)?,
        };
        let server = Self {
            listener: pipe::Listener::bind(&endpoint)?,
            token,
            ports: Ports::bind(config)?,
            clients: BTreeMap::new(),
            next: 0,
            idle: Instant::now(),
        };
        Ok((server, endpoint))
    }

    pub fn start(
        mut self,
        machine: Machine,
        gateway: Option<Gateway>,
        lock: OperationLock,
        mut record: Record,
        dir: PathBuf,
        reset: PathBuf,
    ) -> Result<Guard> {
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = stop.clone();
        let worker = thread::Builder::new()
            .name("cdsbx-supervisor".into())
            .spawn(move || {
                let mut machine = machine;
                let result = self.run(machine.channel()?, &mut record, &dir, &reset, &cancelled);
                drop(self);
                let shutdown = machine.shutdown();
                drop(machine);
                drop(gateway);
                let mut stopping = result?;
                let saved = shutdown.and_then(|()| {
                    record.active = None;
                    record.supervisor = None;
                    record.info.pid = None;
                    record.info.state = State::Stopped;
                    save(&dir, &record)
                });
                drop(lock);
                if let Some(client) = &mut stopping {
                    match &saved {
                        Ok(()) => client.peer.send(&Exec::Exit(0))?,
                        Err(e) => client.peer.send(&Exec::Error(format!("{e:#}")))?,
                    }
                }
                saved
            })?;
        Ok(Guard {
            stop,
            worker: Some(worker),
        })
    }

    fn dispatch(&mut self, channel: &mut Channel, msg: Message) -> Result<()> {
        match msg {
            Message::Port(id, packet) => {
                if let Some(close) = self.ports.receive(id, packet) {
                    channel.send(close, Instant::now() + TIMEOUT)?;
                }
            }
            Message::Exec(
                id,
                reply @ (Exec::Stdout(_)
                | Exec::Stderr(_)
                | Exec::Exit(_)
                | Exec::Error(_)
                | Exec::Ack),
            ) => {
                if let Some(client) = self
                    .clients
                    .get_mut(&id)
                    .filter(|c| c.phase == Phase::Running)
                {
                    // Protocol replies from a background helper are activity;
                    // its stderr logging alone is not.
                    if client.background && matches!(reply, Exec::Stdout(_)) {
                        self.idle = Instant::now();
                    }
                    client.reply(reply)?;
                }
            }
            _ => bail!("unexpected guest message"),
        }
        Ok(())
    }

    fn freeze(
        &mut self,
        channel: &mut Channel,
        record: &mut Record,
        dir: &Path,
        pause: bool,
    ) -> Result<()> {
        let state = if pause { State::Paused } else { State::Running };
        if record.info.state == state {
            return Ok(());
        }
        let deadline = Instant::now() + TIMEOUT;
        channel.send(Message::Freeze(pause), deadline)?;
        loop {
            ensure!(Instant::now() < deadline, "pause/resume timed out");
            match channel.read(deadline)?.context("pause/resume timed out")? {
                Message::Ok => break,
                msg => self.dispatch(channel, msg)?,
            }
        }
        if pause {
            self.ports = Ports::default();
        }
        record.info.state = state;
        save(dir, record)
    }

    // Piped input must never be dropped: resume a paused sandbox for it as
    // `resume` would. A port conflict fails only the requesting exec.
    fn wake(
        &mut self,
        channel: &mut Channel,
        record: &mut Record,
        dir: &Path,
    ) -> Result<Option<anyhow::Error>> {
        if record.info.state != State::Paused {
            return Ok(None);
        }
        match Ports::bind(&record.info.config) {
            Ok(ports) => self.ports = ports,
            Err(e) => return Ok(Some(e.context("cannot resume the sandbox for exec input"))),
        }
        self.freeze(channel, record, dir, false)?;
        self.idle = Instant::now();
        Ok(None)
    }

    fn service_clients(
        &mut self,
        channel: &mut Channel,
        record: &mut Record,
        dir: &Path,
    ) -> Result<Option<Client>> {
        if self.clients.len() < MAX_EXECS + 8 {
            if let Some(stream) = self.listener.accept()? {
                self.next = self.next.checked_add(1).context("client ID exhausted")?;
                self.clients
                    .insert(self.next, Client::new(Peer::new(stream)));
            }
        }
        let ids = self.clients.keys().copied().collect::<Vec<_>>();
        for id in ids {
            let client = self.clients.get_mut(&id).unwrap();
            let expired = match client.phase {
                Phase::Auth => client.since.elapsed() > Duration::from_secs(3),
                Phase::Ready | Phase::Done => client.since.elapsed() > TIMEOUT,
                Phase::Running => false,
            };
            if expired || client.peer.flush().is_err() {
                self.disconnect(channel, id)?;
                continue;
            }
            let request = match client.peer.receive::<Request>() {
                Ok(Some(request)) => request,
                Ok(None) => continue,
                Err(_) => {
                    self.disconnect(channel, id)?;
                    continue;
                }
            };
            // Hold the pipe until the reader has consumed the exit frame. Output
            // credits and terminal input may still arrive after the guest exited.
            if client.phase == Phase::Done {
                continue;
            }
            if client.phase == Phase::Auth {
                if matches!(request, Request::Auth(token) if token == self.token) {
                    client.phase = Phase::Ready;
                } else {
                    self.clients.remove(&id);
                }
                continue;
            }
            if client.phase == Phase::Running {
                let paused = record.info.state == State::Paused;
                let piped = client.piped;
                let msg = match request {
                    Request::Exec(Command::Ack) if client.outstanding > 0 => {
                        client.outstanding -= 1;
                        Exec::Ack
                    }
                    Request::Exec(Command::Cancel) => Exec::Cancel,
                    Request::Exec(Command::Input(bytes))
                        if piped && bytes.len() <= CHUNK && client.inflight < WINDOW =>
                    {
                        client.inflight += 1;
                        if client.background {
                            self.idle = Instant::now();
                        }
                        Exec::Input(bytes)
                    }
                    Request::Exec(Command::CloseInput) if piped => Exec::CloseInput,
                    Request::Exec(Command::Input(bytes)) if paused && !piped => {
                        if bytes != [3] {
                            continue;
                        }
                        Exec::Cancel
                    }
                    Request::Exec(Command::Input(bytes)) if !piped => Exec::Input(bytes),
                    Request::Exec(Command::Resize(cols, rows)) => Exec::Resize(cols, rows),
                    _ => {
                        self.disconnect(channel, id)?;
                        continue;
                    }
                };
                if paused && piped && matches!(msg, Exec::Input(_)) {
                    if let Some(e) = self.wake(channel, record, dir)? {
                        self.fail(channel, id, e)?;
                        continue;
                    }
                }
                channel.send(Message::Exec(id, msg), Instant::now() + TIMEOUT)?;
                continue;
            }
            self.idle = Instant::now();
            match request {
                Request::Exec(Command::Start {
                    argv,
                    terminal,
                    stdin,
                    background,
                }) if record.info.state == State::Running
                    || (stdin && terminal.is_none() && record.info.state == State::Paused) =>
                {
                    let piped = stdin && terminal.is_none();
                    let msg = Message::Exec(
                        id,
                        Exec::Start {
                            argv,
                            terminal,
                            stdin: piped,
                        },
                    );
                    if let Err(e) = msg.encode() {
                        client.control(Err(e.into()))?;
                        continue;
                    }
                    if let Some(e) = self.wake(channel, record, dir)? {
                        self.clients.get_mut(&id).unwrap().control(Err(e))?;
                        continue;
                    }
                    channel.send(msg, Instant::now() + TIMEOUT)?;
                    let client = self.clients.get_mut(&id).unwrap();
                    client.phase = Phase::Running;
                    client.piped = piped;
                    client.background = background;
                }
                Request::Stop => return Ok(self.clients.remove(&id)),
                Request::Freeze(pause) => {
                    // A bind conflict is recoverable before thaw. Once requested,
                    // an unconfirmed guest or state change must fail closed.
                    if !pause && record.info.state == State::Paused {
                        self.ports = match Ports::bind(&record.info.config) {
                            Ok(ports) => ports,
                            Err(e) => {
                                client.control(Err(e))?;
                                continue;
                            }
                        };
                    }
                    self.freeze(channel, record, dir, pause)?;
                    self.clients.get_mut(&id).unwrap().control(Ok(()))?;
                }
                Request::Ports(change) => match record.change_ports(dir, &mut self.ports, change) {
                    Ok(messages) => {
                        for close in messages {
                            channel.send(close, Instant::now() + TIMEOUT)?;
                        }
                        client.control(Ok(()))?;
                    }
                    Err(e) => client.control(Err(e))?,
                },
                _ => client.control(Err(anyhow::anyhow!("invalid request or sandbox paused")))?,
            }
        }
        Ok(None)
    }

    fn run(
        &mut self,
        channel: &mut Channel,
        record: &mut Record,
        dir: &Path,
        reset: &Path,
        stop: &AtomicBool,
    ) -> Result<Option<Client>> {
        self.idle = Instant::now();
        let mut next_reset = Instant::now();
        while !stop.load(Ordering::Acquire) {
            if Instant::now() >= next_reset {
                if reset.try_exists()?
                    || (!record.info.config.publish.is_empty()
                        && reset.with_file_name("network.block").try_exists()?)
                {
                    break;
                }
                next_reset = Instant::now() + Duration::from_millis(100);
            }
            if let Some(client) = self.service_clients(channel, record, dir)? {
                return Ok(Some(client));
            }
            for message in self.ports.pump_named(&record.info.name)? {
                channel.send(message, Instant::now() + TIMEOUT)?;
            }
            // Background helpers (guest MCP servers) never keep the sandbox awake
            // on their own; their traffic resets the idle timer instead.
            let busy = self.ports.active()
                || self
                    .clients
                    .values()
                    .any(|c| c.phase == Phase::Running && !c.background);
            if busy {
                self.idle = Instant::now();
            } else {
                let elapsed = self.idle.elapsed().as_secs();
                if record
                    .info
                    .config
                    .idle_stop_secs
                    .is_some_and(|n| elapsed >= n)
                {
                    break;
                }
                if record.info.state == State::Running
                    && record
                        .info
                        .config
                        .idle_pause_secs
                        .is_some_and(|n| elapsed >= n)
                {
                    self.freeze(channel, record, dir, true)?;
                }
            }
            let quiet = self.clients.is_empty()
                || (self
                    .clients
                    .values()
                    .all(|c| c.phase == Phase::Running && c.background)
                    && self.idle.elapsed() > Duration::from_secs(1));
            let poll = if quiet && !busy { 25 } else { 2 };
            if let Some(msg) = channel.read(Instant::now() + Duration::from_millis(poll))? {
                self.dispatch(channel, msg)?;
            }
        }
        Ok(None)
    }

    fn disconnect(&mut self, channel: &mut Channel, id: u64) -> Result<()> {
        if self
            .clients
            .remove(&id)
            .is_some_and(|c| c.phase == Phase::Running)
        {
            channel.send(Message::Exec(id, Exec::Cancel), Instant::now() + TIMEOUT)?;
        }
        Ok(())
    }

    fn fail(&mut self, channel: &mut Channel, id: u64, err: anyhow::Error) -> Result<()> {
        if let Some(client) = self
            .clients
            .get_mut(&id)
            .filter(|c| c.phase == Phase::Running)
        {
            client.control(Err(err))?;
            channel.send(Message::Exec(id, Exec::Cancel), Instant::now() + TIMEOUT)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, Request};
    use cdsbx_protocol::Exec;

    // The supervisor may be an older binary than its client after an upgrade, and vice versa.
    #[test]
    fn exec_requests_interoperate_across_versions() {
        #[derive(serde::Deserialize)]
        enum Old {
            Exec(Exec),
        }
        let start = serde_json::to_vec(&Request::Exec(Command::Start {
            argv: vec!["/bin/cat".into()],
            terminal: None,
            stdin: true,
            background: true,
        }))
        .unwrap();
        assert!(matches!(
            serde_json::from_slice::<Old>(&start).unwrap(),
            Old::Exec(Exec::Start {
                stdin: true,
                terminal: None,
                ..
            })
        ));
        for old in [
            Exec::Start {
                argv: vec!["sh".into()],
                terminal: Some((80, 24)),
                stdin: false,
            },
            Exec::Input(vec![3]),
            Exec::Resize(1, 2),
            Exec::Cancel,
            Exec::Ack,
        ] {
            let json = format!(r#"{{"Exec":{}}}"#, serde_json::to_string(&old).unwrap());
            let decoded = serde_json::from_str::<Request>(&json).unwrap();
            assert!(match (old, decoded) {
                (Exec::Start { .. }, Request::Exec(Command::Start { background, .. })) =>
                    !background,
                (Exec::Input(a), Request::Exec(Command::Input(b))) => a == b,
                (Exec::Resize(..), Request::Exec(Command::Resize(1, 2)))
                | (Exec::Cancel, Request::Exec(Command::Cancel))
                | (Exec::Ack, Request::Exec(Command::Ack)) => true,
                _ => false,
            });
        }
    }
}
