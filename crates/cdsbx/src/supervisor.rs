//! One owner of the NVX connection, gateway and publication sockets per named VM.
#[cfg(windows)]
mod pipe;

use crate::{
    machine::{self, Channel, Machine, TIMEOUT},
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
    Exec(Exec),
    Freeze(bool),
    Ports(PortChange),
    Stop,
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
        Ok(self.decoder.take_as()?)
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
        peer.send(&Request::Auth(token))?;
        peer.send(&request)?;
        let mut deadline = io.is_none().then(|| Instant::now() + TIMEOUT);
        loop {
            if let Some(end) = deadline {
                ensure!(Instant::now() < end, "supervisor response timed out");
            } else if let Some(sink) = &mut io {
                if let Some(event) = sink.poll()? {
                    let input = match event {
                        Input::Keys(bytes) => Exec::Input(bytes),
                        Input::Resize(cols, rows) => Exec::Resize(cols, rows),
                        Input::Cancel => {
                            deadline = Some(Instant::now() + TIMEOUT);
                            Exec::Cancel
                        }
                    };
                    peer.send(&Request::Exec(input))?;
                }
            }
            match peer
                .receive::<Exec>()
                .context("sandbox stopped or supervisor connection lost")?
            {
                Some(Exec::Exit(code)) => return Ok(code),
                Some(Exec::Error(e)) => bail!("{e}"),
                Some(output) => {
                    let sink = io.as_mut().context("unexpected supervisor output")?;
                    match output {
                        Exec::Stdout(bytes) => sink.output(false, &bytes)?,
                        Exec::Stderr(bytes) => sink.output(true, &bytes)?,
                        _ => bail!("invalid supervisor response"),
                    }
                    peer.send(&Request::Exec(Exec::Ack))?;
                }
                None => thread::sleep(Duration::from_millis(2)),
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
}

impl Client {
    fn reply(&mut self, reply: Exec) -> Result<()> {
        if let Exec::Stdout(ref bytes) | Exec::Stderr(ref bytes) = reply {
            ensure!(
                self.outstanding < WINDOW && (1..=CHUNK).contains(&bytes.len()),
                "guest exceeded exec credit"
            );
            self.outstanding += 1;
        } else {
            self.phase = Phase::Done;
            self.since = Instant::now();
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
                reply @ (Exec::Stdout(_) | Exec::Stderr(_) | Exec::Exit(_) | Exec::Error(_)),
            ) => {
                if let Some(client) = self
                    .clients
                    .get_mut(&id)
                    .filter(|c| c.phase == Phase::Running)
                {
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

    fn service_clients(
        &mut self,
        channel: &mut Channel,
        record: &mut Record,
        dir: &Path,
    ) -> Result<Option<Client>> {
        if self.clients.len() < MAX_EXECS + 8 {
            if let Some(stream) = self.listener.accept()? {
                self.next = self.next.checked_add(1).context("client ID exhausted")?;
                self.clients.insert(
                    self.next,
                    Client {
                        peer: Peer::new(stream),
                        phase: Phase::Auth,
                        since: Instant::now(),
                        outstanding: 0,
                    },
                );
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
                let msg = match request {
                    Request::Exec(Exec::Ack) if client.outstanding > 0 => {
                        client.outstanding -= 1;
                        Exec::Ack
                    }
                    Request::Exec(Exec::Cancel) => Exec::Cancel,
                    Request::Exec(Exec::Input(bytes)) if record.info.state == State::Paused => {
                        if bytes != [3] {
                            continue;
                        }
                        Exec::Cancel
                    }
                    Request::Exec(input @ (Exec::Input(_) | Exec::Resize(..))) => input,
                    _ => {
                        self.disconnect(channel, id)?;
                        continue;
                    }
                };
                channel.send(Message::Exec(id, msg), Instant::now() + TIMEOUT)?;
                continue;
            }
            self.idle = Instant::now();
            match request {
                Request::Exec(start @ Exec::Start { .. })
                    if record.info.state == State::Running =>
                {
                    let msg = Message::Exec(id, start);
                    if let Err(e) = msg.encode() {
                        client.control(Err(e.into()))?;
                    } else {
                        channel.send(msg, Instant::now() + TIMEOUT)?;
                        client.phase = Phase::Running;
                    }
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
            let busy =
                self.ports.active() || self.clients.values().any(|c| c.phase == Phase::Running);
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
            let poll = if self.clients.is_empty() && !busy {
                25
            } else {
                2
            };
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
}
