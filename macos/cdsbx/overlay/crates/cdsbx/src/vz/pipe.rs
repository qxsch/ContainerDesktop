//! The supervisor's local endpoint on macOS: a Unix socket in the user's private temporary directory, where Windows
//! has a named pipe. Clients check that the process serving it is the recorded supervisor.

use super::Endpoint;
use crate::host::process::{Opened, Process, ProcessRef};
use anyhow::{ensure, Context, Result};
use std::{
    io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::PathBuf,
    time::Duration,
};

pub type Stream = UnixStream;

pub fn identity() -> Result<ProcessRef> {
    Ok(ProcessRef::of(std::process::id())?)
}

/// `$TMPDIR` is private to the user on macOS; the name is the endpoint's random ID.
fn path(endpoint: &Endpoint) -> PathBuf {
    std::env::temp_dir().join(format!("cdsbx-{:032x}.sock", u128::from_le_bytes(endpoint.id)))
}

pub struct Listener {
    listener: UnixListener,
    path: PathBuf,
}

impl Listener {
    pub fn bind(endpoint: &Endpoint) -> Result<Self> {
        let path = path(endpoint);
        let listener = UnixListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, path })
    }

    pub fn accept(&mut self) -> Result<Option<Stream>> {
        match self.listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                stream.set_write_timeout(Some(Duration::from_secs(45)))?;
                Ok(Some(stream))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The PID of the process at the other end of `stream`.
fn peer_pid(stream: &UnixStream) -> io::Result<u32> {
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERPID: libc::c_int = 2;
    let mut pid: libc::pid_t = 0;
    let mut size = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    if unsafe { libc::getsockopt(stream.as_raw_fd(), SOL_LOCAL, LOCAL_PEERPID, (&raw mut pid).cast(), &mut size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid as u32)
}

pub fn connect(endpoint: &Endpoint) -> Result<Stream> {
    let stream = UnixStream::connect(path(endpoint))?;
    let pid = peer_pid(&stream)?;
    ensure!(
        pid == endpoint.owner.pid && matches!(Process::open(&endpoint.owner)?, Opened::Running(_)),
        "supervisor process changed"
    );
    stream.set_write_timeout(Some(Duration::from_secs(45)))?;
    Ok(stream)
}

pub fn readable(stream: &Stream) -> io::Result<bool> {
    let mut poll = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    if unsafe { libc::poll(&mut poll, 1, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(poll.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0)
}
