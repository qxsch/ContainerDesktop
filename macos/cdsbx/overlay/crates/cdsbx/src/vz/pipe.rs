//! The supervisor's local endpoint on macOS: a Unix socket in the user's private temporary directory, where Windows
//! has a named pipe. Clients check that the process serving it is the recorded supervisor.

use super::Endpoint;
use crate::host::process::{Opened, Process, ProcessRef};
use anyhow::{ensure, Context, Result};
use std::{
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::PathBuf,
};

/// One end of a connection. Like the nonblocking pipes on Windows, a write takes what fits and returns 0 when the
/// buffer is full, so that a slow client never blocks the VM's pump. Read only after `readable`.
pub struct Stream(UnixStream);

impl Stream {
    fn new(stream: UnixStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self(stream))
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.0.write(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
            result => result,
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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
            Ok((stream, _)) => Ok(Some(Stream::new(stream)?)),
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
    Ok(Stream::new(stream)?)
}

pub fn readable(stream: &Stream) -> io::Result<bool> {
    let mut poll = libc::pollfd { fd: stream.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    if unsafe { libc::poll(&mut poll, 1, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(poll.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_buffer_takes_nothing_instead_of_blocking() {
        let (near, mut far) = UnixStream::pair().unwrap();
        let mut near = Stream::new(near).unwrap();
        assert!(!readable(&near).unwrap());
        let chunk = [7; 64 * 1024];
        let mut sent = 0;
        loop {
            match near.write(&chunk).unwrap() {
                0 => break,
                n => sent += n,
            }
        }
        assert!(sent > 0);
        let mut taken = vec![0; sent];
        far.read_exact(&mut taken).unwrap();
        assert!(near.write(&chunk).unwrap() > 0);
        far.write_all(b"x").unwrap();
        assert!(readable(&near).unwrap());
        assert_eq!(near.read(&mut [0; 4]).unwrap(), 1);
    }
}
