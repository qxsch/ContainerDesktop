//! TCP socket attribution for hybrid brokers: the macOS counterpart of the Windows owner table check.
//!
//! The guest reaches the broker through `cdsbx-vmm`, which opens the loopback connection. A
//! connection is accepted only when that VMM process holds the client end of it.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::OnceLock,
};

use anyhow::{Context, Result, bail, ensure};

// `struct socket_fdinfo` from <sys/proc_info.h>; offsets verified against the macOS SDK.
const SOCKET_FDINFO_SIZE: usize = 792;
const SOI_FAMILY: usize = 184;
const SOI_KIND: usize = 256;
const INSI_FPORT: usize = 264;
const INSI_LPORT: usize = 268;
const INSI_VFLAG: usize = 288;
const INSI_FADDR4: usize = 308;
const INSI_LADDR4: usize = 324;
const TCPSI_STATE: usize = 344;
const SOCKINFO_TCP: i32 = 2;
const INI_IPV4: u8 = 1;
const TSI_S_ESTABLISHED: i32 = 4;
const PROC_PIDFDSOCKETINFO: i32 = 3;

pub(crate) fn check(client: &TcpStream, worker: &OnceLock<u32>) -> Result<()> {
    let pid = *worker.get().context("VM worker not assigned")?;
    ensure!(pid != 0, "not this sandbox's VM worker");
    let (SocketAddr::V4(local), SocketAddr::V4(peer)) = (client.local_addr()?, client.peer_addr()?)
    else {
        bail!("not this sandbox's VM worker");
    };
    for fd in socket_fds(pid as i32)? {
        let Some(info) = socket_info(pid as i32, fd) else { continue };
        let int = |at: usize| i32::from_ne_bytes(info[at..at + 4].try_into().unwrap());
        let port = |at: usize| u16::from_be(int(at) as u16);
        let addr = |at: usize| Ipv4Addr::from(<[u8; 4]>::try_from(&info[at..at + 4]).unwrap());
        if int(SOI_FAMILY) == libc::AF_INET
            && int(SOI_KIND) == SOCKINFO_TCP
            && info[INSI_VFLAG] & INI_IPV4 != 0
            && int(TCPSI_STATE) == TSI_S_ESTABLISHED
            && addr(INSI_LADDR4) == *peer.ip()
            && port(INSI_LPORT) == peer.port()
            && addr(INSI_FADDR4) == *local.ip()
            && port(INSI_FPORT) == local.port()
        {
            return Ok(());
        }
    }
    bail!("not this sandbox's VM worker")
}

fn socket_fds(pid: i32) -> Result<Vec<i32>> {
    let entry = size_of::<libc::proc_fdinfo>();
    for _ in 0..3 {
        let needed = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        ensure!(needed > 0, "cannot list the VM worker's sockets: {}", io::Error::last_os_error());
        let mut fds = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; needed as usize / entry + 16];
        let size = (fds.len() * entry) as i32;
        let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), size) };
        ensure!(n > 0, "cannot list the VM worker's sockets: {}", io::Error::last_os_error());
        if n < size {
            fds.truncate(n as usize / entry);
            return Ok(fds
                .into_iter()
                .filter(|f| f.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32)
                .map(|f| f.proc_fd)
                .collect());
        }
    }
    bail!("cannot confirm TCP owner")
}

fn socket_info(pid: i32, fd: i32) -> Option<Vec<u8>> {
    let mut info = vec![0u8; SOCKET_FDINFO_SIZE];
    let n = unsafe {
        libc::proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, info.as_mut_ptr().cast(), SOCKET_FDINFO_SIZE as i32)
    };
    (n as usize == SOCKET_FDINFO_SIZE).then_some(info)
}
