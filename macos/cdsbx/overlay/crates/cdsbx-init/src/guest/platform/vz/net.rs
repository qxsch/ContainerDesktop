//! The guest's network on macOS, where the VM has no virtual NIC: `cdsbx-vmm` is the only way out, and it enforces
//! the sandbox's egress policy for every flow, as OpenVMM's NIC does on Windows.
//!
//! * `eth0` is a TUN device, so that the guest's usual address (10.0.0.2/24), gateway (10.0.0.1) and routes work.
//! * TCP never reaches it: an nftables redirect (table `ip cdsbx-vz`, after the synthetic-subnet redirect of
//!   transparent TCP) sends every connection to a non-local address to a listener here, which asks `cdsbx-vmm` on
//!   [`STREAM_PORT`] for the original destination and relays the bytes once the VMM allowed and opened it. A refused
//!   connection is reset.
//! * Everything else that the routes send to `eth0` (UDP, including DNS to the gateway, and ICMP) is passed as raw IPv4
//!   packets to `cdsbx-vmm` on [`PACKET_PORT`], which answers with raw packets.

use super::{connect_host, connect_host_privileged, vsock_stream};
use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream},
    os::{fd::AsRawFd, unix::net::UnixStream},
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

/// TCP connections: the guest sends the original destination, the VMM answers 1 (open) or 0 (refused).
pub(crate) const STREAM_PORT: u32 = 1030;
/// Raw IPv4 packets, each preceded by its length (u16, big-endian), both ways.
pub(crate) const PACKET_PORT: u32 = 1031;
const MTU: usize = 1500;

fn tun(name: &str) -> Result<File> {
    #[repr(C)]
    struct IfReq {
        name: [u8; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    let file = File::options().read(true).write(true).open("/dev/net/tun").context("opening /dev/net/tun")?;
    let mut request = IfReq { name: [0; libc::IFNAMSIZ], flags: IFF_TUN | IFF_NO_PI, _pad: [0; 22] };
    request.name[..name.len()].copy_from_slice(name.as_bytes());
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &request) } != 0 {
        return Err(io::Error::last_os_error()).context("creating the guest's TUN interface");
    }
    Ok(file)
}

/// The original destination of a redirected connection.
fn destination(socket: &TcpStream) -> Result<SocketAddrV4> {
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&addr) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_IP, libc::SO_ORIGINAL_DST, (&raw mut addr).cast(), &mut size)
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(SocketAddrV4::new(Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)), u16::from_be(addr.sin_port)))
}

/// Resets `client`, as a refused connection is.
fn reset(client: TcpStream) {
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    unsafe {
        libc::setsockopt(
            client.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of_val(&linger) as libc::socklen_t,
        );
    }
}

fn pump(mut from: impl Read, mut to: impl Write, done: impl FnOnce()) {
    let _ = io::copy(&mut from, &mut to);
    done();
}

fn stream(client: TcpStream) -> Result<()> {
    let target = destination(&client)?;
    let mut host = vsock_stream(connect_host(STREAM_PORT)?);
    let mut header = target.ip().octets().to_vec();
    header.extend_from_slice(&target.port().to_be_bytes());
    host.write_all(&header)?;
    let mut verdict = [0];
    host.read_exact(&mut verdict)?;
    if verdict[0] != 1 {
        reset(client);
        return Ok(());
    }
    let (client_read, host_write) = (client.try_clone()?, host.try_clone()?);
    let upload = thread::Builder::new().stack_size(128 * 1024).spawn(move || {
        pump(&client_read, &host_write, || {
            let _ = host_write.shutdown(Shutdown::Write);
        })
    })?;
    pump(&host, &client, || {
        let _ = client.shutdown(Shutdown::Write);
    });
    let _ = upload.join();
    Ok(())
}

fn redirect(port: u16) -> Result<()> {
    // After the transparent-TCP redirect of the synthetic subnet (priority -101), and before Docker's NAT.
    let mut rules = String::from("add table ip cdsbx-vz\n");
    for hook in ["output", "prerouting"] {
        rules.push_str(&format!(
            "add chain ip cdsbx-vz {hook} {{ type nat hook {hook} priority -100; }}\n\
             add rule ip cdsbx-vz {hook} fib daddr type local return\n\
             add rule ip cdsbx-vz {hook} ip protocol tcp redirect to :{port}\n"
        ));
    }
    fs::write("/run/cdsbx-vz.nft", rules)?;
    crate::guest::checked(Command::new("nft").args(["-f", "/run/cdsbx-vz.nft"]))
}

fn packet_channel() -> io::Result<UnixStream> {
    connect_host_privileged(PACKET_PORT).map(vsock_stream)
}

/// Carries `eth0`'s UDP and ICMP packets to `cdsbx-vmm`. A restore drops vsock connections, so the
/// channel reconnects; packets sent while it is down are lost, as on a congested link.
fn packets(tun: File) -> Result<()> {
    let first = packet_channel().context("cannot reach the VMM's network")?;
    let writer = Arc::new(Mutex::new(Some(first.try_clone()?)));
    let mut tun_read = tun.try_clone()?;
    let out = writer.clone();
    thread::Builder::new().name("net-out".into()).spawn(move || {
        let mut buffer = vec![0u8; MTU + 64];
        while let Ok(n) = tun_read.read(&mut buffer) {
            if n == 0 || n > u16::MAX as usize {
                continue;
            }
            let mut frame = (n as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&buffer[..n]);
            let mut host = out.lock().unwrap();
            if host.as_mut().is_some_and(|h| h.write_all(&frame).is_err()) {
                *host = None;
            }
        }
    })?;
    thread::Builder::new().name("net-in".into()).spawn(move || {
        let mut tun = tun;
        let mut host = first;
        let mut length = [0u8; 2];
        let mut buffer = vec![0u8; u16::MAX as usize];
        loop {
            while host.read_exact(&mut length).is_ok() {
                let n = u16::from_be_bytes(length) as usize;
                if host.read_exact(&mut buffer[..n]).is_err() {
                    break;
                }
                let _ = tun.write_all(&buffer[..n]);
            }
            *writer.lock().unwrap() = None;
            host = loop {
                thread::sleep(Duration::from_millis(20));
                if let Ok(h) = packet_channel() {
                    break h;
                }
            };
            match host.try_clone() {
                Ok(clone) => *writer.lock().unwrap() = Some(clone),
                Err(_) => continue,
            }
        }
    })?;
    Ok(())
}

/// Creates `eth0` and the paths through `cdsbx-vmm`; the caller then gives `eth0` its address and routes.
pub(crate) fn start() -> Result<()> {
    let device = tun("eth0")?;
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).context("binding the TCP relay")?;
    let port = listener.local_addr()?.port();
    ensure!(port != 0, "no TCP relay port");
    redirect(port)?;
    packets(device)?;
    thread::Builder::new().name("net-tcp".into()).spawn(move || {
        for client in listener.incoming().flatten() {
            let _ = thread::Builder::new().stack_size(256 * 1024).spawn(move || {
                if let Err(error) = stream(client) {
                    eprintln!("cdsbx-init: tcp relay: {error:#}");
                }
            });
        }
    })?;
    Ok(())
}
