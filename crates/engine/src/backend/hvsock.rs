//! Hyper-V sockets (`AF_HYPERV`): a stream between Windows and a listener inside the WSL 2 VM, with no process
//! started per connection. The end of a connection, from either side, reaches the other side at once; that is
//! what a Docker client needs to see when the engine closes a connection, and it is how Rancher Desktop
//! reaches its engine as well.
//!
//! Winsock sockets are driven by two threads per connection, which hand the bytes to the async world through
//! an in-memory pipe.

use super::relay::{Dialer, Duplex};
use futures_util::future::BoxFuture;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use windows_sys::Win32::Networking::WinSock as ws;

const AF_HYPERV: i32 = 34;
const HV_PROTOCOL_RAW: i32 = 1;
/// A guest that does not listen yet does not refuse a connection, it just never answers.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const BUFFER: usize = 64 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

impl Guid {
    /// Parses `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, with or without braces.
    pub fn parse(text: &str) -> Option<Guid> {
        let text = text.trim().trim_start_matches('{').trim_end_matches('}');
        let parts: Vec<&str> = text.split('-').collect();
        if parts.len() != 5 || parts.iter().zip([8, 4, 4, 4, 12]).any(|(p, len)| p.len() != len) {
            return None;
        }
        let bytes = |s: &str| -> Option<Vec<u8>> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect() };
        let tail: Vec<u8> = bytes(parts[3])?.into_iter().chain(bytes(parts[4])?).collect();
        Some(Guid {
            data1: u32::from_str_radix(parts[0], 16).ok()?,
            data2: u16::from_str_radix(parts[1], 16).ok()?,
            data3: u16::from_str_radix(parts[2], 16).ok()?,
            data4: tail.try_into().ok()?,
        })
    }

    /// The service a Linux guest listens on for `AF_VSOCK` port `port`.
    pub fn vsock_service(port: u32) -> Guid {
        Guid { data1: port, data2: 0xFACB, data3: 0x11E6, data4: [0xBD, 0x58, 0x64, 0x00, 0x6A, 0x79, 0x86, 0xD3] }
    }
}

#[repr(C)]
struct SockAddrHv {
    family: u16,
    reserved: u16,
    vm_id: Guid,
    service_id: Guid,
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { ws::WSAGetLastError() })
}

fn startup() -> io::Result<()> {
    static STARTED: OnceLock<i32> = OnceLock::new();
    let code = *STARTED.get_or_init(|| unsafe {
        let mut data: ws::WSADATA = std::mem::zeroed();
        ws::WSAStartup(0x0202, &mut data)
    });
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code))
    }
}

struct Socket(ws::SOCKET);

impl Drop for Socket {
    fn drop(&mut self) {
        unsafe {
            ws::closesocket(self.0);
        }
    }
}

impl Socket {
    fn connect(vm_id: Guid, port: u32) -> io::Result<Socket> {
        startup()?;
        unsafe {
            let raw = ws::socket(AF_HYPERV, ws::SOCK_STREAM, HV_PROTOCOL_RAW);
            if raw == ws::INVALID_SOCKET {
                return Err(last_error());
            }
            let socket = Socket(raw);
            let addr = SockAddrHv { family: AF_HYPERV as u16, reserved: 0, vm_id, service_id: Guid::vsock_service(port) };
            let result = ws::connect(raw, &addr as *const SockAddrHv as *const ws::SOCKADDR, std::mem::size_of::<SockAddrHv>() as i32);
            if result != 0 {
                return Err(last_error());
            }
            Ok(socket)
        }
    }

    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { ws::recv(self.0, buf.as_mut_ptr(), buf.len().min(i32::MAX as usize) as i32, 0) };
        if n < 0 {
            Err(last_error())
        } else {
            Ok(n as usize)
        }
    }

    fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = unsafe { ws::send(self.0, buf.as_ptr(), buf.len().min(i32::MAX as usize) as i32, 0) };
            if n <= 0 {
                return Err(last_error());
            }
            buf = &buf[n as usize..];
        }
        Ok(())
    }

    /// Tells the guest that nothing more will be sent; what it sends back is still read.
    fn finish_sending(&self) {
        unsafe {
            ws::shutdown(self.0, ws::SD_SEND);
        }
    }
}

/// Turns a connected socket into an async stream.
fn bridge(socket: Socket) -> Box<dyn Duplex> {
    let handle = tokio::runtime::Handle::current();
    let (near, far) = tokio::io::duplex(BUFFER);
    let (mut from_client, mut to_client) = tokio::io::split(far);
    let socket = Arc::new(socket);

    let (reader, reader_handle) = (socket.clone(), handle.clone());
    std::thread::Builder::new()
        .name("hvsock-read".to_string())
        .spawn(move || {
            let mut buf = vec![0u8; BUFFER];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if reader_handle.block_on(to_client.write_all(&buf[..n])).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = reader_handle.block_on(to_client.shutdown());
        })
        .ok();

    std::thread::Builder::new()
        .name("hvsock-write".to_string())
        .spawn(move || {
            let mut buf = vec![0u8; BUFFER];
            loop {
                match handle.block_on(from_client.read(&mut buf)) {
                    Ok(n) if n > 0 => {
                        if socket.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    _ => {
                        socket.finish_sending();
                        break;
                    }
                }
            }
        })
        .ok();

    Box::new(near)
}

/// Dials a listener on a vsock port of a WSL 2 VM.
pub struct HvDialer {
    vm_id: Guid,
    port: u32,
}

impl HvDialer {
    pub fn new(vm_id: &str, port: u32) -> io::Result<HvDialer> {
        let vm_id = Guid::parse(vm_id).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a VM id"))?;
        Ok(HvDialer { vm_id, port })
    }
}

impl Dialer for HvDialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<Box<dyn Duplex>>> {
        let (vm_id, port) = (self.vm_id, self.port);
        Box::pin(async move {
            let connecting = tokio::task::spawn_blocking(move || Socket::connect(vm_id, port));
            let socket = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the VM did not accept the connection"))?
                .map_err(io::Error::other)??;
            Ok(bridge(socket))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_vm_id_the_way_wslinfo_prints_it() {
        let guid = Guid::parse("C0FFA5EC-CA1D-4337-A41B-CEBF24785BC0").unwrap();
        assert_eq!(guid, Guid::parse("{c0ffa5ec-ca1d-4337-a41b-cebf24785bc0}").unwrap());
        assert_eq!(guid.data1, 0xC0FFA5EC);
        assert_eq!(guid.data3, 0x4337);
        assert_eq!(guid.data4, [0xA4, 0x1B, 0xCE, 0xBF, 0x24, 0x78, 0x5B, 0xC0]);
        assert!(Guid::parse("not-a-guid").is_none());
        assert!(Guid::parse("C0FFA5EC-CA1D-4337-A41B-CEBF24785BC").is_none());
    }

    #[test]
    fn vsock_ports_become_services() {
        let service = Guid::vsock_service(0x4344);
        assert_eq!(service.data1, 0x4344);
        assert_eq!((service.data2, service.data3), (0xFACB, 0x11E6));
    }
}
