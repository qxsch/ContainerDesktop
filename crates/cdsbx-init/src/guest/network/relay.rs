use super::Network;
use anyhow::{ensure, Context, Result};
use std::{
    io::{self, Write},
    mem,
    net::{Ipv4Addr, Shutdown, TcpStream},
    os::fd::AsRawFd,
    thread,
    time::Duration,
};

fn destination(socket: &TcpStream) -> Result<(Ipv4Addr, u16)> {
    let mut addr = mem::MaybeUninit::<libc::sockaddr_in>::zeroed();
    let size = mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let mut len = size;
    let addr = unsafe {
        if libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            addr.as_mut_ptr().cast(),
            &mut len,
        ) < 0
        {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(len == size, "invalid original destination");
        addr.assume_init()
    };
    ensure!(
        addr.sin_family == libc::AF_INET as libc::sa_family_t && addr.sin_port != 0,
        "invalid redirected socket"
    );
    Ok((
        Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
        u16::from_be(addr.sin_port),
    ))
}

impl Network {
    pub(super) fn stream(&self, client: TcpStream) -> Result<()> {
        let (ip, port) = destination(&client)?;
        let name = self
            .names
            .as_ref()
            .context("no DNS table")?
            .lock()
            .unwrap()
            .lookup(ip)
            .context("unknown synthetic address")?
            .to_owned();
        relay(&client, &self.broker()?, &name, port)
    }
}

// Either side may speak first. Preserve half-closes so an EOF-delimited
// request can still get a response; on I/O failure unblock both directions.
fn pump(mut source: &TcpStream, mut target: &TcpStream) {
    if io::copy(&mut source, &mut target).is_ok() {
        let _ = target.shutdown(Shutdown::Write);
    } else {
        let _ = source.shutdown(Shutdown::Both);
        let _ = target.shutdown(Shutdown::Both);
    }
}

fn relay(client: &TcpStream, mut broker: &TcpStream, name: &str, port: u16) -> Result<()> {
    write!(broker, "CDSBX-STREAM {name}:{port} HTTP/1.1\r\n\r\n")?;
    for socket in [client, broker] {
        socket.set_read_timeout(Some(Duration::from_secs(600)))?;
        socket.set_write_timeout(Some(Duration::from_secs(60)))?;
    }
    thread::scope(|scope| {
        thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn_scoped(scope, || pump(client, broker))?;
        pump(broker, client);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener};

    #[test]
    fn relay_preserves_server_first_binary_data_and_half_close() -> Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        let a = listener.accept()?.0;
        let mut broker = TcpStream::connect(listener.local_addr()?)?;
        let b = listener.accept()?.0;
        let worker = thread::spawn(move || relay(&a, &b, "server.example", 9000));
        for stream in [&client, &broker] {
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        }
        let expected = b"CDSBX-STREAM server.example:9000 HTTP/1.1\r\n\r\n";
        let mut preamble = vec![0; expected.len()];
        broker.read_exact(&mut preamble)?;
        assert_eq!(preamble, expected);
        broker.write_all(b"\xFF\x00")?;
        let mut hello = [0; 2];
        client.read_exact(&mut hello)?;
        assert_eq!(hello, [255, 0]);
        client.write_all(b"query")?;
        client.shutdown(Shutdown::Write)?;
        let mut query = Vec::new();
        broker.read_to_end(&mut query)?;
        assert_eq!(query, b"query");
        broker.write_all(b"answer")?;
        broker.shutdown(Shutdown::Write)?;
        let mut answer = Vec::new();
        client.read_to_end(&mut answer)?;
        assert_eq!(answer, b"answer");
        worker.join().unwrap()
    }
}
