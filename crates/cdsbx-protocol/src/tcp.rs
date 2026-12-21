use crate::{CHUNK, WINDOW};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
};

pub const MAX_CONNECTIONS: usize = 32;

#[derive(Debug, Serialize, Deserialize)]
pub enum Packet {
    Open(u16),
    Data(Vec<u8>),
    Ack,
    Fin,
    Close,
}

/// One endpoint of a full duplex stream. Only the host may originate Open.
pub struct Forward {
    socket: TcpStream,
    pending: VecDeque<Vec<u8>>,
    offset: usize,
    outstanding: usize,
    eof: bool,
    fin: bool,
    shutdown: bool,
}

impl Forward {
    pub fn new(socket: TcpStream) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        socket.set_nodelay(true)?;
        Ok(Self {
            socket,
            pending: VecDeque::new(),
            offset: 0,
            outstanding: 0,
            eof: false,
            fin: false,
            shutdown: false,
        })
    }

    /// False retires only this stream, including on a protocol violation.
    pub fn receive(&mut self, packet: Packet) -> bool {
        match packet {
            Packet::Data(bytes)
                if !self.fin
                    && self.pending.len() < WINDOW
                    && (1..=CHUNK).contains(&bytes.len()) =>
            {
                self.pending.push_back(bytes);
            }
            Packet::Ack if self.outstanding > 0 => self.outstanding -= 1,
            Packet::Fin if !self.fin => self.fin = true,
            _ => return false,
        }
        true
    }

    /// Do at most one write and one read per turn so other streams get service.
    pub fn pump(&mut self) -> io::Result<Vec<Packet>> {
        let mut packets = Vec::new();
        if let Some(front) = self.pending.front() {
            match self.socket.write(&front[self.offset..]) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.offset += n;
                    if self.offset == front.len() {
                        self.pending.pop_front();
                        self.offset = 0;
                        packets.push(Packet::Ack);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        if self.fin && self.pending.is_empty() && !self.shutdown {
            self.socket.shutdown(Shutdown::Write)?;
            self.shutdown = true;
        }
        if !self.eof && self.outstanding < WINDOW {
            let mut buf = [0; CHUNK];
            match self.socket.read(&mut buf) {
                Ok(0) => {
                    self.eof = true;
                    packets.push(Packet::Fin);
                }
                Ok(n) => {
                    self.outstanding += 1;
                    packets.push(Packet::Data(buf[..n].to_vec()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(packets)
    }

    pub fn finished(&self) -> bool {
        self.eof && self.shutdown && self.outstanding == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    fn pair() -> (Forward, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (Forward::new(listener.accept().unwrap().0).unwrap(), peer)
    }

    #[test]
    fn bounds_credit_and_rejects_unsolicited_open() {
        let (mut stream, _peer) = pair();
        assert!(!stream.receive(Packet::Open(123)));
        assert!(!stream.receive(Packet::Ack));
        assert!(!stream.receive(Packet::Data(vec![1; CHUNK + 1])));
        for _ in 0..WINDOW {
            assert!(stream.receive(Packet::Data(vec![1; CHUNK])));
        }
        assert!(!stream.receive(Packet::Data(vec![1])));
        assert!(matches!(stream.pump().unwrap().as_slice(), [Packet::Ack]));
        assert!(stream.receive(Packet::Data(vec![1])));
    }

    #[test]
    fn pauses_socket_reads_until_the_remote_write_is_acknowledged() {
        let (mut stream, mut peer) = pair();
        peer.set_nodelay(true).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        for i in 0..WINDOW {
            peer.write_all(&[i as u8]).unwrap();
            while stream.pump().unwrap().is_empty() {
                assert!(std::time::Instant::now() < deadline);
            }
        }
        peer.write_all(b"next").unwrap();
        assert!(stream.pump().unwrap().is_empty());
        assert!(stream.receive(Packet::Ack));
        loop {
            if let [Packet::Data(bytes)] = stream.pump().unwrap().as_slice() {
                assert!(b"next".starts_with(bytes));
                break;
            }
            assert!(std::time::Instant::now() < deadline);
        }
    }

    #[test]
    fn drains_before_half_close_and_allows_reply() {
        let (mut stream, mut peer) = pair();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        assert!(stream.receive(Packet::Data(b"request".to_vec())));
        assert!(stream.receive(Packet::Fin));
        assert!(!stream.receive(Packet::Data(vec![1])));
        stream.pump().unwrap();
        let mut request = Vec::new();
        peer.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"request");
        peer.write_all(b"reply").unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut reply = Vec::new();
        while !stream.finished() {
            assert!(std::time::Instant::now() < deadline);
            for packet in stream.pump().unwrap() {
                if let Packet::Data(bytes) = packet {
                    reply.extend(bytes);
                    assert!(stream.receive(Packet::Ack));
                }
            }
        }
        assert_eq!(reply, b"reply");
    }
}
