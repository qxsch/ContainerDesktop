use super::{Network, TIMEOUT};
use anyhow::{ensure, Context, Result};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpStream, UdpSocket},
    time::Instant,
};

const MAX_QUERY: usize = 4096;
const MAX_BODY: usize = 4096;
const OPT: [u8; 11] = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]; // EDNS0, 1232 bytes

struct Question {
    name: String,
    kind: u16,
    end: usize,
    edns: Option<usize>,
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn question(bytes: &[u8]) -> Option<Question> {
    // QUERY with RD, AD and CD only, one IN question, no answers or authority.
    if bytes.len() > MAX_QUERY
        || word(bytes, 2)? & !0x0130 != 0
        || bytes.get(4..10)? != [0, 1, 0, 0, 0, 0]
    {
        return None;
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let size = *bytes.get(at)? as usize;
        at += 1;
        if size == 0 {
            break;
        }
        // Compression pointers, dots embedded in a label and HTTP delimiters
        // must never cross the DNS-to-broker request boundary.
        if size > 63 || at + size > 12 + 254 {
            return None;
        }
        let label = bytes.get(at..at + size)?;
        if label.starts_with(b"-")
            || label.ends_with(b"-")
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
        labels.push(std::str::from_utf8(label).ok()?);
        at += size;
    }
    let kind = word(bytes, at)?;
    if labels.len() < 2
        || !labels.last()?.bytes().all(|b| b.is_ascii_alphabetic())
        || word(bytes, at + 2)? != 1
        || kind == 0
    {
        return None;
    }
    let end = at + 4;
    let extra = &bytes[end..];
    let edns = match word(bytes, 10)? {
        0 if extra.is_empty() => None,
        1 if extra.get(..3)? == [0, 0, 41]
            && word(extra, 5)? == 0
            && word(extra, 7)? & !0x8000 == 0
            && word(extra, 9)? as usize + 11 == extra.len() =>
        {
            let mut options = &extra[11..];
            while !options.is_empty() {
                options = options.get(4 + word(options, 2)? as usize..)?;
            }
            Some(usize::from(word(extra, 3)?).clamp(512, 1232))
        }
        _ => return None,
    };
    Some(Question {
        name: labels.join(".").to_ascii_lowercase(),
        kind,
        end,
        edns,
    })
}

fn broker_response(reader: &mut impl BufRead) -> Result<Option<Vec<Ipv4Addr>>> {
    let mut headers = reader.by_ref().take(4096);
    let mut line = String::new();
    headers.read_line(&mut line)?;
    if line == "HTTP/1.1 403 Forbidden\r\n" {
        return Ok(None);
    }
    ensure!(line == "HTTP/1.1 200 OK\r\n", "unexpected DNS status");
    let mut length = None;
    loop {
        line.clear();
        headers.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        let (key, value) = line
            .strip_suffix("\r\n")
            .and_then(|s| s.split_once(':'))
            .context("invalid DNS header")?;
        ensure!(
            !key.is_empty()
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !key.eq_ignore_ascii_case("Transfer-Encoding")
                && value.bytes().all(|b| b.is_ascii_graphic() || b == b' '),
            "invalid DNS header"
        );
        if key.eq_ignore_ascii_case("Content-Length") {
            let size = value.trim();
            ensure!(
                length.is_none() && size.bytes().all(|b| b.is_ascii_digit()),
                "invalid DNS length"
            );
            length = Some(size.parse::<usize>()?);
        }
    }
    let size = length.context("missing DNS length")?;
    ensure!((1..=MAX_BODY).contains(&size), "invalid DNS body length");
    let mut body = vec![0; size];
    reader.read_exact(&mut body)?;
    let addresses = std::str::from_utf8(&body)?
        .lines()
        .map(str::parse)
        .collect::<Result<Vec<Ipv4Addr>, _>>()?;
    ensure!(!addresses.is_empty(), "empty DNS answer");
    Ok(Some(addresses))
}

impl Network {
    fn resolve(&self, query: &Question) -> Result<Option<Vec<Ipv4Addr>>> {
        let mut broker = self.broker()?;
        write!(broker, "CDSBX-DNS {} HTTP/1.1\r\n\r\n", query.name)?;
        let Some(mut ips) = broker_response(&mut BufReader::new(broker))? else {
            return Ok(None);
        };
        if query.kind != 1 {
            // NOERROR/NODATA for AAAA and other unsupported record types.
            ips.clear();
        } else if let Some(names) = &self.names {
            ips = vec![names.lock().unwrap().assign(&query.name)?];
        }
        Ok(Some(ips))
    }

    fn answer(&self, request: &[u8], tcp: bool) -> Option<Vec<u8>> {
        if request.len() < 12 || request[2] & 0x80 != 0 {
            return None;
        }
        let mut reply = vec![0; 12];
        reply[..2].copy_from_slice(&request[..2]);
        reply[2] = 0x80 | (request[2] & 1);
        reply[3] = 0x80 | (request[3] & 0x10);
        let Some(query) = question(request) else {
            reply[3] |= 1; // FORMERR
            return Some(reply);
        };
        reply[5] = 1;
        reply.extend_from_slice(&request[12..query.end]);
        match self.resolve(&query) {
            Ok(None) => reply[3] |= 3, // NXDOMAIN
            Err(_) => reply[3] |= 2,   // SERVFAIL
            Ok(Some(ips)) => {
                let size = reply.len() + 16 * ips.len() + query.edns.map_or(0, |_| OPT.len());
                if !tcp && size > query.edns.unwrap_or(512) {
                    reply[2] |= 2; // TC: retry the whole RRset over TCP.
                } else {
                    reply[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());
                    for ip in ips {
                        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                        reply.extend_from_slice(&ip.octets());
                    }
                }
            }
        }
        if query.edns.is_some() {
            reply[11] = 1;
            let mut opt = OPT;
            opt[7] = request[query.end + 7]; // Echo DO, never claim authenticated data.
            reply.extend_from_slice(&opt);
        }
        Some(reply)
    }

    pub(super) fn dns_udp(&self, socket: &UdpSocket) -> Result<()> {
        let mut buf = [0; MAX_QUERY + 1];
        let (len, peer) = socket.recv_from(&mut buf)?;
        if let Some(reply) = self.answer(&buf[..len], false) {
            socket.send_to(&reply, peer)?;
        }
        Ok(())
    }

    pub(super) fn dns_tcp(&self, mut socket: TcpStream) -> Result<()> {
        let end = Instant::now() + TIMEOUT;
        let mut read = |mut bytes: &mut [u8]| -> Result<()> {
            while !bytes.is_empty() {
                socket.set_read_timeout(Some(end.saturating_duration_since(Instant::now())))?;
                let n = socket.read(bytes)?;
                ensure!(n != 0, "short TCP DNS query");
                bytes = &mut bytes[n..];
            }
            Ok(())
        };
        let mut size = [0; 2];
        read(&mut size)?;
        let len = u16::from_be_bytes(size) as usize;
        ensure!((12..=MAX_QUERY).contains(&len), "invalid TCP DNS length");
        let mut buf = vec![0; len];
        read(&mut buf)?;
        if let Some(reply) = self.answer(&buf, true) {
            socket.set_write_timeout(Some(TIMEOUT))?;
            socket.write_all(&(reply.len() as u16).to_be_bytes())?;
            socket.write_all(&reply)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, sync::Mutex, thread};

    const REQUEST: &[u8] = b"\x12\x34\x01\x20\0\x01\0\0\0\0\0\0\x03WwW\x07Example\0\0\x01\0\x01";
    const LOOKUP: &[u8] = b"CDSBX-DNS www.example HTTP/1.1\r\n\r\n";

    #[test]
    fn accepts_one_hostname_and_only_well_framed_edns() {
        assert_eq!(question(REQUEST).unwrap().name, "www.example");
        for end in 0..REQUEST.len() {
            assert!(question(&REQUEST[..end]).is_none());
        }
        for (at, bad) in [
            (2, 0x81),
            (5, 2),
            (7, 1),
            (12, 0xc0),
            (13, b'-'),
            (14, b'.'),
            (14, b'\r'),
            (19, 0),
            (REQUEST.len() - 1, 2),
        ] {
            let mut forged = REQUEST.to_vec();
            forged[at] = bad;
            assert!(question(&forged).is_none());
        }
        let mut extended = REQUEST.to_vec();
        extended.extend_from_slice(&OPT);
        assert!(question(&extended).is_none());
        extended[11] = 1;
        assert_eq!(question(&extended).unwrap().edns, Some(1232));
        *extended.last_mut().unwrap() = 4;
        extended.extend_from_slice(&[0, 10, 0, 1]);
        assert!(question(&extended).is_none());
    }

    #[test]
    fn rejects_ambiguous_or_invalid_broker_answers() {
        for raw in [
            "Content-Length: 7\r\nContent-Length: 7\r\n\r\n1.2.3.4",
            "Transfer-Encoding: chunked\r\nContent-Length: 7\r\n\r\n1.2.3.4",
            "Content-Length: 8\r\n\r\n1.2.3.4",
            "Content-Length: 3\r\n\r\n::1",
            "Content-Length: 5000\r\n\r\n",
        ] {
            assert!(broker_response(&mut format!("HTTP/1.1 200 OK\r\n{raw}").as_bytes()).is_err());
        }
    }

    #[test]
    fn udp_and_tcp_share_approved_mappings_but_recheck_each_query() -> Result<()> {
        let gateway = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut network = Network {
            gateway: gateway.local_addr()?,
            names: Some(Mutex::default()),
        };
        let server = thread::spawn(move || -> Result<()> {
            for status in [200, 200, 403, 200, 200] {
                let (mut socket, _) = gateway.accept()?;
                socket.set_read_timeout(Some(TIMEOUT))?;
                let mut request = [0; LOOKUP.len()];
                socket.read_exact(&mut request)?;
                assert_eq!(request, LOOKUP);
                if status == 403 {
                    socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")?;
                } else {
                    socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 16\r\n\r\n1.2.3.4\n5.6.7.8\n")?;
                }
            }
            Ok(())
        });

        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        client.set_read_timeout(Some(TIMEOUT))?;
        client.send_to(REQUEST, udp.local_addr()?)?;
        network.dns_udp(&udp)?;
        let mut reply = [0; 512];
        let (size, _) = client.recv_from(&mut reply)?;
        assert_eq!(&reply[..8], &[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1]);
        assert_eq!(&reply[12..REQUEST.len()], &REQUEST[12..]);
        assert_eq!(&reply[size - 4..size], &[198, 18, 0, 1]);

        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let mut client = TcpStream::connect(tcp.local_addr()?)?;
        client.set_read_timeout(Some(TIMEOUT))?;
        client.write_all(&(REQUEST.len() as u16).to_be_bytes())?;
        client.write_all(REQUEST)?;
        network.dns_tcp(tcp.accept()?.0)?;
        let mut framed = Vec::new();
        client.read_to_end(&mut framed)?;
        assert_eq!(word(&framed, 0), Some(size as u16));
        assert_eq!(&framed[2..], &reply[..size]);
        let denied = network.answer(REQUEST, false).unwrap();
        assert_eq!(denied[3] & 15, 3);
        assert_eq!(word(&denied, 6), Some(0));

        network.names = None;
        let real = network.answer(REQUEST, false).unwrap();
        assert_eq!(word(&real, 6), Some(2));
        assert_eq!(&real[real.len() - 4..], &[5, 6, 7, 8]);
        let mut ipv6 = REQUEST.to_vec();
        ipv6[REQUEST.len() - 3] = 28;
        let nodata = network.answer(&ipv6, false).unwrap();
        assert_eq!(nodata[3] & 15, 0);
        assert_eq!(word(&nodata, 6), Some(0));
        server.join().unwrap()
    }
}
