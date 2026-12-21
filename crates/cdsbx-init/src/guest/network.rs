use super::checked;
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    fs,
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

mod dns;
mod relay;

// Not in 127/8: Docker bridge peers must be able to use this resolver.
pub(super) const DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 53);
const SYNTHETIC: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);
const MAX_NAMES: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Names {
    by_name: HashMap<String, Ipv4Addr>,
    by_address: Vec<String>,
}

impl Names {
    // Never recycle an address while a client might still have it cached.
    fn assign(&mut self, name: &str) -> Result<Ipv4Addr> {
        if let Some(ip) = self.by_name.get(name) {
            return Ok(*ip);
        }
        ensure!(
            self.by_address.len() < MAX_NAMES,
            "synthetic DNS table full"
        );
        let ip = Ipv4Addr::from(u32::from(SYNTHETIC) + self.by_address.len() as u32 + 1);
        self.by_address.push(name.to_owned());
        self.by_name.insert(name.to_owned(), ip);
        Ok(ip)
    }

    fn lookup(&self, ip: Ipv4Addr) -> Option<&str> {
        let index = u32::from(ip).checked_sub(u32::from(SYNTHETIC) + 1)?;
        self.by_address.get(index as usize).map(String::as_str)
    }
}

struct Network {
    gateway: SocketAddr,
    names: Option<Mutex<Names>>,
}

impl Network {
    fn broker(&self) -> Result<TcpStream> {
        let socket = TcpStream::connect_timeout(&self.gateway, TIMEOUT)?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        Ok(socket)
    }
}

fn workers(count: usize, job: impl Fn() -> Result<()> + Send + Sync + 'static) -> Result<()> {
    let job = Arc::new(job);
    for _ in 0..count {
        let job = job.clone();
        thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || loop {
                if job().is_err() {
                    thread::sleep(Duration::from_millis(10));
                }
            })?;
    }
    Ok(())
}

fn redirect(port: u16) -> Result<()> {
    // Precede Docker's destination NAT without touching any of its chains.
    let mut rules = String::from("add table ip cdsbx\n");
    for hook in ["output", "prerouting"] {
        rules.push_str(&format!(
            "add chain ip cdsbx {hook} {{ type nat hook {hook} priority -101; }}\n\
             add rule ip cdsbx {hook} ip daddr {SYNTHETIC}/15 ip protocol tcp redirect to :{port}\n"
        ));
    }
    fs::write("/run/cdsbx.nft", rules)?;
    checked(Command::new("nft").args(["-f", "/run/cdsbx.nft"]))
}

pub(super) fn start(port: u16, transparent: bool) -> Result<()> {
    checked(Command::new("ip").args(["addr", "add", &format!("{DNS}/32"), "dev", "lo"]))?;
    let udp = UdpSocket::bind((DNS, 53)).context("binding guest DNS/UDP")?;
    let tcp = TcpListener::bind((DNS, 53)).context("binding guest DNS/TCP")?;
    let network = Arc::new(Network {
        gateway: (Ipv4Addr::new(10, 0, 0, 1), port).into(),
        names: transparent.then(Mutex::default),
    });
    if transparent {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        redirect(listener.local_addr()?.port())?;
        let network = network.clone();
        workers(32, move || network.stream(listener.accept()?.0))?;
    }
    let resolver = network.clone();
    workers(8, move || resolver.dns_udp(&udp))?;
    workers(8, move || network.dns_tcp(tcp.accept()?.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mappings_never_rebind_or_escape_the_synthetic_subnet() {
        let mut names = Names::default();
        let first = names.assign("one.example").unwrap();
        for i in 1..MAX_NAMES {
            let ip = names.assign(&format!("name{i}.example")).unwrap();
            assert_eq!(u32::from(ip) >> 17, u32::from(SYNTHETIC) >> 17);
        }
        assert!(names.assign("overflow.example").is_err());
        assert_eq!(names.assign("one.example").unwrap(), first);
        assert_eq!(names.lookup(first), Some("one.example"));
        assert_eq!(names.lookup(SYNTHETIC), None);
        assert_eq!(names.lookup(Ipv4Addr::LOCALHOST), None);
        assert_eq!(names.lookup(Ipv4Addr::BROADCAST), None);
    }
}
