//! The guest side of Apple's Virtualization.framework (macOS), where `cdsbx-vmm` is the VMM.
//!
//! * The host link is a vsock stream on [`LINK_PORT`]. Each new connection from the host is a reset of the link, as a
//!   reattached NVX console is on Windows; the previous connection is dropped.
//! * Disks are found by the identifiers `cdsbx-vmm` gives them, which virtio-blk shows as their serial.
//! * The VM has no real-time clock. `cdsbx-vmm` passes the time on the kernel command line and sends an
//!   [`Activation`] on [`ACTIVATION_PORT`] once the guest runs, after a restore, and when the Mac wakes.
//! * A template capture tells `cdsbx-vmm` on [`CAPTURE_PORT`] that the guest is quiescent; `cdsbx-vmm` saves the
//!   paused VM. A restored copy resumes there and waits for its activation, which carries fresh entropy and the
//!   restore's transaction, before it answers the host.
//! * The VM ends with a power-off after it reported its exit status on [`EXIT_PORT`] (and on the console).

use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

/// Host link port; the same number as OpenVMM's NVX console has no meaning here.
pub(crate) const LINK_PORT: u32 = 1024;
/// Where `cdsbx-vmm` delivers the time, entropy and a restore's transaction.
pub(crate) const ACTIVATION_PORT: u32 = 1025;
/// Where the guest tells `cdsbx-vmm` that it can be captured (a port on the host).
pub(crate) const CAPTURE_PORT: u32 = 1026;
/// Where the guest reports its exit status before it powers off (a port on the host).
pub(crate) const EXIT_PORT: u32 = 1027;
const HOST_CID: u32 = 2;
/// `version, flags, transaction[16], realtime seconds (u64 LE), nanoseconds (u32 LE), entropy[32]`.
const ACTIVATION_LEN: usize = 1 + 1 + 16 + 8 + 4 + 32;
const RESTORED: u8 = 1;

mod net;

pub(crate) type Disk = &'static str;
pub(crate) const DISTRO: Disk = "cdsbx-distro";
pub(crate) const SCRATCH: Disk = "cdsbx-scratch";

pub(crate) enum Event {
    Reset,
    Data(Vec<u8>),
}

fn vsock() -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn address(cid: u32, port: u32) -> libc::sockaddr_vm {
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as _;
    addr.svm_cid = cid;
    addr.svm_port = port;
    addr
}

fn listen(port: u32) -> io::Result<OwnedFd> {
    let fd = vsock()?;
    let addr = address(libc::VMADDR_CID_ANY, port);
    let size = std::mem::size_of_val(&addr) as libc::socklen_t;
    if unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), size) } != 0
        || unsafe { libc::listen(fd.as_raw_fd(), 4) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn accept(listener: &OwnedFd) -> io::Result<File> {
    let fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// The host link: a vsock listener and the host's current connection, behind one epoll descriptor that the main loop
/// polls.
pub(crate) struct Link {
    epoll: OwnedFd,
    listener: OwnedFd,
    conn: Option<File>,
}

const LISTENER: u64 = 0;
const CONNECTION: u64 = 1;

impl Link {
    fn watch(&self, fd: RawFd, token: u64, op: libc::c_int) -> io::Result<()> {
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: token,
        };
        if unsafe { libc::epoll_ctl(self.epoll.as_raw_fd(), op, fd, &mut event) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn drop_connection(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = self.watch(conn.as_raw_fd(), CONNECTION, libc::EPOLL_CTL_DEL);
        }
    }

    pub fn send(&mut self, bytes: &[u8]) -> Result<()> {
        // Like a console nobody reads, a link without a host drops what the guest says.
        if let Some(conn) = &mut self.conn {
            if conn.write_all(bytes).is_err() {
                self.drop_connection();
            }
        }
        Ok(())
    }

    pub fn receive(&mut self) -> Result<Event> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 2];
        let n = unsafe { libc::epoll_wait(self.epoll.as_raw_fd(), events.as_mut_ptr(), 2, 0) };
        if n < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(Event::Data(Vec::new()));
            }
            return Err(error.into());
        }
        let ready = &events[..n as usize];
        if ready.iter().any(|e| e.u64 == LISTENER) {
            let conn = accept(&self.listener)?;
            self.drop_connection();
            self.watch(conn.as_raw_fd(), CONNECTION, libc::EPOLL_CTL_ADD)?;
            self.conn = Some(conn);
            return Ok(Event::Reset);
        }
        if ready.iter().any(|e| e.u64 == CONNECTION) {
            let mut buffer = vec![0; 64 * 1024];
            let read = self.conn.as_mut().map(|c| c.read(&mut buffer));
            match read {
                Some(Ok(n)) if n > 0 => {
                    buffer.truncate(n);
                    return Ok(Event::Data(buffer));
                }
                Some(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                _ => self.drop_connection(),
            }
        }
        Ok(Event::Data(Vec::new()))
    }

    pub fn acknowledge(&mut self) -> Result<()> {
        Ok(())
    }
}

pub(crate) fn open_link() -> Result<Link> {
    let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epoll < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let link = Link {
        epoll: unsafe { OwnedFd::from_raw_fd(epoll) },
        listener: listen(LINK_PORT).context("host link")?,
        conn: None,
    };
    link.watch(link.listener.as_raw_fd(), LISTENER, libc::EPOLL_CTL_ADD)?;
    Ok(link)
}

pub(crate) fn poll_fd(link: &Link) -> RawFd {
    link.epoll.as_raw_fd()
}

// ---- time, entropy and restore activations ----

struct Activations {
    /// Set once a restored guest received its activation: the restore's transaction.
    restored: Option<[u8; 16]>,
}

static ACTIVATIONS: Mutex<Activations> = Mutex::new(Activations { restored: None });
static ACTIVATED: Condvar = Condvar::new();

fn set_clock(seconds: i64, nanoseconds: i64) -> io::Result<()> {
    let time = libc::timespec {
        tv_sec: seconds as _,
        tv_nsec: nanoseconds as _,
    };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &time) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Adds `bytes` to the kernel's pool as full-strength entropy and reseeds its generator, so that a restored copy of a
/// template never repeats another copy's random numbers.
fn reseed(bytes: &[u8; 32]) -> io::Result<()> {
    #[repr(C)]
    struct PoolInfo {
        entropy_count: libc::c_int,
        buf_size: libc::c_int,
        buf: [u8; 32],
    }
    const RNDADDENTROPY: libc::c_ulong = 0x4008_5203;
    const RNDRESEEDCRNG: libc::c_ulong = 0x5207;
    let random = File::options().write(true).open("/dev/urandom")?;
    let info = PoolInfo {
        entropy_count: 256,
        buf_size: 32,
        buf: *bytes,
    };
    if unsafe { libc::ioctl(random.as_raw_fd(), RNDADDENTROPY as _, &info) } != 0
        || unsafe { libc::ioctl(random.as_raw_fd(), RNDRESEEDCRNG as _) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn apply(message: &[u8; ACTIVATION_LEN]) -> Result<()> {
    ensure!(message[0] == 1, "unknown activation version");
    let flags = message[1];
    let transaction: [u8; 16] = message[2..18].try_into()?;
    let seconds = u64::from_le_bytes(message[18..26].try_into()?);
    let nanoseconds = u32::from_le_bytes(message[26..30].try_into()?);
    ensure!(nanoseconds < 1_000_000_000, "invalid activation time");
    let entropy: [u8; 32] = message[30..62].try_into()?;
    reseed(&entropy).context("reseeding the guest's random numbers")?;
    set_clock(seconds as i64, i64::from(nanoseconds)).context("setting the guest clock")?;
    if flags & RESTORED != 0 {
        ACTIVATIONS.lock().unwrap().restored = Some(transaction);
        ACTIVATED.notify_all();
    }
    Ok(())
}

/// Sets the clock from the kernel command line (`cdsbx.time=SECONDS.NANOSECONDS`), then serves activations in the
/// background for the life of the VM. The returned PID is none: the service is a thread of init.
pub(crate) fn start_time() -> Result<Option<u32>> {
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    if let Some(time) = cmdline.split_whitespace().find_map(|w| w.strip_prefix("cdsbx.time=")) {
        let (seconds, nanoseconds) = time.split_once('.').unwrap_or((time, "0"));
        set_clock(seconds.parse()?, nanoseconds.parse()?)?;
    }
    let listener = listen(ACTIVATION_PORT).context("activation port")?;
    std::thread::Builder::new()
        .name("activation".into())
        .spawn(move || loop {
            let Ok(conn) = accept(&listener) else { continue };
            // A socket like any other: the stream type sets its receive timeout.
            let mut conn = std::os::unix::net::UnixStream::from(OwnedFd::from(conn));
            let mut message = [0; ACTIVATION_LEN];
            let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
            let result = conn
                .read_exact(&mut message)
                .map_err(anyhow::Error::from)
                .and_then(|()| apply(&message));
            let _ = conn.write_all(if result.is_ok() { b"\x01" } else { b"\x00" });
            if let Err(error) = result {
                eprintln!("cdsbx-init: activation: {error:#}");
            }
        })?;
    Ok(None)
}

/// The block device that `cdsbx-vmm` attached with the identifier `id`.
pub(crate) fn disk(id: Disk) -> Result<String> {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        for entry in fs::read_dir("/sys/block")? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("vd") {
                continue;
            }
            let serial = fs::read_to_string(entry.path().join("serial")).unwrap_or_default();
            let node = format!("/dev/{name}");
            if serial.trim_end_matches(['\0', '\n']) == id && fs::metadata(&node).is_ok() {
                return Ok(node);
            }
        }
        ensure!(Instant::now() < end, "missing disk {id}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A restored guest's readiness: the transaction of its restore.
pub(crate) struct Restore;

impl Restore {
    /// Waits for the restore's activation, which reseeds the guest and sets its clock before the host is answered.
    pub fn ready(&mut self) -> Result<Option<[u8; 16]>> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut state = ACTIVATIONS.lock().unwrap();
        while state.restored.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            ensure!(!left.is_zero(), "restore activation timed out");
            state = ACTIVATED.wait_timeout(state, left).unwrap().0;
        }
        Ok(state.restored)
    }

    pub fn reset(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Lets `cdsbx-vmm` save this quiescent guest as a template. The capture VM ends there; a restored copy continues
/// here and is ready once its activation arrives.
pub(crate) fn capture() -> Result<Restore> {
    unsafe { libc::sync() };
    let mut conn = connect_host_privileged(CAPTURE_PORT).context("cannot reach the VMM for capture")?;
    // The VMM pauses the VM after this byte; the next instruction runs in a restored copy, if any.
    conn.write_all(b"\x01")?;
    let mut done = [0];
    let _ = conn.read(&mut done);
    Ok(Restore)
}

pub(crate) fn connect_host(port: u32) -> io::Result<File> {
    let fd = vsock()?;
    let addr = address(HOST_CID, port);
    let size = std::mem::size_of_val(&addr) as libc::socklen_t;
    if unsafe { libc::connect(fd.as_raw_fd(), (&raw const addr).cast(), size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(File::from(fd))
}

/// Connects to `port` of the host from a reserved local port. Linux lets only processes with
/// CAP_NET_BIND_SERVICE bind one, so `cdsbx-vmm` knows the connection comes from init, not the workload.
pub(crate) fn connect_host_privileged(port: u32) -> io::Result<File> {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let fd = vsock()?;
    let size = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
    let start = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut bound = false;
    for i in 0..1023 {
        let local = address(libc::VMADDR_CID_ANY, 1023 - (start + i) % 1023);
        if unsafe { libc::bind(fd.as_raw_fd(), (&raw const local).cast(), size) } == 0 {
            bound = true;
            break;
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EADDRINUSE) {
            return Err(error);
        }
    }
    if !bound {
        return Err(io::Error::from_raw_os_error(libc::EADDRINUSE));
    }
    let addr = address(HOST_CID, port);
    if unsafe { libc::connect(fd.as_raw_fd(), (&raw const addr).cast(), size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(File::from(fd))
}

/// A vsock connection as a socket stream: timeouts, shutdown and cloning work on it.
pub(crate) fn vsock_stream(file: File) -> std::os::unix::net::UnixStream {
    std::os::unix::net::UnixStream::from(OwnedFd::from(file))
}

/// Creates the guest's `eth0` and its paths through `cdsbx-vmm`, before setup gives it its address and routes.
pub(crate) fn start_network() -> Result<()> {
    net::start()
}

/// Reports `status` to `cdsbx-vmm`, which acknowledges it, and powers the VM off.
pub(crate) fn exit(status: &str) {
    if let Ok(conn) = connect_host_privileged(EXIT_PORT) {
        let mut conn = std::os::unix::net::UnixStream::from(OwnedFd::from(conn));
        let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = writeln!(conn, "{status}");
        let _ = conn.read(&mut [0]);
    }
    if let Ok(mut console) = File::options().write(true).open("/dev/hvc0") {
        let _ = write!(console, "\ncdsbx-exit {status}\n");
        let _ = console.flush();
    }
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
}
