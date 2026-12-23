//! The guest side of NVX and OpenVMM (Windows): the link on `/dev/hvc2`, disks found by their MMIO windows, NVX's
//! time daemon, and NVX's snapshot capture and restore.

use anyhow::{bail, ensure, Context, Result};
use nvx::{
    guest::{
        control::Connection,
        restore::{GuestRestore, GuestRestoreAction, GuestRestoreInput},
        snapshot::{capture as nvx_capture, Captured, Devices, Disks},
        terminal::Terminal,
        time::TimeAbi,
    },
    protocol::root::{DISTRO_MMIO_BASE, SCRATCH_MMIO_BASE},
};
use std::{
    fs,
    os::fd::{AsFd, AsRawFd, RawFd},
    path::Path,
    time::{Duration, Instant},
};

pub(crate) use nvx::guest::control::Event;

pub(crate) type Link = Connection<Terminal>;
pub(crate) type Disk = u64;
pub(crate) const DISTRO: Disk = DISTRO_MMIO_BASE;
pub(crate) const SCRATCH: Disk = SCRATCH_MMIO_BASE;

pub(crate) fn open_link() -> Result<Link> {
    let tty = Terminal::open(Path::new("/dev/hvc2"))?;
    tty.configure_raw()?;
    Ok(Connection::attach(tty)?)
}

pub(crate) fn poll_fd(link: &Link) -> RawFd {
    link.get_ref().as_fd().as_raw_fd()
}

/// Starts NVX's time daemon and returns its PID, which must not exit.
pub(crate) fn start_time() -> Result<Option<u32>> {
    let time = TimeAbi::new();
    Ok(Some(time.start_daemon(time.cold_boot()?)?))
}

// Probe by MMIO address rather than assuming the two virtio disks enumerate in order.
pub(crate) fn disk(base: Disk) -> Result<String> {
    let iomem = fs::read_to_string("/proc/iomem")?;
    let window = iomem
        .lines()
        .find_map(|line| {
            let (range, name) = line.trim().split_once(" : ")?;
            let addr = u64::from_str_radix(range.split_once('-')?.0, 16).ok()?;
            (addr == base && name.starts_with("virtio-mmio.")).then_some(name)
        })
        .context("missing virtio MMIO window")?;
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        for entry in fs::read_dir("/sys/block")? {
            let entry = entry?;
            if !entry.file_name().as_encoded_bytes().starts_with(b"vd") {
                continue;
            }
            let path = entry.path().canonicalize()?;
            let node = format!("/dev/{}", entry.file_name().to_string_lossy());
            if path.iter().any(|part| part == window) && Path::new(&node).exists() {
                return Ok(node);
            }
        }
        ensure!(Instant::now() < end, "missing disk at {base:x}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// OpenVMM provides the guest's NIC itself.
pub(crate) fn start_network() -> Result<()> {
    Ok(())
}

/// A restored guest's readiness state.
pub(crate) struct Restore(GuestRestore);

impl Restore {
    /// The transaction this restore belongs to, which `Hello` reports to the host.
    pub fn ready(&mut self) -> Result<Option<[u8; 16]>> {
        let GuestRestoreAction::Ready(ready) =
            self.0.input(Instant::now(), GuestRestoreInput::Ready)?
        else {
            bail!("restore not ready")
        };
        Ok(ready.transaction.map(|x| *x.as_bytes()))
    }

    /// The host reconnected.
    pub fn reset(&mut self) -> Result<()> {
        self.0.input(Instant::now(), GuestRestoreInput::Reset)?;
        Ok(())
    }
}

/// Lets the host capture this guest as a template; returns once a restored copy runs.
pub(crate) fn capture() -> Result<Restore> {
    let devices = Devices {
        distro: DISTRO_MMIO_BASE,
        scratch: SCRATCH_MMIO_BASE,
        filesystem_tag: "microvm".into(),
    };
    let timeout = Duration::from_secs(30);
    let Captured::Restored(repaired) = nvx_capture(&devices, Disks::Fresh, Instant::now() + timeout)? else {
        bail!("capture did not commit")
    };
    let mut restore = GuestRestore::new(&repaired, timeout, Instant::now());
    let record = restore.accept(Instant::now(), repaired.activation_record())?;
    ensure!(record.restore().is_some(), "missing activation");
    restore.complete(Instant::now(), Ok(()))?;
    Ok(Restore(restore))
}

/// Ends the VM through NVX's exit helper, which reports `status` to the host.
pub(crate) fn exit(status: &str) {
    std::process::Command::new("/sbin/nvx-exit")
        .arg(status)
        .status()
        .expect("nvx-exit");
}
