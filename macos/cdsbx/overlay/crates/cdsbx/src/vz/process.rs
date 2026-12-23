//! Processes recorded across CLI invocations, as NVX records them: a PID with its start time and the host's boot, so a
//! later invocation never signals or waits for another process that reuses the PID.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    ffi::CString,
    fmt, io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

/// The boot session of the host (`kern.bootsessionuuid`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BootId([u8; 16]);

impl BootId {
    pub fn current() -> io::Result<Self> {
        let text = sysctl_string("kern.bootsessionuuid")?;
        let hex: String = text.chars().filter(char::is_ascii_hexdigit).collect();
        let value = u128::from_str_radix(&hex, 16)
            .map_err(|_| io::Error::other(format!("invalid boot session {text:?}")))?;
        Ok(Self(value.to_be_bytes()))
    }
}

impl fmt::Debug for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BootId({:032x})", u128::from_be_bytes(self.0))
    }
}

impl Serialize for BootId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{:032x}", u128::from_be_bytes(self.0)))
    }
}

impl<'de> Deserialize<'de> for BootId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let value = u128::from_str_radix(&text, 16).map_err(serde::de::Error::custom)?;
        Ok(Self(value.to_be_bytes()))
    }
}

fn sysctl_string(name: &str) -> io::Result<String> {
    let name = CString::new(name)?;
    let mut size = 0;
    if unsafe { libc::sysctlbyname(name.as_ptr(), std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u8; size];
    if unsafe { libc::sysctlbyname(name.as_ptr(), buffer.as_mut_ptr().cast(), &mut size, std::ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    buffer.truncate(size);
    Ok(String::from_utf8_lossy(&buffer).trim_end_matches('\0').to_string())
}

/// A process at a point in time.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessRef {
    pub pid: u32,
    /// Start time in microseconds since the Unix epoch.
    pub start_time: u64,
    pub boot: BootId,
}

/// The start time of a live process, or none if `pid` is gone or a zombie.
pub(crate) fn start_time(pid: u32) -> io::Result<Option<u64>> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe { libc::proc_pidinfo(pid as libc::c_int, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    if n <= 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ESRCH) | Some(0) | None => Ok(None),
            _ => Err(error),
        };
    }
    const SZOMB: u32 = 5;
    if info.pbi_status == SZOMB {
        return Ok(None);
    }
    Ok(Some(info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec))
}

impl ProcessRef {
    pub(crate) fn of(pid: u32) -> io::Result<Self> {
        Ok(Self {
            pid,
            start_time: start_time(pid)?.ok_or_else(|| io::Error::other(format!("process {pid} is gone")))?,
            boot: BootId::current()?,
        })
    }

    fn alive(&self) -> io::Result<bool> {
        Ok(self.boot == BootId::current()? && start_time(self.pid)? == Some(self.start_time))
    }
}

/// Proof that a process exited.
#[derive(Debug)]
pub struct Exited(());

#[derive(Debug)]
pub enum Opened {
    Running(Process),
    Exited(Exited),
}

/// A running process that this host verified by its [`ProcessRef`].
#[derive(Debug)]
pub struct Process {
    reference: ProcessRef,
    /// Set by the thread that reaps a child of this process.
    reaped: Option<Arc<AtomicBool>>,
}

impl Process {
    pub fn open(reference: &ProcessRef) -> io::Result<Opened> {
        Ok(if reference.alive()? {
            Opened::Running(Self { reference: reference.clone(), reaped: None })
        } else {
            Opened::Exited(Exited(()))
        })
    }

    /// Takes over a child: a thread reaps it, so it never lingers as a zombie, and its exit is seen at once.
    pub(crate) fn adopt(mut child: std::process::Child) -> io::Result<Self> {
        let reference = ProcessRef::of(child.id())?;
        let reaped = Arc::new(AtomicBool::new(false));
        let flag = reaped.clone();
        std::thread::Builder::new().name("cdsbx-vmm-reaper".into()).spawn(move || {
            let _ = child.wait();
            flag.store(true, Ordering::SeqCst);
        })?;
        Ok(Self { reference, reaped: Some(reaped) })
    }

    pub fn reference(&self) -> &ProcessRef {
        &self.reference
    }

    pub fn has_exited(&self) -> io::Result<bool> {
        if self.reaped.as_ref().is_some_and(|r| r.load(Ordering::SeqCst)) {
            return Ok(true);
        }
        Ok(!self.reference.alive()?)
    }

    pub fn wait(&self, deadline: Instant) -> io::Result<Option<Exited>> {
        loop {
            if self.has_exited()? {
                return Ok(Some(Exited(())));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(2).min(deadline.saturating_duration_since(Instant::now())));
        }
    }

    pub fn kill(&self) -> io::Result<()> {
        if self.has_exited()? {
            return Ok(());
        }
        if unsafe { libc::kill(self.reference.pid as libc::pid_t, libc::SIGKILL) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_this_process_and_not_a_reused_pid() {
        let me = ProcessRef::of(std::process::id()).unwrap();
        assert!(matches!(Process::open(&me).unwrap(), Opened::Running(_)));
        let other = ProcessRef { start_time: me.start_time + 1, ..me.clone() };
        assert!(matches!(Process::open(&other).unwrap(), Opened::Exited(_)));
        let json = serde_json::to_string(&me).unwrap();
        assert_eq!(serde_json::from_str::<ProcessRef>(&json).unwrap(), me);
    }

    #[test]
    fn sees_a_child_exit() {
        let child = std::process::Command::new("/bin/sleep").arg("0.05").spawn().unwrap();
        let process = Process::adopt(child).unwrap();
        assert!(process.wait(Instant::now() + Duration::from_secs(5)).unwrap().is_some());
        assert!(process.has_exited().unwrap());
    }
}
