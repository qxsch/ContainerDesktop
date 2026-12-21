use super::Endpoint;
use anyhow::{ensure, Result};
use nvx::host::process::{BootId, Opened, Process, ProcessRef};
use std::{
    fs::File,
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, FILETIME,
        INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS},
    System::{
        Pipes::*,
        Threading::{GetCurrentProcess, GetProcessTimes},
    },
};

pub type Stream = File;

pub fn identity() -> Result<ProcessRef> {
    let mut start = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut start,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(ProcessRef {
        pid: std::process::id(),
        start_time: (u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime),
        boot: BootId::current()?,
    })
}

fn name(id: [u8; 16]) -> String {
    format!(r"\\.\pipe\cdsbx-{:032x}", u128::from_le_bytes(id))
}

pub struct Listener {
    name: Vec<u16>,
    next: File,
}

impl Listener {
    pub fn bind(endpoint: &Endpoint) -> Result<Self> {
        let name: Vec<_> = name(endpoint.id).encode_utf16().chain([0]).collect();
        let next = Self::instance(&name, FILE_FLAG_FIRST_PIPE_INSTANCE)?;
        Ok(Self { name, next })
    }

    fn instance(name: &[u16], flags: u32) -> io::Result<File> {
        // Byte mode, non-inheritable, local only. Never block the VM pump on a client.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | flags,
                PIPE_REJECT_REMOTE_CLIENTS | PIPE_NOWAIT,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    pub fn accept(&mut self) -> Result<Option<Stream>> {
        if unsafe { ConnectNamedPipe(self.next.as_raw_handle(), null_mut()) } == 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error().map(|n| n as u32) {
                Some(ERROR_PIPE_LISTENING) => return Ok(None),
                Some(ERROR_NO_DATA) => {
                    self.next = Self::instance(&self.name, 0)?;
                    return Ok(None);
                }
                Some(ERROR_PIPE_CONNECTED) => {}
                _ => return Err(error.into()),
            }
        } else {
            // Initial nonblocking ConnectNamedPipe put the instance into listening mode.
            return Ok(None);
        }
        let next = Self::instance(&self.name, 0)?;
        Ok(Some(std::mem::replace(&mut self.next, next)))
    }
}

pub fn connect(endpoint: &Endpoint) -> Result<Stream> {
    let path = name(endpoint.id);
    let deadline = Instant::now() + Duration::from_secs(3);
    let stream = loop {
        match File::options()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_ANONYMOUS)
            .open(&path)
        {
            Ok(stream) => break stream,
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    };
    let handle = stream.as_raw_handle();
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) } == 0
        || unsafe { SetNamedPipeHandleState(handle, &PIPE_NOWAIT, null(), null()) } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        pid == endpoint.owner.pid && matches!(Process::open(&endpoint.owner)?, Opened::Running(_)),
        "supervisor process changed"
    );
    Ok(stream)
}

pub fn readable(stream: &Stream) -> io::Result<bool> {
    let mut bytes = 0;
    if unsafe {
        PeekNamedPipe(
            stream.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut bytes,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(bytes != 0)
}
