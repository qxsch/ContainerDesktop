#[cfg(target_os = "linux")]
mod guest;

#[cfg(target_os = "linux")]
fn main() {
    let status = match guest::run() {
        Ok(()) => "0",
        Err(error) => {
            eprintln!("cdsbx-init: {error:#}");
            "125"
        }
    };
    unsafe { libc::sync() };
    std::process::Command::new("/sbin/nvx-exit")
        .arg(status)
        .status()
        .expect("nvx-exit");
}

#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("cdsbx-init runs only as PID 1 in a Linux microVM");
}
