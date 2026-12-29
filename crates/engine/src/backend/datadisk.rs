//! The data disk: a VHDX of its own for the engine's images, containers, volumes, build cache and settings.
//!
//! The `container-desktop` distribution holds only the system and is replaced whole when the app brings a newer
//! one. What has to outlive that lives on `data.vhdx`: Container Desktop creates it (a dynamic disk with a limit of
//! [`INITIAL_SIZE`], so it only takes the space its data needs), attaches it to the WSL VM with
//! `wsl --mount --vhd --bare` before every start and formats it once. `cd-init --data-disk <label>` then mounts it by
//! its label, grows its file system when its limit was raised ([`grow`]) and binds `/var/lib/docker` and
//! `/etc/docker` to it. Attaching a VHD needs no administrator rights, unlike attaching a physical disk.

use super::{distro, DISTRO};
use anyhow::{anyhow, Result};
use std::path::Path;
use std::time::Duration;

/// The label that `cd-init` finds both Btrfs and older ext4 disks by.
pub const LABEL: &str = "cd-engine-data";
/// The limit of a new disk: the size it can grow to. The disk is dynamic, so its file takes only the space its data
/// needs; 32 GiB holds the images of a typical project with room for builds, yet takes little of a small laptop
/// drive. The limit can be raised at any time ([`grow`]), never lowered.
pub const INITIAL_SIZE: u64 = 32 << 30;
/// The largest limit a VHDX can have.
pub const MAX_SIZE: u64 = 64 << 40;
const ATTACH_TIMEOUT: Duration = Duration::from_secs(120);
const GUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// What `wsl --mount` says when the disk is attached already.
const ALREADY_ATTACHED: &str = "WSL_E_USER_VHD_ALREADY_ATTACHED";

#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// The storage type of a VHDX, made fresh for every call: the API takes it through a mutable pointer and writes to
/// it, so it must not live in read-only memory (a `const` would).
#[cfg(windows)]
fn vhdx_type() -> windows_sys::Win32::Storage::Vhd::VIRTUAL_STORAGE_TYPE {
    windows_sys::Win32::Storage::Vhd::VIRTUAL_STORAGE_TYPE {
        DeviceId: windows_sys::Win32::Storage::Vhd::VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: windows_sys::Win32::Storage::Vhd::VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    }
}

/// An open virtual disk, closed when dropped.
#[cfg(windows)]
struct Vhd(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Vhd {
    fn open(path: &Path, access: windows_sys::Win32::Storage::Vhd::VIRTUAL_DISK_ACCESS_MASK) -> std::io::Result<Vhd> {
        use windows_sys::Win32::Storage::Vhd::{OpenVirtualDisk, OPEN_VIRTUAL_DISK_FLAG_NONE};
        let path = wide(path);
        let mut storage = vhdx_type();
        let mut handle = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call (`storage` is writable); the handle it returns is closed by Drop.
        let code = unsafe { OpenVirtualDisk(&mut storage, path.as_ptr(), access, OPEN_VIRTUAL_DISK_FLAG_NONE, std::ptr::null(), &mut handle) };
        if code != 0 {
            return Err(std::io::Error::from_raw_os_error(code as i32));
        }
        Ok(Vhd(handle))
    }
}

#[cfg(windows)]
impl Drop for Vhd {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenVirtualDisk and is closed once.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

/// Creates the disk file: a dynamic VHDX with 1 MiB blocks, so scattered writes grow it little.
#[cfg(windows)]
fn create(path: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Storage::Vhd::{
        CreateVirtualDisk, CREATE_VIRTUAL_DISK_FLAG_NONE, CREATE_VIRTUAL_DISK_PARAMETERS, CREATE_VIRTUAL_DISK_PARAMETERS_0_1,
        CREATE_VIRTUAL_DISK_VERSION_2, VIRTUAL_DISK_ACCESS_NONE,
    };

    let wide = wide(path);
    let mut params = CREATE_VIRTUAL_DISK_PARAMETERS { Version: CREATE_VIRTUAL_DISK_VERSION_2, ..Default::default() };
    params.Anonymous.Version2 = CREATE_VIRTUAL_DISK_PARAMETERS_0_1 {
        MaximumSize: INITIAL_SIZE,
        BlockSizeInBytes: 1 << 20,
        SectorSizeInBytes: 512,
        PhysicalSectorSizeInBytes: 4096,
        ..Default::default()
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut storage = vhdx_type();
    // SAFETY: every pointer is valid for the call (`storage` is writable), and the handle it returns is closed right
    // after.
    let code = unsafe {
        CreateVirtualDisk(
            &mut storage,
            wide.as_ptr(),
            VIRTUAL_DISK_ACCESS_NONE,
            std::ptr::null_mut(),
            CREATE_VIRTUAL_DISK_FLAG_NONE,
            0,
            &params,
            std::ptr::null(),
            &mut handle,
        )
    };
    if code != 0 {
        return Err(std::io::Error::from_raw_os_error(code as i32));
    }
    unsafe { CloseHandle(handle) };
    Ok(())
}

#[cfg(not(windows))]
fn create(_path: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "the data disk is a Windows VHDX"))
}

/// The disk's limit: the virtual size it can grow to. Readable while the disk is not attached to WSL.
#[cfg(windows)]
pub fn virtual_size(path: &Path) -> std::io::Result<u64> {
    use windows_sys::Win32::Storage::Vhd::{GetVirtualDiskInformation, GET_VIRTUAL_DISK_INFO, GET_VIRTUAL_DISK_INFO_SIZE, VIRTUAL_DISK_ACCESS_GET_INFO};
    let disk = Vhd::open(path, VIRTUAL_DISK_ACCESS_GET_INFO)?;
    let mut info = GET_VIRTUAL_DISK_INFO { Version: GET_VIRTUAL_DISK_INFO_SIZE, ..Default::default() };
    let mut size = std::mem::size_of::<GET_VIRTUAL_DISK_INFO>() as u32;
    // SAFETY: `info` is as large as `size` says.
    let code = unsafe { GetVirtualDiskInformation(disk.0, &mut size, &mut info, std::ptr::null_mut()) };
    if code != 0 {
        return Err(std::io::Error::from_raw_os_error(code as i32));
    }
    // SAFETY: GET_VIRTUAL_DISK_INFO_SIZE fills the Size member.
    Ok(unsafe { info.Anonymous.Size.VirtualSize })
}

#[cfg(not(windows))]
pub fn virtual_size(_path: &Path) -> std::io::Result<u64> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "the data disk is a Windows VHDX"))
}

/// Raises the disk's limit to `new_size` bytes. The disk must not be attached; its file system grows into the new
/// space when `cd-init` mounts it next.
#[cfg(windows)]
fn resize(path: &Path, new_size: u64) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::Vhd::{
        ResizeVirtualDisk, RESIZE_VIRTUAL_DISK_FLAG_NONE, RESIZE_VIRTUAL_DISK_PARAMETERS, RESIZE_VIRTUAL_DISK_VERSION_1, VIRTUAL_DISK_ACCESS_GET_INFO,
        VIRTUAL_DISK_ACCESS_METAOPS,
    };
    let disk = Vhd::open(path, VIRTUAL_DISK_ACCESS_GET_INFO | VIRTUAL_DISK_ACCESS_METAOPS)?;
    let mut params = RESIZE_VIRTUAL_DISK_PARAMETERS { Version: RESIZE_VIRTUAL_DISK_VERSION_1, ..Default::default() };
    params.Anonymous.Version1.NewSize = new_size;
    // SAFETY: `params` is valid for the call, which runs synchronously without an OVERLAPPED.
    let code = unsafe { ResizeVirtualDisk(disk.0, RESIZE_VIRTUAL_DISK_FLAG_NONE, &params, std::ptr::null()) };
    if code != 0 {
        return Err(std::io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

#[cfg(not(windows))]
fn resize(_path: &Path, _new_size: u64) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "the data disk is a Windows VHDX"))
}

/// Free and total bytes of the Windows drive that holds `path`.
#[cfg(windows)]
pub fn drive_space(path: &Path) -> Option<(u64, u64)> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let dir = if path.is_dir() { path } else { path.parent()? };
    let dir = wide(dir);
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: the out pointers are valid; the third one may be null.
    let ok = unsafe { GetDiskFreeSpaceExW(dir.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) };
    (ok != 0).then_some((free, total))
}

/// Free and total bytes of the volume that holds `path`.
#[cfg(unix)]
pub fn drive_space(path: &Path) -> Option<(u64, u64)> {
    use std::ffi::CString;
    let dir = if path.is_dir() { path } else { path.parent()? };
    let dir = CString::new(dir.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: a valid NUL-terminated path and a zeroed out-structure that statvfs fills in.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(dir.as_ptr(), &mut stats) } != 0 {
        return None;
    }
    let block = stats.f_frsize as u64;
    Some((stats.f_bavail as u64 * block, stats.f_blocks as u64 * block))
}

#[cfg(not(any(windows, unix)))]
pub fn drive_space(_path: &Path) -> Option<(u64, u64)> {
    None
}

/// Why `new_size` cannot be the disk's new limit, if it cannot.
fn check_new_limit(current: u64, new_size: u64, drive_total: Option<u64>) -> Option<String> {
    use cd_models::gib;
    if new_size <= current {
        return Some(format!("The limit can only be raised: the data disk's limit is {} already.", gib(current)));
    }
    if new_size > MAX_SIZE {
        return Some(format!("A VHDX cannot grow beyond {}.", gib(MAX_SIZE)));
    }
    match drive_total {
        Some(total) if new_size > total => Some(format!("{} is more than the whole Windows drive holds ({}).", gib(new_size), gib(total))),
        _ => None,
    }
}

/// Raises the disk's limit to `new_size` bytes (rounded up to whole MiB); it is never lowered. The disk must not be
/// attached to WSL.
pub fn grow(path: &Path, new_size: u64) -> Result<()> {
    let new_size = new_size.div_ceil(1 << 20) << 20;
    let current = virtual_size(path).map_err(|e| anyhow!("could not read the data disk {}: {e}", path.display()))?;
    if let Some(reason) = check_new_limit(current, new_size, drive_space(path).map(|(_, total)| total)) {
        return Err(anyhow!(reason));
    }
    resize(path, new_size).map_err(|e| {
        let hint = if e.raw_os_error() == Some(32) { " It is still in use: stop every program that has it open, then try again." } else { "" };
        anyhow!("could not raise the limit of the data disk {}: {e}.{hint}", path.display())
    })
}

/// The data disk's file system as the guest sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// The size of the disk device, which is the disk's limit.
    pub device: u64,
    pub used: u64,
    pub available: u64,
}

/// Reads what [`usage`]'s script prints: `device <sectors>` and a `df -P -k` line.
fn parse_usage(text: &str) -> Option<Usage> {
    let mut device = None;
    let mut df = None;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["device", sectors] => device = sectors.parse::<u64>().ok().map(|s| s * 512),
            [_, _, used, available, _, mount] if *mount == "/data" => {
                df = Some((used.parse::<u64>().ok()? * 1024, available.parse::<u64>().ok()? * 1024));
            }
            _ => {}
        }
    }
    let (used, available) = df?;
    Some(Usage { device: device?, used, available })
}

/// How full the data disk is. The engine has to run: the disk is mounted on `/data` then.
pub async fn usage() -> Result<Usage> {
    let script = format!(
        "mountpoint -q /data || exit 3; dev=$(blkid -c /dev/null -t LABEL={LABEL} -o device | head -n 1); \
         [ -n \"$dev\" ] || exit 4; echo \"device $(cat /sys/class/block/${{dev#/dev/}}/size)\"; df -P -k /data | tail -n 1"
    );
    let (code, text) = guest(&["sh", "-c", &script]).await?;
    if code != 0 {
        return Err(anyhow!("could not read how full the data disk is (exit code {code}): {text}"));
    }
    parse_usage(&text).ok_or_else(|| anyhow!("could not read how full the data disk is: {text}"))
}

/// The lines of a `wsl.exe` error worth showing: its message and error code, not the link to WSL's issues.
fn wsl_message(text: &str) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("If this error was unexpected")).collect();
    if lines.iter().any(|l| l.contains("Invalid command line option")) {
        return "this version of WSL cannot attach disks. Update it with: wsl --update".to_string();
    }
    lines.join(" ")
}

async fn attach(path: &Path) -> Result<()> {
    let path_text = path.to_string_lossy();
    let (code, text) = distro::run(&["--mount", "--vhd", &path_text, "--bare"], ATTACH_TIMEOUT).await?;
    if code == 0 || text.contains(ALREADY_ATTACHED) {
        Ok(())
    } else {
        Err(anyhow!("could not attach the data disk {}: {}", path.display(), wsl_message(&text)))
    }
}

/// Detaches the disk from the WSL VM, so the file can be copied or moved. Nothing happens when it is not attached.
pub async fn detach(path: &Path) {
    let _ = distro::run(&["--unmount", &path.to_string_lossy()], GUEST_TIMEOUT).await;
}

/// The SCSI disks the WSL VM sees (`sda`, `sdb`, ...).
fn disks(ls_output: &str) -> Vec<String> {
    ls_output.split_whitespace().filter(|n| n.starts_with("sd")).map(str::to_string).collect()
}

/// The one disk in `after` that was not in `before`.
fn added_disk(before: &[String], after: &[String]) -> Option<String> {
    let mut added = after.iter().filter(|d| !before.contains(d));
    match (added.next(), added.next()) {
        (Some(disk), None) => Some(disk.clone()),
        _ => None,
    }
}

/// The devices that `blkid` reports with this label.
fn labelled(blkid_output: &str, label: &str) -> Vec<String> {
    let wanted = format!("LABEL=\"{label}\"");
    blkid_output
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(_, tags)| tags.split_whitespace().any(|t| t == wanted))
        .map(|(device, _)| device.trim().to_string())
        .collect()
}

/// A tag of one `blkid` line, `TYPE` for example.
fn tag(blkid_output: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=\"");
    blkid_output.split_whitespace().find_map(|t| t.strip_prefix(&prefix).map(|v| v.trim_end_matches('"').to_string()))
}

async fn guest(args: &[&str]) -> Result<(i32, String)> {
    distro::exec(DISTRO, args, GUEST_TIMEOUT).await
}

async fn guest_disks() -> Result<Vec<String>> {
    let (code, text) = guest(&["ls", "/sys/block"]).await?;
    if code != 0 {
        return Err(anyhow!("could not list the disks of the WSL VM: {text}"));
    }
    Ok(disks(&text))
}

/// Creates the disk on the first start, attaches it to the WSL VM and formats it if it is new. The distribution
/// has to be registered: the disks are looked at from inside it.
pub async fn prepare(path: &Path) -> Result<()> {
    if !path.exists() {
        let dir = path.parent().ok_or_else(|| anyhow!("{} has no folder", path.display()))?;
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("could not create {}: {e}", dir.display()))?;
        // Created under another name first, so that a failed attempt never leaves a broken data.vhdx behind.
        let new = path.with_extension("new.vhdx");
        let _ = std::fs::remove_file(&new);
        create(&new).map_err(|e| anyhow!("could not create the data disk {}: {e}", path.display()))?;
        std::fs::rename(&new, path).map_err(|e| anyhow!("could not create the data disk {}: {e}", path.display()))?;
    }
    attach(path).await?;
    let (code, all) = guest(&["blkid", "-c", "/dev/null"]).await?;
    if code != 0 && code != 2 {
        return Err(anyhow!("could not identify the disks attached to WSL: {all}"));
    }
    match labelled(&all, LABEL).len() {
        1 => return Ok(()),
        0 => {}
        n => {
            return Err(anyhow!(
                "{n} disks attached to WSL carry the label {LABEL}, so the data disk is ambiguous. Detach the others (wsl --unmount <file>), then start the backend."
            ))
        }
    }

    // No disk carries the label yet, so this one is new (or not formatted yet). Attaching it again shows which
    // device it is.
    detach(path).await;
    let before = guest_disks().await?;
    attach(path).await?;
    let mut device = None;
    for _ in 0..20 {
        device = added_disk(&before, &guest_disks().await?);
        if device.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let device = device.ok_or_else(|| anyhow!("the data disk {} was attached, but WSL does not show it", path.display()))?;
    let dev = format!("/dev/{device}");

    // Only an empty disk is formatted: one with partitions or any file system is left alone.
    let (code, parts) = guest(&["ls", &format!("/sys/block/{device}")]).await?;
    if code != 0 {
        return Err(anyhow!("could not check the partitions on {dev}: {parts}"));
    }
    let partitioned = parts.split_whitespace().any(|p| p.starts_with(device.as_str()));
    let (code, probe) = guest(&["blkid", "-p", &dev]).await?;
    if code == 0 && !partitioned && tag(&probe, "LABEL").as_deref() == Some(LABEL) {
        return Ok(());
    }
    if code != 0 && (code != 2 || !probe.trim().is_empty()) {
        return Err(anyhow!("could not safely identify {dev} (blkid exit code {code}): {probe}"));
    }
    if partitioned || code == 0 {
        let what = tag(&probe, "TYPE").map(|t| format!("a {t} file system")).unwrap_or_else(|| "a disk signature or partitions".to_string());
        detach(path).await;
        return Err(anyhow!(
            "the data disk {} holds {what} that Container Desktop did not create, so it was left as it is. Move the file away, then start the backend to get a new, empty data disk.",
            path.display()
        ));
    }
    let (code, text) = guest(&["sh", "-c", "grep -qw btrfs /proc/filesystems || modprobe btrfs"]).await?;
    if code != 0 {
        return Err(anyhow!("WSL needs Btrfs support for a new data disk. Update it with wsl --update. {text}"));
    }
    // No full-device discard on a fresh sparse VHDX. Older WSL kernels lack the block group tree.
    let (code, text) = guest(&["mkfs.btrfs", "-q", "-K", "-O", "^block-group-tree", "-L", LABEL, &dev]).await?;
    if code != 0 {
        return Err(anyhow!("could not format the data disk ({dev}): {text}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_disk_that_attaching_added() {
        let before = disks("loop0\nsda\nsdb\nsdc\nsdd\n");
        assert_eq!(before, ["sda", "sdb", "sdc", "sdd"]);
        assert_eq!(added_disk(&before, &disks("sda sdb sdc sdd sde")).as_deref(), Some("sde"));
        assert_eq!(added_disk(&before, &before), None);
        assert_eq!(added_disk(&before, &disks("sda sdb sdc sdd sde sdf")), None);
    }

    #[test]
    fn reads_what_blkid_prints() {
        let out = "/dev/sdd: UUID=\"5f1c\" TYPE=\"ext4\"\n/dev/sde: LABEL=\"cd-engine-data\" UUID=\"9a2b\" TYPE=\"ext4\"\n/dev/sdc: UUID=\"77aa\" TYPE=\"swap\"";
        assert_eq!(labelled(out, LABEL), ["/dev/sde"]);
        assert!(labelled(out, "other").is_empty());
        assert_eq!(labelled("/dev/sdf: LABEL=\"cd-engine-data-old\" TYPE=\"ext4\"", LABEL), Vec::<String>::new());
        assert_eq!(tag("/dev/sde: LABEL=\"cd-engine-data\" TYPE=\"ext4\"", "TYPE").as_deref(), Some("ext4"));
        assert_eq!(tag("", "TYPE"), None);
    }

    #[test]
    fn keeps_wsl_errors_short() {
        let text = "Failed to attach disk 'x' to WSL2: Error: 0x80070005\r\nError code: Wsl/Service/AttachDisk/E_ACCESSDENIED\r\nIf this error was unexpected, please consider searching for existing issues";
        assert_eq!(wsl_message(text), "Failed to attach disk 'x' to WSL2: Error: 0x80070005 Error code: Wsl/Service/AttachDisk/E_ACCESSDENIED");
        assert!(wsl_message("Invalid command line option: --mount").contains("wsl --update"));
    }

    #[test]
    fn reads_how_full_the_disk_is() {
        let out = "device 134217728\n/dev/sde              65739308  12058624  53664300  18% /data\n";
        assert_eq!(parse_usage(out), Some(Usage { device: 64 << 30, used: 12058624 * 1024, available: 53664300 * 1024 }));
        // df of another mount point, or no device line: unknown.
        assert_eq!(parse_usage("device 134217728\n/dev/sdd 8000000 300000 7700000 4% /"), None);
        assert_eq!(parse_usage("/dev/sde 65739308 12058624 53664300 18% /data"), None);
    }

    #[test]
    fn raises_the_limit_only() {
        const GIB: u64 = 1 << 30;
        assert_eq!(check_new_limit(64 * GIB, 128 * GIB, Some(500 * GIB)), None);
        assert_eq!(check_new_limit(64 * GIB, 128 * GIB, None), None);
        assert!(check_new_limit(64 * GIB, 64 * GIB, None).unwrap().contains("only be raised"));
        assert!(check_new_limit(64 * GIB, 32 * GIB, None).unwrap().contains("64 GiB already"));
        assert!(check_new_limit(64 * GIB, 600 * GIB, Some(500 * GIB)).unwrap().contains("whole Windows drive"));
        assert!(check_new_limit(64 * GIB, MAX_SIZE + GIB, None).is_some());
    }
}
