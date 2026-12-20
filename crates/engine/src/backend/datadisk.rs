//! The data disk: a VHDX of its own for the engine's images, containers, volumes, build cache and settings.
//!
//! The `container-desktop` distribution holds only the system and is replaced whole when the app brings a newer
//! one. What has to outlive that lives on `data.vhdx`: Container Desktop creates it (a dynamic disk, so it only
//! takes the space its data needs), attaches it to the WSL VM with `wsl --mount --vhd --bare` before every start
//! and formats it once. `cd-init --data-disk <label>` then mounts it by its label and binds `/var/lib/docker` and
//! `/etc/docker` to it. Attaching a VHD needs no administrator rights, unlike attaching a physical disk.

use super::{distro, DISTRO};
use anyhow::{anyhow, Result};
use std::path::Path;
use std::time::Duration;

/// The ext4 label that `cd-init` finds the disk by.
pub const LABEL: &str = "cd-engine-data";
/// The size the dynamic disk can grow to: WSL's own default for a distribution.
const MAX_SIZE: u64 = 1 << 40;
const ATTACH_TIMEOUT: Duration = Duration::from_secs(120);
const GUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// What `wsl --mount` says when the disk is attached already.
const ALREADY_ATTACHED: &str = "WSL_E_USER_VHD_ALREADY_ATTACHED";

/// Creates the disk file: a dynamic VHDX with 1 MiB blocks, so scattered writes grow it little.
#[cfg(windows)]
fn create(path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Storage::Vhd::{
        CreateVirtualDisk, CREATE_VIRTUAL_DISK_FLAG_NONE, CREATE_VIRTUAL_DISK_PARAMETERS, CREATE_VIRTUAL_DISK_PARAMETERS_0_1,
        CREATE_VIRTUAL_DISK_VERSION_2, VIRTUAL_DISK_ACCESS_NONE, VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let storage = VIRTUAL_STORAGE_TYPE { DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT };
    let mut params = CREATE_VIRTUAL_DISK_PARAMETERS { Version: CREATE_VIRTUAL_DISK_VERSION_2, ..Default::default() };
    params.Anonymous.Version2 = CREATE_VIRTUAL_DISK_PARAMETERS_0_1 {
        MaximumSize: MAX_SIZE,
        BlockSizeInBytes: 1 << 20,
        SectorSizeInBytes: 512,
        PhysicalSectorSizeInBytes: 4096,
        ..Default::default()
    };
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call, and the handle it returns is closed right after.
    let code = unsafe {
        CreateVirtualDisk(
            &storage,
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
    let (_, all) = guest(&["blkid"]).await?;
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
    let (_, parts) = guest(&["ls", &format!("/sys/block/{device}")]).await?;
    let partitioned = parts.split_whitespace().any(|p| p.starts_with(device.as_str()));
    let (_, probe) = guest(&["blkid", &dev]).await?;
    if tag(&probe, "LABEL").as_deref() == Some(LABEL) {
        return Ok(());
    }
    if partitioned || tag(&probe, "TYPE").is_some() {
        let what = tag(&probe, "TYPE").map(|t| format!("a {t} file system")).unwrap_or_else(|| "partitions".to_string());
        detach(path).await;
        return Err(anyhow!(
            "the data disk {} holds {what} that Container Desktop did not create, so it was left as it is. Move the file away, then start the backend to get a new, empty data disk.",
            path.display()
        ));
    }
    // Lazy initialisation and no discard: a new dynamic disk reads as zeros already, so writing them would only
    // make the file grow. -G 4096 (as WSL formats its own disks) keeps the group metadata in a few places instead of
    // one per 2 GiB, each of which would take a whole 1 MiB block of the VHDX.
    let (code, text) =
        guest(&["mkfs.ext4", "-q", "-L", LABEL, "-m", "0", "-G", "4096", "-E", "lazy_itable_init=1,lazy_journal_init=1,nodiscard", &dev]).await?;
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
}
