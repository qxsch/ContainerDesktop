//! Embedded only in the full MSI. Windows Installer runs this as a deferred feature action
//! and, when the WSL service is absent, as the owner of the multi-package transaction.
//! Both steps are optional: when one fails, setup still installs the app, which offers to
//! install WSL itself (see docs/cdsbx.md for Windows Hypervisor Platform).
#![windows_subsystem = "windows"]

#[cfg(not(windows))]
fn main() {
    panic!("The WSL installer requires Windows");
}

#[cfg(windows)]
fn main() {
    if let Err(error) = setup::run() {
        setup::log(&error);
        std::process::exit(1603);
    }
}

#[cfg(windows)]
mod setup {
    use anyhow::{bail, ensure, Context, Result};
    use sha2::{Digest, Sha256};
    use std::fs::File;
    use std::io;
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, process::CommandExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;
    use windows_sys::core::w;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS_REBOOT_REQUIRED};
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::*;
    use windows_sys::Win32::System::{
        DataExchange::GlobalAddAtomW, SystemInformation::GetSystemDirectoryW,
    };

    fn platform_status(script: &str) -> Result<bool> {
        let mut system = [0; 260];
        let len = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
        ensure!(len > 0 && len < system.len(), "Cannot locate System32");
        let shell = PathBuf::from(String::from_utf16(&system[..len])?)
            .join(r"WindowsPowerShell\v1.0\powershell.exe");
        let output = Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(0x0800_0000)
            .output()?;
        match output.status.code() {
            Some(0) => Ok(false),
            Some(3010) => Ok(true),
            _ => bail!(
                "Windows feature setup: {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ),
        }
    }

    fn wsl_package(arch: &str) -> Result<(String, String)> {
        let pins: serde_json::Value =
            serde_json::from_str(include_str!("../../backend/versions.json"))?;
        let version = pins["wsl"]["version"]
            .as_str()
            .context("Missing WSL version")?;
        let hash = pins["wsl"][format!("{arch}MsiSha256")]
            .as_str()
            .context("Missing WSL checksum")?;
        let url = format!(
            "https://github.com/microsoft/WSL/releases/download/{version}/wsl.{version}.0.{arch}.msi"
        );
        Ok((url, hash.to_string()))
    }

    fn install_wsl() -> Result<()> {
        let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
        let (url, hash) = wsl_package(arch)?;
        let mut package = tempfile::Builder::new().suffix(".msi").tempfile()?;
        reqwest::blocking::Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(900))
            .build()?
            .get(url)
            .send()?
            .error_for_status()?
            .copy_to(&mut package)?;
        let path = package.into_temp_path();
        install_verified(&path, &hash)
    }

    fn install_verified(package: &Path, expected: &str) -> Result<()> {
        // Keep the verified file open without write/delete sharing until MSI has consumed it.
        let mut file = File::options().read(true).share_mode(1).open(package)?;
        let mut digest = Sha256::new();
        io::copy(&mut file, &mut digest)?;
        ensure!(
            format!("{:x}", digest.finalize()) == expected,
            "WSL MSI checksum mismatch"
        );
        let path: Vec<_> = package.as_os_str().encode_wide().chain([0]).collect();
        let code = unsafe {
            // MsiJoinTransaction inherits the parent UI level. Allow an elevation prompt
            // for interactive installs only, never a second wizard or an unattended prompt.
            let window = std::ptr::null_mut();
            let level = MsiSetInternalUI(INSTALLUILEVEL_NOCHANGE, window);
            let prompt = if level & 0xf >= INSTALLUILEVEL_BASIC {
                INSTALLUILEVEL_UACONLY
            } else {
                0
            };
            MsiSetInternalUI(INSTALLUILEVEL_NONE | prompt, window);
            MsiInstallProductW(path.as_ptr(), w!("REBOOT=ReallySuppress"))
        };
        ensure!(
            matches!(code, 0 | ERROR_SUCCESS_REBOOT_REQUIRED),
            "WSL MSI failed: {code}"
        );
        Ok(())
    }

    /// Records why an optional step was skipped. A chainer has no MSI session handle for
    /// MsiProcessMessage, so this goes to a cd-wsl-*.log file in the temp folder.
    pub fn log(error: &anyhow::Error) {
        use std::io::Write;
        if let Ok(mut file) = tempfile::Builder::new()
            .prefix("cd-wsl-")
            .suffix(".log")
            .tempfile()
        {
            let _ = writeln!(file, "{error:#}");
            let _ = file.keep();
        }
    }

    pub fn run() -> Result<()> {
        let arg = std::env::args()
            .nth(1)
            .context("Missing installer argument")?;
        if arg == "enable" {
            match platform_status(include_str!("enable-features.ps1")) {
                Ok(true) => {
                    // WiX 3's WcaDeferredActionRequiresReboot protocol. Only an immediate action
                    // can set MSI's reboot mode; returning 3010 from a deferred EXE fails setup.
                    let atom = unsafe { GlobalAddAtomW(w!("WcaDeferredActionRequiresReboot")) };
                    ensure!(atom != 0, "Cannot signal a pending restart");
                }
                Ok(false) => {}
                Err(error) => log(&error.context("Windows features were left unchanged")),
            }
            return Ok(());
        }
        // Starting wsl --install or a second msiexec from a custom action would hit error 1618.
        let mut event = std::ptr::null_mut();
        let joined = unsafe { MsiJoinTransaction(arg.parse()?, 0, &mut event) };
        ensure!(joined == 0, "Cannot join MSI transaction: {joined}");
        // A failed WSL package has already rolled itself back; commit the app regardless.
        if let Err(error) = install_wsl() {
            log(&error.context("WSL was not installed"));
        }
        let ended = unsafe { MsiEndTransaction(MSITRANSACTIONSTATE_COMMIT) };
        unsafe { CloseHandle(event) };
        ensure!(ended == 0, "Cannot commit MSI transaction: {ended}");
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn provision(vmp: &str, whp: &str, enable: &str) -> Result<bool> {
            provision_for("AMD64", vmp, whp, enable)
        }

        fn provision_for(arch: &str, vmp: &str, whp: &str, enable: &str) -> Result<bool> {
            let script = format!(
                r#"
                $env:PROCESSOR_ARCHITECTURE = '{arch}'
                $states = @{{ VirtualMachinePlatform = '{vmp}'; HypervisorPlatform = '{whp}' }}
                function Get-WindowsOptionalFeature([switch]$Online, $FeatureName) {{ @{{ State = $states[$FeatureName] }} }}
                function Enable-WindowsOptionalFeature([switch]$Online, [string[]]$FeatureName, [switch]$All, [switch]$NoRestart) {{
                    if (!$Online -or !$All -or !$NoRestart) {{ throw 'Wrong options' }}
                    foreach ($name in $FeatureName) {{
                        if ($states[$name] -ne 'Disabled') {{ throw "Unexpected feature: $name" }}
                        $states[$name] = 'Enabled'
                    }}
                    {enable}
                }}
                {}
                "#,
                include_str!("enable-features.ps1")
            );
            platform_status(&script)
        }

        #[test]
        fn arm64_provisions_only_wsl_and_uses_a_distinct_pinned_installer() {
            let (url, hash) = wsl_package("arm64").unwrap();
            assert!(url.ends_with(".arm64.msi"));
            assert_eq!(hash.len(), 64);
            assert_ne!(hash, wsl_package("x64").unwrap().1);
            assert!(!provision_for("ARM64", "Enabled", "Disabled", "throw 'No WHP'").unwrap());
            assert!(provision_for("ARM64", "Disabled", "DisablePending", "@{ RestartNeeded = $true }").unwrap());
        }

        #[test]
        fn leaves_enabled_and_pending_features_alone() {
            assert!(!provision("Enabled", "Enabled", "throw 'Already enabled'").unwrap());
            assert!(provision("EnablePending", "Enabled", "throw 'Already pending'").unwrap());
            assert!(provision("Enabled", "EnablePending", "throw 'Already pending'").unwrap());
        }

        #[test]
        fn enables_without_restarting_and_checks_the_result() {
            assert!(provision("Enabled", "Disabled", "@{ RestartNeeded = $true }").unwrap());
            assert!(!provision("Disabled", "Enabled", "@{ RestartNeeded = $false }").unwrap());
            assert!(provision(
                "Disabled",
                "Disabled",
                "$states.HypervisorPlatform = 'EnablePending'"
            )
            .unwrap());
            assert!(provision(
                "Disabled",
                "Disabled",
                "$states.HypervisorPlatform = 'Disabled'"
            )
            .is_err());
            assert!(provision("EnablePending", "Disabled", "throw 'Denied'").is_err());
        }

        #[test]
        fn rejects_an_unverified_package_before_installation() {
            let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
            let error = install_verified(&path, "wrong").unwrap_err();
            assert!(error.to_string().contains("checksum mismatch"));
        }
    }
}
