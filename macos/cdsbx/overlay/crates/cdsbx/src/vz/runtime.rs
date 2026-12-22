//! The runtime: NVX's types, with a probe for Apple's Virtualization framework.

use anyhow::{ensure, Result};
pub use nvx::host::runtime::{ArtifactIdentity, CompatibilityIdentity, Hypervisor, Runtime, RuntimeIdentity};

/// Checks that this Mac can run the VMs: Apple silicon with the hypervisor available. The argument names the Windows
/// hypervisor that NVX probes; macOS has one.
pub fn probe_hypervisor(_: Hypervisor) -> Result<()> {
    ensure!(cfg!(target_arch = "aarch64"), "cdsbx on macOS needs Apple silicon");
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    let name = c"kern.hv_support";
    let ok = unsafe { libc::sysctlbyname(name.as_ptr(), (&raw mut value).cast(), &mut size, std::ptr::null_mut(), 0) } == 0;
    ensure!(ok && value == 1, "this Mac does not offer the hypervisor (kern.hv_support)");
    Ok(())
}
