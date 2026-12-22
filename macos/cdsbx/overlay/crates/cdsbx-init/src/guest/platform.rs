//! What differs between the hypervisors cdsbx-init runs under: the host link, the guest's disks, the clock, snapshot
//! capture and restore, and how the VM ends.
//!
//! On x86_64 the guest runs under NVX and OpenVMM on Windows ([`nvx`]); on aarch64 under Apple's
//! Virtualization.framework on macOS ([`vz`]), where `cdsbx-vmm` is the VMM. Both offer the same items.

#[cfg(not(target_arch = "aarch64"))]
mod nvx;
#[cfg(target_arch = "aarch64")]
mod vz;

#[cfg(not(target_arch = "aarch64"))]
pub(crate) use self::nvx::*;
#[cfg(target_arch = "aarch64")]
pub(crate) use self::vz::*;
