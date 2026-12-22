//! The host side of the microVMs: NVX and OpenVMM on Windows, `cdsbx-vmm` on Apple's Virtualization framework on
//! macOS ([`crate::vz`]). Both offer the same `process`, `restore`, `runtime`, `snapshot` and `vm` items, which take
//! NVX's configuration types.

#[cfg(not(target_os = "macos"))]
pub(crate) use nvx::host::{process, restore, runtime, snapshot, vm};

#[cfg(target_os = "macos")]
pub(crate) use crate::vz::{process, restore, runtime, snapshot, vm};
