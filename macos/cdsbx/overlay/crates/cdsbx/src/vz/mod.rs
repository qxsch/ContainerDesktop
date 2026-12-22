//! The macOS host backend: VMs on Apple's Virtualization framework, run by `cdsbx-vmm` (see
//! `macos/cdsbx/vmm`), one process per VM like `openvmm.exe` on Windows.
//!
//! cdsbx writes the VM's description to `vm.json` in the VM's private run directory and starts `cdsbx-vmm` with that
//! directory. The VMM serves the guest agent's link on `guest.sock`, takes requests on `control.sock`, writes the guest
//! console to `console.log` and the VM's end to `outcome.json`. Its own messages go to `openvmm.log`, the name the
//! rest of cdsbx reads on every platform.
//!
//! These modules mirror the parts of NVX's host API that cdsbx uses, and take NVX's configuration types.

// These modules mirror the shape of NVX's API, so not every field is read on macOS.
#![allow(dead_code)]

pub(crate) mod credential;
pub(crate) mod interfaces;
pub(crate) mod owner;
pub(crate) mod process;
pub(crate) mod restore;
pub(crate) mod runtime;
pub(crate) mod secret;
pub(crate) mod snapshot;
pub(crate) mod vm;
