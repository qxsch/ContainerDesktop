//! The operating system's credential store. One secret per credential name, under the target `cdsbx:NAME`.
//!
//! Windows keeps them in Credential Manager (`os/windows.rs`). The macOS build uses the login Keychain instead of
//! `os/other.rs`. The store is only ever asked about one name: nothing here lists what else is in it.
#[cfg(not(windows))]
mod other;
#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
use other as imp;
#[cfg(windows)]
use windows as imp;

use anyhow::Result;
use zeroize::Zeroizing;

/// The longest secret the store takes, in characters. Windows keeps 2560 bytes per credential, two per character.
pub const MAX_SECRET: usize = 1280;

/// The store target of a credential's secret.
pub fn target(name: &str) -> String {
    format!("cdsbx:{name}")
}

/// The secret stored under `target`, or `None` when there is none.
pub fn read(target: &str) -> Result<Option<Zeroizing<String>>> {
    imp::read(target)
}

/// Whether a secret is stored under `target`. Does not return it.
pub fn exists(target: &str) -> Result<bool> {
    imp::exists(target)
}

/// Store a secret, replacing what is there.
pub fn write(target: &str, secret: &str) -> Result<()> {
    imp::write(target, secret)
}

/// Remove a secret. `false` when there was none.
pub fn delete(target: &str) -> Result<bool> {
    imp::delete(target)
}
