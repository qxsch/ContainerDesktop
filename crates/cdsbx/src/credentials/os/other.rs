//! No credential store on this platform. The macOS build does not use this file: it has the login Keychain.
use anyhow::{bail, Result};
use zeroize::Zeroizing;

const NONE: &str = "a credential store needs Windows Credential Manager";

pub(super) fn read(_: &str) -> Result<Option<Zeroizing<String>>> {
    bail!(NONE)
}

pub(super) fn exists(_: &str) -> Result<bool> {
    bail!(NONE)
}

pub(super) fn write(_: &str, _: &str) -> Result<()> {
    bail!(NONE)
}

pub(super) fn delete(_: &str) -> Result<bool> {
    bail!(NONE)
}
