//! Scoped credentials from the login Keychain: the macOS counterpart of Windows Credential Manager.
//!
//! The credential named `cdsbx:copilot` is the generic password whose service is `cdsbx:copilot`:
//!
//! ```sh
//! security add-generic-password -U -s cdsbx:copilot -a cdsbx -w
//! ```
//!
//! It is read through Apple's `security` tool, which the item created this way already trusts, so no
//! Keychain prompt appears and rebuilding cdsbx does not invalidate the grant.

use std::{
    io::Read,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, ensure};
use zeroize::Zeroizing;

pub(crate) fn credential(target: &str) -> Result<Zeroizing<String>> {
    ensure!(
        !target.is_empty() && !target.starts_with('-'),
        "invalid credential name"
    );
    let mut child = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", target, "-w"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("cannot run /usr/bin/security")?;
    let mut out = Zeroizing::new(Vec::new());
    child.stdout.take().context("no output")?.read_to_end(&mut out)?;
    let status = child.wait()?;
    ensure!(
        status.success(),
        "cannot open scoped Keychain credential {target}; add it with \
         `security add-generic-password -U -s {target} -a cdsbx -w`"
    );
    if out.last() == Some(&b'\n') {
        out.pop();
    }
    let secret = Zeroizing::new(String::from_utf8(out.to_vec()).context("expected a bearer token")?);
    ensure!(
        !secret.is_empty() && secret.bytes().all(|b| b.is_ascii_graphic()),
        "expected a bearer token"
    );
    Ok(secret)
}
