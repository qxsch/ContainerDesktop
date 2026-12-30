//! The machine policy of a managed Mac: the counterpart of `HKLM\SOFTWARE\Policies\cdsbx`.
//!
//! Device management (MDM) delivers it as managed preferences for `dev.qxsch.cdsbx`, which macOS writes to the first
//! file. Without MDM an administrator can write the second. Only root can change either folder, and that is the trust
//! boundary; the file must belong to root as well. Managed preferences for a single user are not consulted.
use crate::policy::Policy;
use anyhow::{Context, Result, ensure};
use core_foundation::{
    base::{CFType, TCFType},
    data::CFData,
    dictionary::CFDictionary,
    propertylist::{CFPropertyList, create_with_data, kCFPropertyListImmutable},
    string::CFString,
};
use std::{
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const FILES: [&str; 2] = [
    "/Library/Managed Preferences/dev.qxsch.cdsbx.plist",
    "/Library/Preferences/dev.qxsch.cdsbx.plist",
];
const MAX_VALUE: usize = 1 << 20;

pub(super) fn read() -> Result<Option<Policy>> {
    for path in FILES {
        if let Some(policy) = load(Path::new(path), 0)
            .with_context(|| format!("invalid machine policy {path}"))?
        {
            return Ok(Some(policy));
        }
    }
    Ok(None)
}

/// `None` when there is no such file. A file that is there but cannot be used is an error, which blocks networking.
fn load(path: &Path, owner: u32) -> Result<Option<Policy>> {
    let file = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let file = match file {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        file => file?,
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == owner && meta.mode() & 0o022 == 0,
        "the file must belong to root, who alone may write it"
    );
    let limit = 4 * MAX_VALUE as u64;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "the file is too large");

    let (list, _) = create_with_data(CFData::from_buffer(&bytes), kCFPropertyListImmutable)
        .map_err(|_| anyhow::anyhow!("not a property list"))?;
    let list = unsafe { CFPropertyList::wrap_under_create_rule(list) };
    let list = list
        .downcast_into::<CFDictionary>()
        .context("not a dictionary")?;
    let values: CFDictionary<CFString, CFType> =
        unsafe { CFDictionary::wrap_under_get_rule(list.as_concrete_TypeRef()) };
    let value = |name: &str| -> Result<Option<String>> {
        let Some(value) = values.find(CFString::new(name)) else {
            return Ok(None);
        };
        let text = value
            .downcast::<CFString>()
            .with_context(|| format!("{name} must be a string"))?
            .to_string();
        ensure!(
            !text.is_empty() && text.len() <= MAX_VALUE && !text.contains('\0'),
            "{name} must have at most 1 MiB"
        );
        Ok(Some(text))
    };
    let text = value("NetworkPolicy")?.context("missing NetworkPolicy")?;
    let pin = value("NetworkPolicyPublicKey")?;
    let signature = value("NetworkPolicySignature")?;
    super::document(&text, pin.as_deref(), signature.as_deref()).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const POLICY: &str = "version: 1\nnetwork:\n  mode: hybrid\n  domains: [\"*.example.org\"]\n";

    fn plist(entries: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">{entries}</plist>\n"
        )
    }

    #[test]
    fn a_missing_file_is_unmanaged_and_a_broken_one_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev.qxsch.cdsbx.plist");
        let me = fs::metadata(dir.path()).unwrap().uid();
        assert!(load(&path, me).unwrap().is_none());

        let write = |text: &str| {
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        };
        write(&plist(&format!(
            "<dict><key>NetworkPolicy</key><string>{POLICY}</string></dict>"
        )));
        assert!(matches!(load(&path, me).unwrap(), Some(Policy::Hybrid(_))));
        // Somebody else's file, or one that others can change, has no authority.
        assert!(load(&path, me + 1).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(load(&path, me).is_err());

        for broken in [
            plist("<dict/>"),
            plist("<dict><key>NetworkPolicy</key><integer>1</integer></dict>"),
            plist("<dict><key>NetworkPolicy</key><string>version: 2</string></dict>"),
            plist(&format!(
                "<dict><key>NetworkPolicy</key><string>{POLICY}</string>\
                 <key>NetworkPolicyPublicKey</key><string>AAAA</string></dict>"
            )),
            plist("<array/>"),
            "not a property list".to_string(),
            String::new(),
        ] {
            write(&broken);
            assert!(load(&path, me).is_err(), "{broken}");
        }

        let link = dir.path().join("link.plist");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load(&link, me).is_err());
    }
}
