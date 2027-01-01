//! Windows Credential Manager: a generic credential whose password is the secret as UTF-16, the form the Windows
//! "Add a generic credential" dialog and `cmdkey /generic:cdsbx:NAME /user:cdsbx /pass:SECRET` both write.
use anyhow::{bail, ensure, Context, Result};
use std::{io, ptr};
use windows_sys::Win32::{
    Foundation::FILETIME,
    Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    },
};
use zeroize::Zeroizing;

const NOT_FOUND: i32 = 1168;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check(target: &str) -> Result<()> {
    ensure!(
        !target.is_empty() && target.len() <= 256 && !target.contains('\0'),
        "invalid credential target"
    );
    Ok(())
}

fn missing(error: &io::Error) -> bool {
    error.raw_os_error() == Some(NOT_FOUND)
}

/// The blob of a stored credential, copied out of the block Credential Manager allocates and released at once.
fn blob(target: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    check(target)?;
    let target = wide(target);
    let mut entry = ptr::null_mut();
    unsafe {
        if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut entry) == 0 {
            let error = io::Error::last_os_error();
            if missing(&error) {
                return Ok(None);
            }
            return Err(error).context("cannot read the Windows credential");
        }
        if entry.is_null() {
            bail!("Credential Manager returned no credential");
        }
        let credential = &*entry;
        let bytes = if credential.CredentialBlobSize == 0 || credential.CredentialBlob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(credential.CredentialBlob, credential.CredentialBlobSize as usize).to_vec()
        };
        CredFree(entry.cast());
        Ok(Some(Zeroizing::new(bytes)))
    }
}

pub(super) fn read(target: &str) -> Result<Option<Zeroizing<String>>> {
    let Some(bytes) = blob(target)? else {
        return Ok(None);
    };
    ensure!(
        !bytes.is_empty() && bytes.len() % 2 == 0,
        "the Windows credential is not a generic password"
    );
    let units = Zeroizing::new(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect::<Vec<_>>(),
    );
    let secret = Zeroizing::new(String::from_utf16(&units).context("the Windows credential is not text")?);
    Ok(Some(secret))
}

pub(super) fn exists(target: &str) -> Result<bool> {
    Ok(blob(target)?.is_some())
}

pub(super) fn write(target: &str, secret: &str) -> Result<()> {
    check(target)?;
    ensure!(
        !secret.is_empty() && secret.chars().count() <= super::MAX_SECRET,
        "a secret is 1 to {} characters",
        super::MAX_SECRET
    );
    let mut name = wide(target);
    let mut user = wide("cdsbx");
    let mut bytes: Zeroizing<Vec<u8>> = Zeroizing::new(secret.encode_utf16().flat_map(u16::to_le_bytes).collect());
    let credential = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: name.as_mut_ptr(),
        Comment: ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: bytes.len() as u32,
        CredentialBlob: bytes.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: ptr::null_mut(),
        TargetAlias: ptr::null_mut(),
        UserName: user.as_mut_ptr(),
    };
    if unsafe { CredWriteW(&credential, 0) } == 0 {
        return Err(io::Error::last_os_error()).context("cannot write the Windows credential");
    }
    Ok(())
}

pub(super) fn delete(target: &str) -> Result<bool> {
    check(target)?;
    let target = wide(target);
    if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
        let error = io::Error::last_os_error();
        if missing(&error) {
            return Ok(false);
        }
        return Err(error).context("cannot remove the Windows credential");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Cleanup(String);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = delete(&self.0);
        }
    }

    #[test]
    fn a_secret_round_trips_through_credential_manager() {
        let target = format!("cdsbx:test-{}", std::process::id());
        let _cleanup = Cleanup(target.clone());
        assert!(read(&target).unwrap().is_none() && !exists(&target).unwrap());
        write(&target, "ghp_abc123").unwrap();
        assert!(exists(&target).unwrap());
        assert_eq!(read(&target).unwrap().as_deref().map(String::as_str), Some("ghp_abc123"));
        write(&target, "replaced").unwrap();
        assert_eq!(read(&target).unwrap().as_deref().map(String::as_str), Some("replaced"));
        assert!(write(&target, &"a".repeat(super::super::MAX_SECRET + 1)).is_err());
        write(&target, &"é".repeat(super::super::MAX_SECRET)).unwrap();
        assert_eq!(read(&target).unwrap().unwrap().chars().count(), super::super::MAX_SECRET);
        assert!(delete(&target).unwrap());
        assert!(!delete(&target).unwrap());
        assert!(read(&target).unwrap().is_none());
    }
}
