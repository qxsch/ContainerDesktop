//! Secrets at rest, bound to the signed-in user, as DPAPI binds them on Windows: AES-256-GCM with a random key in
//! `protect.key` in cdsbx's default state directory, readable by this user alone and excluded from Time Machine. The key
//! belongs to the user, whatever state directory a sandbox is in.
//! FileVault encrypts it at rest. Like a DPAPI blob, it is readable by any process of the same user, and by no other
//! user. (The login Keychain would ask for the user's password on every launch of an unsigned CLI.)

use anyhow::{ensure, Context, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    sync::OnceLock,
};

/// A version byte, so that the format can change.
const VERSION: u8 = 1;
const KEY_LEN: usize = 32;

fn user_dir() -> Result<PathBuf> {
    Ok(PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join("Library/Application Support/cdsbx"))
}

/// cdsbx's state directory: `CDSBX_HOME`, or `~/Library/Application Support/cdsbx`.
pub(crate) fn home() -> Result<PathBuf> {
    std::env::var_os("CDSBX_HOME").map_or_else(user_dir, |path| Ok(path.into()))
}

fn load_or_create(path: &PathBuf) -> Result<Vec<u8>> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    match File::options().write(true).create_new(true).mode(0o600).open(path) {
        Ok(mut file) => {
            let mut key = [0u8; KEY_LEN];
            getrandom::fill(&mut key).map_err(|e| anyhow::anyhow!("{e}"))?;
            file.write_all(&key)?;
            file.sync_all()?;
            // Not in backups: a restored copy of the state is useless without it, which is the point.
            let _ = std::process::Command::new("/usr/bin/xattr")
                .args(["-w", "com.apple.metadata:com_apple_backup_excludeItem", "com.apple.backupd"])
                .arg(path)
                .output();
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
    }
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.permissions().mode() & 0o077 == 0, "{} is readable by other users", path.display());
    let mut key = Vec::new();
    file.read_to_end(&mut key)?;
    ensure!(key.len() == KEY_LEN, "{} is not a cdsbx key", path.display());
    Ok(key)
}

fn sealing_key(bytes: &[u8]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, bytes).map_err(|_| anyhow::anyhow!("invalid key"))?))
}

fn key() -> Result<&'static LessSafeKey> {
    static KEY: OnceLock<LessSafeKey> = OnceLock::new();
    if let Some(key) = KEY.get() {
        return Ok(key);
    }
    let key = sealing_key(&load_or_create(&user_dir()?.join("protect.key"))?)?;
    Ok(KEY.get_or_init(|| key))
}

/// Before 0.25 a state directory of its own had a key of its own.
fn former_key() -> Option<LessSafeKey> {
    let path = PathBuf::from(std::env::var_os("CDSBX_HOME")?).join("protect.key");
    path.is_file().then(|| sealing_key(&load_or_create(&path).ok()?).ok()).flatten()
}

fn seal(key: &LessSafeKey, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut sealed = bytes.to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from([VERSION]), &mut sealed)
        .map_err(|_| anyhow::anyhow!("cannot protect the secret"))?;
    let mut out = vec![VERSION];
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn open(key: &LessSafeKey, bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(bytes.len() > 1 + NONCE_LEN && bytes[0] == VERSION, "not a protected secret");
    let nonce: [u8; NONCE_LEN] = bytes[1..1 + NONCE_LEN].try_into()?;
    let mut sealed = zeroize::Zeroizing::new(bytes[1 + NONCE_LEN..].to_vec());
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from([VERSION]), &mut sealed)
        .map_err(|_| anyhow::anyhow!("the secret was not protected for this user"))?;
    Ok(plain.to_vec())
}

pub(crate) fn protect(bytes: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    let key = key()?;
    if encrypt {
        return seal(key, bytes);
    }
    open(key, bytes).or_else(|error| former_key().and_then(|key| open(&key, bytes).ok()).ok_or(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_tampering_and_other_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("protect.key");
        let key = sealing_key(&load_or_create(&path).unwrap()).unwrap();
        let sealed = seal(&key, b"secret").unwrap();
        assert_ne!(&sealed[1 + NONCE_LEN..], b"secret");
        let again = sealing_key(&load_or_create(&path).unwrap()).unwrap();
        assert_eq!(open(&again, &sealed).unwrap(), b"secret");
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&key, &tampered).is_err());
        let other = sealing_key(&load_or_create(&dir.path().join("other.key")).unwrap()).unwrap();
        assert!(open(&other, &sealed).is_err());
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
