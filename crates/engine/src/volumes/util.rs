//! Small helpers shared by the volume modules: ids, time, names.

use crate::client::Engine;
use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or_default()
}

/// 16 lowercase hex digits from the system's random source.
pub fn new_id() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
        bytes = (t as u64).to_le_bytes();
    }
    hex(&bytes)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn is_id(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Which engine the data belongs to: the same endpoint is the same engine, whatever the context is called.
pub fn scope_of(engine: &Engine) -> String {
    scope_for(&engine.endpoint)
}

pub fn scope_for(endpoint: &str) -> String {
    let endpoint = endpoint.trim();
    let digest = if endpoint.get(..6).is_some_and(|scheme| scheme.eq_ignore_ascii_case("npipe:")) {
        Sha256::digest(endpoint.to_ascii_lowercase())
    } else {
        Sha256::digest(endpoint)
    };
    hex(&digest[..8])
}

/// Only a missing file means this engine has no policies or outstanding recoveries.
pub(super) fn read_json<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match std::fs::read(path) {
        Ok(data) => serde_json::from_slice(&data).with_context(|| format!("Invalid volume data in {}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(anyhow!("Cannot read {}: {e}", path.display())),
    }
}

pub(super) fn write_json(path: &Path, value: &(impl serde::Serialize + ?Sized)) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).with_context(|| format!("Cannot write {}", tmp.display()))?;
    file.write_all(&serde_json::to_vec_pretty(value)?)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path).with_context(|| format!("Cannot save {}", path.display()))
}

/// `20261228T213142Z`, for names of files and tags.
pub fn utc_stamp(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rest / 3600, (rest % 3600) / 60, rest % 60)
}

// Howard Hinnant's days-to-civil conversion.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A name that is safe in a file name and in an image tag: letters, digits and `_ -`.
pub fn safe_part(text: &str, max: usize) -> String {
    let cleaned: String = text.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') { c } else { '-' }).take(max).collect();
    let cleaned = cleaned.trim_matches('-').to_string();
    if cleaned.is_empty() {
        "volume".to_string()
    } else {
        cleaned
    }
}

/// Engine volume names only: what `docker volume create` accepts.
pub fn check_volume_name(name: &str) -> Result<()> {
    if cd_models::valid_object_name(name) && name.len() <= 200 {
        Ok(())
    } else {
        Err(anyhow!("A volume name uses letters, digits and _ . - (at least 2 characters, starting with a letter or digit)."))
    }
}

/// The last non-empty lines of a command's output, for an error message.
pub fn tail_lines(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    lines[lines.len().saturating_sub(count)..].join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_stamps() {
        assert_eq!(utc_stamp(0), "19700101T000000Z");
        assert_eq!(utc_stamp(1_700_000_000), "20231114T221320Z");
        assert_eq!(utc_stamp(951_782_400), "20000229T000000Z");
        assert_eq!(utc_stamp(1_798_489_902), "20261228T203142Z");
    }

    #[test]
    fn ids_and_scopes_are_stable_shapes() {
        let id = new_id();
        assert!(is_id(&id), "{id}");
        assert_ne!(new_id(), new_id());
        assert_eq!(scope_for("npipe:////./pipe/docker_engine"), scope_for(" NPIPE:////./pipe/docker_engine "));
        assert_ne!(scope_for("unix:///run/A.sock"), scope_for("unix:///run/a.sock"));
        assert_ne!(scope_for("tcp://a:2375"), scope_for("tcp://b:2375"));
        assert!(!is_id("ABCDEF0123456789") && !is_id("abc"));
    }

    #[test]
    fn names_are_cleaned_for_files_and_tags() {
        assert_eq!(safe_part("my data/vol:1", 40), "my-data-vol-1");
        assert_eq!(safe_part("///", 40), "volume");
        assert_eq!(safe_part("abcdef", 3), "abc");
    }
}
