use super::{expand_with, feed::Feed};
use crate::policy::{public, Policy};
use anyhow::{ensure, Context, Result};
use serde_yaml::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    time::Duration,
};

const MIB: u64 = 1024 * 1024;
const MAX_BYTES: u64 = 16 * MIB;
const MAX_CACHED: usize = 32;

pub(super) fn directory() -> Result<PathBuf> {
    // Do not open a Host (which creates directories) during policy parsing.
    let root = match std::env::var_os("CDSBX_HOME") {
        Some(path) => PathBuf::from(path),
        None => {
            PathBuf::from(std::env::var_os("LOCALAPPDATA").context("set CDSBX_HOME")?).join("cdsbx")
        }
    };
    Ok(std::path::absolute(root)?.join("feeds"))
}

pub(super) fn check_filename(name: &str) -> Result<()> {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let device = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    ensure!(
        !stem.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            && (name.ends_with(".json") || name.ends_with(".txt"))
            && !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !device.is_some_and(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_digit()),
        "snapshot must be a plain local .json or .txt filename beside the policy"
    );
    Ok(())
}

fn bounded(input: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "input exceeds {limit} bytes");
    Ok(bytes)
}

fn local_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_file(), "expected a regular file, not a link");
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        ensure!(
            meta.file_attributes() & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_REPARSE_POINT) == 0,
            "expected a local file, not a reparse point or offline placeholder"
        );
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    ensure!(file.metadata()?.is_file(), "expected a regular file");
    bounded(file, limit)
}

pub(super) fn read(dir: &Path, pin: &str) -> Result<Vec<u8>> {
    local_file(&dir.join(format!("{pin}.feed")), MAX_BYTES)
        .context("unable to read pinned feed; refresh this policy explicitly")
}

fn download(feed: &Feed) -> Result<Vec<u8>> {
    let (host, path) = feed.endpoint()?;
    let addresses: Vec<_> = (format!("{host}."), 443)
        .to_socket_addrs()?
        .filter(|a| a.is_ipv4())
        .collect();
    ensure!(
        !addresses.is_empty()
            && addresses
                .iter()
                .all(|a| matches!(a.ip(), IpAddr::V4(ip) if public(ip))),
        "feed requires a public IPv4 address"
    );
    // Keep the TLS hostname but connect only to the address checked above.
    let response = reqwest::blocking::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, addresses[0])
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(30))
        .user_agent("cdsbx")
        .build()?
        .get(format!("https://{host}{path}"))
        .send()
        .map_err(|e| e.without_url())?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "feed request failed"
    );
    bounded(response, MAX_BYTES)
}

fn store(dir: &Path, pending: BTreeMap<String, Vec<u8>>) -> Result<()> {
    nvx::host::vm::create_private_dir(dir.parent().context("missing feeds parent")?)?;
    nvx::host::vm::create_private_dir(dir)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("refresh.lock"))?;
    lock.try_lock().context("feed cache is busy")?;
    let mut count = pending.len();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "feed")
            && !path
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|pin| pending.contains_key(pin))
        {
            count += 1;
        }
    }
    ensure!(
        count <= MAX_CACHED,
        "feed cache full; remove unneeded snapshots"
    );
    for (pin, bytes) in pending {
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(dir.join(format!("{pin}.feed")))?;
    }
    Ok(())
}

fn refresh_into(file: &Path, dir: &Path) -> Result<Vec<String>> {
    let file = std::path::absolute(file)?;
    let parent = crate::store::local_dir(file.parent().context("expected a policy file")?)?;
    let value: Value = serde_yaml::from_slice(&local_file(&file, MIB)?)
        .map_err(|_| anyhow::anyhow!("invalid network policy YAML"))?;
    let mut network = crate::profiles::network_block(value)?;
    let mut pending = BTreeMap::new();
    expand_with(&mut network, |feed| {
        let bytes = match &feed.snapshot {
            Some(name) => local_file(&parent.join(name), MAX_BYTES)?,
            None => download(feed)?,
        };
        pending.insert(feed.pin.clone(), bytes.clone());
        Ok(bytes)
    })?;
    ensure!(!pending.is_empty(), "no hash-pinned feeds to refresh");
    let policy = Policy::from_yaml(network)?;
    let mut lines = vec![format!(
        "Verified {} pinned feed snapshot(s)",
        pending.len()
    )];
    lines.extend(policy.describe());
    store(dir, pending)?;
    Ok(lines)
}

/// Explicitly refresh a raw hybrid network policy or a version 1 network file.
/// Nothing is published until every pin and the complete expanded policy validate.
pub fn refresh(file: &Path) -> Result<Vec<String>> {
    refresh_into(file, &directory()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_checks_pins_and_policy_before_publishing() -> Result<()> {
        let temp = tempfile::tempdir_in(".")?;
        let dir = temp.path().join("private").join("feeds");
        let file = temp.path().join("policy.yaml");
        let snapshot = temp.path().join("deny.txt");
        let data = b"bad.example.org\n";
        let pin = crate::hash(&data[..])?;
        let raw = format!(
            "mode: hybrid\ndomains: [good.example.org]\nsets: {{deny: {{feed: threat-intel, domains: true, snapshot: deny.txt, sha256: '{pin}'}}}}\nrules: [{{action: deny, domains: [$deny]}}]"
        );
        fs::write(&file, format!("{raw}\nunknown: true"))?;
        fs::write(&snapshot, data)?;
        assert!(refresh_into(&file, &dir).is_err());
        assert!(!dir.exists());

        fs::write(
            &file,
            format!("version: 1\nnetwork:\n  {}", raw.replace('\n', "\n  ")),
        )?;
        let lines = refresh_into(&file, &dir)?;
        assert!(lines.iter().any(|line| line.contains("bad.example.org")));
        fs::write(&file, &raw)?;
        fs::write(&snapshot, b"changed.example.org\n")?;
        assert!(
            format!("{:#}", refresh_into(&file, &dir).unwrap_err()).contains("SHA-256 mismatch")
        );
        assert_eq!(read(&dir, &pin)?, data);

        fs::remove_file(snapshot)?;
        let cached = || -> Result<()> {
            let mut network = serde_yaml::from_str(&raw)?;
            expand_with(&mut network, |feed| read(&dir, &feed.pin))
        };
        cached()?;
        fs::write(dir.join(format!("{pin}.feed")), b"tampered.example.org")?;
        assert!(cached().is_err());
        Ok(())
    }

    #[test]
    fn policy_cannot_choose_urls_or_arbitrary_local_files() -> Result<()> {
        for extra in [
            r"snapshot: '..\feed.json'",
            "snapshot: ../feed.json",
            "snapshot: 'C:\\feed.json'",
            "snapshot: '\\\\server\\feed.json'",
            "snapshot: COM1.json",
            "snapshot: 'a:stream.json'",
            "url: https://example.org/feed",
            "auth: secret",
        ] {
            let mut network = serde_yaml::from_str(&format!(
                "mode: hybrid\nsets: {{bad: {{feed: github-meta, domains: true, sha256: '{}', {extra}}}}}\ndomains: [$bad]",
                "f".repeat(64)
            ))?;
            assert!(
                expand_with(&mut network, |_| panic!("unexpected I/O")).is_err(),
                "{extra}"
            );
        }
        assert!(bounded(&b"12345"[..], 4).is_err());
        Ok(())
    }
}
