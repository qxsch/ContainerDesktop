use super::*;
use serde::de::DeserializeOwned;
use std::{fs, io::Read, path::Component};

fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

/// Read a desktop-owned record, never a caller-provided path. Match the
/// desktop's 32 MiB scanner output cap and reject links at every level.
pub(super) fn read<T: DeserializeOwned>(app: &Path, parts: &[&str]) -> Option<T> {
    const LIMIT: u64 = 32 * 1024 * 1024;
    let mut path = app.to_path_buf();
    for part in parts {
        if !identifier(part) || matches!(*part, "." | "..") {
            return None;
        }
        path.push(part);
        if linked(&path.symlink_metadata().ok()?) {
            return None;
        }
    }
    if !path.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > LIMIT {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

pub(super) fn git_root(share: &Share) -> Option<&Path> {
    let root = Path::new(&share.root);
    (root.is_absolute() && root.canonicalize().ok()? == root && root.join(".git").exists())
        .then_some(root)
}

#[cfg(windows)]
fn plain(path: &Path) -> Option<&Path> {
    let s = path.to_str()?;
    Some(Path::new(s.strip_prefix(r"\\?\").unwrap_or(s)))
}

/// Some(false) means a missing component *inside* the authorized tree.
/// Do not stat unrecognized, external or symlinked paths even to test existence.
pub(super) fn exists_under(root: &Path, candidate: &Path) -> Option<bool> {
    #[cfg(windows)]
    let relative = plain(candidate)?.strip_prefix(plain(root)?).ok()?;
    #[cfg(not(windows))]
    let relative = candidate.strip_prefix(root).ok()?;
    for part in relative.components() {
        let Component::Normal(part) = part else {
            return None;
        };
        let name = part.to_str()?;
        if name.eq_ignore_ascii_case(".git") || name.contains([':', '\\']) {
            return None;
        }
    }
    let mut path = root.to_owned();
    for part in relative.components() {
        path.push(part);
        match path.symlink_metadata() {
            Ok(m) if !linked(&m) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(false),
            _ => return None,
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_bind_is_distinct_from_an_unauthorized_path() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()
            .unwrap();
        assert_eq!(exists_under(&root, &root.join("Cargo.toml")), Some(true));
        assert_eq!(
            exists_under(&root, &root.join("absent.mcp.test")),
            Some(false)
        );
        assert_eq!(
            exists_under(&root, &root.join("..").join("Cargo.toml")),
            None
        );
        assert_eq!(exists_under(&root, &root.join(".git")), None);
        assert_eq!(exists_under(&root, Path::new("absent.mcp.test")), None);
    }
}
