//! Small helpers shared by the live and image file system backends.

use base64::Engine as _;
use cd_models::{FsContent, FsFile};

pub const TEXT_LIMIT: u64 = 1024 * 1024;
pub const IMAGE_LIMIT: u64 = 4 * 1024 * 1024;

/// Absolute, lexically normalised POSIX path (`/a/b`), `/` for the root.
pub fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

pub fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub fn parent(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => path[..i].to_string(),
    }
}

pub fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub fn mode_string(mode: u32) -> String {
    let mut out = String::with_capacity(9);
    for (shift, specials) in [(6, 0o4000), (3, 0o2000), (0, 0o1000)] {
        let bits = (mode >> shift) & 0o7;
        out.push(if bits & 4 != 0 { 'r' } else { '-' });
        out.push(if bits & 2 != 0 { 'w' } else { '-' });
        let x = bits & 1 != 0;
        let special = mode & specials != 0;
        out.push(match (x, special, shift) {
            (true, true, 0) => 't',
            (false, true, 0) => 'T',
            (true, true, _) => 's',
            (false, true, _) => 'S',
            (true, false, _) => 'x',
            (false, false, _) => '-',
        });
    }
    out
}

pub fn owner_name(uid: u64, gid: u64) -> String {
    let name = |id: u64| if id == 0 { "root".to_string() } else { id.to_string() };
    format!("{}:{}", name(uid), name(gid))
}

fn image_mime(path: &str) -> Option<&'static str> {
    let ext = path.rsplit('.').next()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        _ => return None,
    })
}

/// How many bytes are worth reading for this file.
pub fn read_limit(path: &str) -> u64 {
    if image_mime(path).is_some() {
        IMAGE_LIMIT
    } else {
        TEXT_LIMIT
    }
}

pub fn hexdump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", row * 16));
        for i in 0..16 {
            match chunk.get(i) {
                Some(b) => out.push_str(&format!("{b:02x} ")),
                None => out.push_str("   "),
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for b in chunk {
            out.push(if (0x20..0x7f).contains(b) { *b as char } else { '.' });
        }
        out.push_str("|\n");
    }
    out
}

/// Utf-8 text, tolerating a multi-byte character cut off by the read limit.
fn as_text(bytes: &[u8], cut: bool) -> Option<String> {
    if bytes.iter().take(8000).any(|b| *b == 0) {
        return None;
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => Some(s.to_string()),
        Err(e) if cut && e.error_len().is_none() => Some(String::from_utf8_lossy(&bytes[..e.valid_up_to()]).to_string()),
        Err(_) => {
            let lossy = String::from_utf8_lossy(bytes);
            let bad = lossy.chars().filter(|c| *c == '\u{fffd}').count();
            (bad * 50 < lossy.chars().count().max(1)).then(|| lossy.to_string())
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FileMeta {
    pub mode: String,
    pub mtime: i64,
    pub owner: String,
}

/// Turns the bytes read from a file into the structure the UI renders.
pub fn classify(path: &str, size: u64, data: &[u8], meta: FileMeta, can_write: bool) -> FsFile {
    let truncated = size > data.len() as u64;
    let mut file = FsFile {
        path: path.to_string(),
        size,
        mode: meta.mode,
        mtime: meta.mtime,
        owner: meta.owner,
        can_write,
        truncated,
        ..Default::default()
    };
    if let Some(mime) = image_mime(path) {
        if truncated {
            file.content = FsContent::TooLarge;
            file.can_write = false;
        } else {
            file.content = FsContent::Image;
            file.mime = Some(mime.to_string());
            file.base64 = Some(base64::engine::general_purpose::STANDARD.encode(data));
            file.can_write = false;
        }
        return file;
    }
    match as_text(data, truncated) {
        Some(text) => {
            file.content = FsContent::Text;
            file.text = Some(text);
            // A file that was cut short must not be saved back over the original.
            file.can_write = can_write && !truncated;
        }
        None => {
            file.content = FsContent::Binary;
            file.text = Some(hexdump(&data[..data.len().min(1024)]));
            file.can_write = false;
        }
    }
    file
}

/// Where a relative symlink points, as an absolute path.
pub fn resolve_link(link_path: &str, target: &str) -> String {
    if target.starts_with('/') {
        normalize(target)
    } else {
        normalize(&format!("{}/{}", parent(link_path), target))
    }
}

pub fn sort_entries(entries: &mut [cd_models::FsEntry]) {
    use cd_models::FsKind;
    entries.sort_by(|a, b| {
        let a_dir = a.kind == FsKind::Dir;
        let b_dir = b.kind == FsKind::Dir;
        b_dir
            .cmp(&a_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize(""), "/");
        assert_eq!(normalize("/a//b/./c/.."), "/a/b");
        assert_eq!(normalize("../../x"), "/x");
        assert_eq!(parent("/a/b"), "/a");
        assert_eq!(parent("/a"), "/");
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(resolve_link("/usr/bin/sh", "../lib/x"), "/usr/lib/x");
        assert_eq!(resolve_link("/bin/sh", "/bin/busybox"), "/bin/busybox");
    }

    #[test]
    fn formats_modes() {
        assert_eq!(mode_string(0o755), "rwxr-xr-x");
        assert_eq!(mode_string(0o644), "rw-r--r--");
        assert_eq!(mode_string(0o4755), "rwsr-xr-x");
        assert_eq!(mode_string(0o1777), "rwxrwxrwt");
    }

    #[test]
    fn classifies_content() {
        let meta = FileMeta::default();
        let text = classify("/etc/hosts", 5, b"hello", meta.clone(), true);
        assert_eq!(text.content, FsContent::Text);
        assert!(text.can_write);
        let bin = classify("/bin/ls", 4, &[0x7f, b'E', 0, 1], meta.clone(), true);
        assert_eq!(bin.content, FsContent::Binary);
        assert!(!bin.can_write);
        let cut = classify("/big.log", 10, b"abcde", meta, true);
        assert!(cut.truncated);
        assert!(!cut.can_write);
    }
}
