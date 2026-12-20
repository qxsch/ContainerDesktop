//! Host paths as the Linux engine sees them. The Docker CLI on Windows sends bind mounts the way the
//! user typed them (`C:\Users\me\app:/app`), but the engine runs in WSL, where that drive is `/mnt/c`.

use std::borrow::Cow;

/// Where WSL mounts the Windows drives (`[automount] root` in the backend's wsl.conf).
const DRIVE_ROOT: &str = "/mnt";

fn drive_letter(path: &str) -> Option<char> {
    let b = path.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] == b'\\' || b[2] == b'/'))
        .then(|| (b[0] as char).to_ascii_lowercase())
}

fn is_unc(path: &str) -> bool {
    path.starts_with("\\\\") || path.starts_with("//")
}

/// The ordinary form of a Win32 verbatim or device path: `\\?\C:\x` and `\\.\C:\x` are `C:\x`, and
/// `\\?\UNC\server\share` is `\\server\share`. Anything else, `\\.\pipe\...` for one, comes back as it was.
fn plain(path: &str) -> Cow<'_, str> {
    let b = path.as_bytes();
    let sep = |i: usize| b.get(i).is_some_and(|&c| c == b'\\' || c == b'/');
    if !(sep(0) && sep(1) && matches!(b.get(2), Some(b'?' | b'.')) && sep(3)) {
        return Cow::Borrowed(path);
    }
    let rest = &path[4..];
    if drive_letter(rest).is_some() {
        return Cow::Borrowed(rest);
    }
    let unc = rest.as_bytes().get(..4).is_some_and(|p| p[..3].eq_ignore_ascii_case(b"unc") && (p[3] == b'\\' || p[3] == b'/'));
    if b[2] == b'?' && unc {
        return Cow::Owned(format!("\\\\{}", &rest[4..]));
    }
    Cow::Borrowed(path)
}

fn slashes(path: &str) -> String {
    let mut out = path.replace('\\', "/");
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

/// `C:\Users\me\x` and `c:/Users/me/x` become `/mnt/c/Users/me/x`; `\\wsl$\<distro>\home\x` and
/// `\\wsl.localhost\<distro>\home\x` become `/home/x` when `<distro>` is the engine's own distribution. The
/// verbatim forms of both (`\\?\C:\...`, `\\?\UNC\wsl$\...`) work too.
/// Returns `None` for anything else, including a path in another WSL distribution.
pub fn to_linux_path(path: &str, distro: &str) -> Option<String> {
    let path = plain(path);
    let path = path.as_ref();
    if let Some(letter) = drive_letter(path) {
        let rest = slashes(&path[2..]);
        let rest = if rest == "/" { "" } else { rest.as_str() };
        return Some(format!("{DRIVE_ROOT}/{letter}{rest}"));
    }
    if is_unc(path) {
        let normal = slashes(path);
        let mut parts = normal.trim_start_matches('/').splitn(3, '/');
        let host = parts.next()?.to_ascii_lowercase();
        let share = parts.next()?;
        if (host == "wsl$" || host == "wsl.localhost") && share.eq_ignore_ascii_case(distro) {
            return Some(format!("/{}", parts.next().unwrap_or("")));
        }
    }
    None
}

/// A `-v` bind spec (`source:destination[:options]`) with a Windows source turned into its Linux
/// path. `None` when nothing needs to change.
pub fn rewrite_bind(spec: &str, distro: &str) -> Option<String> {
    let spec = plain(spec);
    let spec = spec.as_ref();
    let skip = if drive_letter(spec).is_some() { 2 } else if is_unc(spec) { 0 } else { return None };
    let colon = spec[skip..].find(':')? + skip;
    let source = to_linux_path(&spec[..colon], distro)?;
    Some(format!("{source}{}", &spec[colon..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_paths_move_under_mnt() {
        assert_eq!(to_linux_path(r"C:\Users\me\app", "d").as_deref(), Some("/mnt/c/Users/me/app"));
        assert_eq!(to_linux_path("d:/data/", "d").as_deref(), Some("/mnt/d/data"));
        assert_eq!(to_linux_path(r"E:\", "d").as_deref(), Some("/mnt/e"));
        assert_eq!(to_linux_path("C:", "d").as_deref(), Some("/mnt/c"));
        assert_eq!(to_linux_path("/var/run/docker.sock", "d"), None);
        assert_eq!(to_linux_path("data", "d"), None);
        assert_eq!(to_linux_path("C:relative", "d"), None);
    }

    #[test]
    fn wsl_share_paths_map_only_for_our_own_distribution() {
        assert_eq!(to_linux_path(r"\\wsl$\container-desktop\home\x", "container-desktop").as_deref(), Some("/home/x"));
        assert_eq!(to_linux_path(r"\\wsl.localhost\Container-Desktop\opt", "container-desktop").as_deref(), Some("/opt"));
        assert_eq!(to_linux_path(r"\\wsl$\container-desktop", "container-desktop").as_deref(), Some("/"));
        assert_eq!(to_linux_path(r"\\wsl$\Ubuntu\home\x", "container-desktop"), None);
        assert_eq!(to_linux_path(r"\\server\share\x", "container-desktop"), None);
    }

    #[test]
    fn bind_specs_keep_destination_and_options() {
        assert_eq!(rewrite_bind(r"C:\Users\me\app:/app", "d").as_deref(), Some("/mnt/c/Users/me/app:/app"));
        assert_eq!(rewrite_bind(r"c:/src:/app:ro,z", "d").as_deref(), Some("/mnt/c/src:/app:ro,z"));
        assert_eq!(rewrite_bind(r"\\wsl$\d\home\x:/x:rw", "d").as_deref(), Some("/home/x:/x:rw"));
        assert_eq!(rewrite_bind("myvolume:/data", "d"), None);
        assert_eq!(rewrite_bind("/host/path:/data:ro", "d"), None);
        assert_eq!(rewrite_bind(r"C:\only-a-source", "d"), None);
    }

    #[test]
    fn verbatim_and_device_paths_map_like_their_plain_forms() {
        assert_eq!(to_linux_path(r"\\?\C:\Users\me\app", "d").as_deref(), Some("/mnt/c/Users/me/app"));
        assert_eq!(to_linux_path(r"\\.\d:\data", "d").as_deref(), Some("/mnt/d/data"));
        assert_eq!(to_linux_path("//?/C:/src", "d").as_deref(), Some("/mnt/c/src"));
        assert_eq!(to_linux_path(r"\\?\UNC\wsl.localhost\d\home\x", "d").as_deref(), Some("/home/x"));
        assert_eq!(to_linux_path(r"\\?\UNC\server\share\x", "d"), None);
        assert_eq!(to_linux_path(r"\\.\pipe\docker_engine", "d"), None);
        assert_eq!(rewrite_bind(r"\\?\C:\Users\me\app:/app", "d").as_deref(), Some("/mnt/c/Users/me/app:/app"));
        assert_eq!(rewrite_bind(r"\\?\C:\src:/app:ro", "d").as_deref(), Some("/mnt/c/src:/app:ro"));
        assert_eq!(rewrite_bind(r"\\?\UNC\wsl$\d\etc:/x", "d").as_deref(), Some("/etc:/x"));
        assert_eq!(rewrite_bind(r"\\.\pipe\docker_engine:/var/run/docker.sock", "d"), None);
    }
}
