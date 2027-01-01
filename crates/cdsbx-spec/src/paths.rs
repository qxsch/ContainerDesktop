//! Where a profile lets live host folders come from: `runtime.liveMountPaths`, a list of fully qualified folders.
//!
//! A live folder, shared `read-only` or `read-write` alike, has to be one of the listed folders or inside one. Without
//! the list any folder will do. The paths are compared as text, so the desktop, the editor and the host agree without
//! touching a disk; the host resolves links and junctions on both sides before it asks, so a folder cannot step out of
//! its root by a link.
use crate::diag::Report;
use serde_yaml::Value;

/// The most folders a profile lists.
pub const MAX_PATHS: usize = 32;

const EMPTY: &str = "enter a folder";
const SPACES: &str = "remove the spaces before and after the folder";
const QUALIFY: &str = "use a fully qualified folder, such as C:\\work or /Users/me/work";
const NETWORK: &str = "use a folder on a local drive, not a network share or device path";
const DOTS: &str = "write the folder without . or .. parts";
const PATTERN: &str = "use a folder, not a pattern with * or ?";
const CONTROL: &str = "the folder has a control character in it";

/// A fully qualified folder as its parts: whether it is a Windows path, and its components, the drive first.
struct Folder {
    windows: bool,
    parts: Vec<String>,
}

fn parse(path: &str) -> Result<Folder, &'static str> {
    if path.trim().is_empty() {
        return Err(EMPTY);
    }
    if path.trim() != path {
        return Err(SPACES);
    }
    if path.contains(char::is_control) {
        return Err(CONTROL);
    }
    let (verbatim, rest) = match path.strip_prefix("\\\\?\\") {
        Some(rest) => (true, rest),
        None if path.starts_with("\\\\") || path.starts_with("//") => return Err(NETWORK),
        None => (false, path),
    };
    if rest.contains(['*', '?']) {
        return Err(PATTERN);
    }
    let bytes = rest.as_bytes();
    let windows = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        // `C:\work`, not `C:work` or `C:`, which depend on the current folder of a drive.
        if !matches!(bytes.get(2), Some(b'\\' | b'/')) {
            return Err(QUALIFY);
        }
        true
    } else if verbatim {
        return Err(NETWORK);
    } else if rest.starts_with('/') {
        false
    } else {
        return Err(QUALIFY);
    };
    let mut parts = Vec::new();
    for part in rest.split(|c| c == '/' || (windows && c == '\\')) {
        match part {
            "" | "." => {}
            ".." => return Err(DOTS),
            _ if windows => parts.push(part.to_lowercase()),
            _ => parts.push(part.to_owned()),
        }
    }
    Ok(Folder { windows, parts })
}

/// What is wrong with a folder in the list, if anything: it has to be fully qualified, on a local drive.
pub fn root_problem(root: &str) -> Option<&'static str> {
    parse(root).err()
}

/// Whether `folder` is `root` or inside it. Both are fully qualified: `C:\work` and `\\?\C:\work\sub` on Windows,
/// compared without regard to case, or `/Users/me/work` elsewhere, compared as written. `..` is never resolved here,
/// so a folder that has it is not inside anything.
pub fn within(root: &str, folder: &str) -> bool {
    match (parse(root), parse(folder)) {
        (Ok(root), Ok(folder)) => root.windows == folder.windows && folder.parts.starts_with(&root.parts),
        _ => false,
    }
}

/// Whether a live folder may be shared: always when no folders are listed, else when it is, or is inside, one of them.
pub fn allows(roots: &[String], folder: &str) -> bool {
    roots.is_empty() || roots.iter().any(|root| within(root, folder))
}

/// The refusal of a live folder, for the person who chose it.
pub fn refusal(roots: &[String], folder: &str) -> String {
    format!(
        "{folder} is not inside the folders this profile allows for live mounts (runtime.liveMountPaths): {}",
        roots.join(", ")
    )
}

/// [`refusal`] when [`allows`] says no.
pub fn problem(roots: &[String], folder: &str) -> Option<String> {
    (!allows(roots, folder)).then(|| refusal(roots, folder))
}

/// The folders of a profile built on another: the ones it lists, each of which has to be inside a folder of the
/// parent, so that a profile cannot widen what it inherits. Without a list of its own it keeps the parent's.
pub fn narrowed(parent: &[String], own: &[String]) -> Result<Vec<String>, String> {
    if own.is_empty() {
        return Ok(parent.to_vec());
    }
    if let Some(wider) = own.iter().find(|folder| !allows(parent, folder)) {
        return Err(format!(
            "runtime.liveMountPaths: {wider} is outside the folders the parent profile allows: {}",
            parent.join(", ")
        ));
    }
    Ok(own.to_vec())
}

/// Check the `runtime.liveMountPaths` of a profile as written, at `at`: a list of fully qualified folders. A value
/// that is not a list, and items that are not text, are the business of the shape pass.
pub fn check(value: &Value, at: &str, report: &mut Report) {
    let Value::Sequence(items) = value else { return };
    if items.is_empty() {
        report
            .error("empty-list", at, "list at least one folder")
            .hint("leave the line out to allow any folder; `runtime.liveMounts: deny` keeps the app and agents from using live folders, and `lockdown: true` turns them off for everyone");
    }
    if items.len() > MAX_PATHS {
        report.error("too-many", at, format!("list at most {MAX_PATHS} folders"));
    }
    for (i, item) in items.iter().enumerate() {
        if let Value::String(root) = item {
            if let Some(problem) = root_problem(root) {
                report.error("bad-path", &format!("{at}[{i}]"), format!("`{root}`: {problem}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_folder_is_inside_its_root_by_whole_names() {
        for (root, folder) in [
            ("C:\\work", "C:\\work"),
            ("C:\\work", "c:/WORK/sub/deeper"),
            ("C:\\work\\", "C:\\work\\a"),
            ("C:\\work", "\\\\?\\C:\\work\\a"),
            ("\\\\?\\C:\\work", "C:\\work\\a"),
            ("C:\\", "C:\\any\\thing"),
            ("/Users/me/work", "/Users/me/work/x"),
            ("/", "/Users"),
        ] {
            assert!(within(root, folder), "{root} {folder}");
        }
        for (root, folder) in [
            ("C:\\work", "C:\\workshop"),
            ("C:\\work", "C:\\works"),
            ("C:\\work", "c:\\workstation\\a"),
            ("C:\\work\\sub", "C:\\work"),
            ("C:\\work", "D:\\work"),
            ("C:\\work", "C:\\work\\..\\secrets"),
            ("C:\\work", "C:work"),
            ("C:\\work", "\\\\server\\share\\work"),
            ("C:\\work", "\\\\?\\UNC\\server\\share\\work"),
            ("/Users/me/work", "/users/me/work/x"),
            ("/Users/me/work", "/Users/me/workshop"),
            ("/Users/me", "C:\\Users\\me"),
            ("C:\\Users\\me", "/Users/me"),
            ("work", "work"),
        ] {
            assert!(!within(root, folder), "{root} {folder}");
        }
    }

    #[test]
    fn a_root_is_a_fully_qualified_local_folder() {
        for good in ["C:\\work", "c:/work/", "C:\\", "D:\\a b\\c", "\\\\?\\C:\\work", "/Users/me/work", "/"] {
            assert_eq!(root_problem(good), None, "{good}");
        }
        for (bad, problem) in [
            ("", EMPTY),
            ("  ", EMPTY),
            (" C:\\work", SPACES),
            ("C:\\work ", SPACES),
            ("work", QUALIFY),
            ("..\\work", QUALIFY),
            ("C:work", QUALIFY),
            ("C:", QUALIFY),
            ("\\\\server\\share", NETWORK),
            ("//server/share", NETWORK),
            ("\\\\?\\UNC\\server\\share", NETWORK),
            ("\\\\?\\Volume{1}\\", NETWORK),
            ("C:\\a\\..\\b", DOTS),
            ("C:\\a\\*", PATTERN),
            ("C:\\a\u{7}", CONTROL),
        ] {
            assert_eq!(root_problem(bad), Some(problem), "{bad:?}");
        }
    }

    #[test]
    fn without_folders_any_folder_is_allowed() {
        assert!(allows(&[], "D:\\anything"));
        assert_eq!(problem(&[], "D:\\anything"), None);
        let roots = list(&["C:\\work", "D:\\reference"]);
        assert!(allows(&roots, "c:\\WORK\\a") && allows(&roots, "D:\\reference"));
        assert!(!allows(&roots, "C:\\workshop") && !allows(&roots, "E:\\work"));
        assert_eq!(
            problem(&roots, "C:\\data").unwrap(),
            "C:\\data is not inside the folders this profile allows for live mounts (runtime.liveMountPaths): C:\\work, D:\\reference"
        );
    }

    #[test]
    fn a_child_can_narrow_what_it_inherits_but_not_widen_it() {
        let parent = list(&["C:\\work", "D:\\docs"]);
        assert_eq!(narrowed(&parent, &list(&["C:\\work\\a", "D:\\docs"])).unwrap(), ["C:\\work\\a", "D:\\docs"]);
        assert_eq!(narrowed(&parent, &[]).unwrap(), parent);
        assert_eq!(narrowed(&[], &list(&["E:\\anywhere"])).unwrap(), ["E:\\anywhere"]);
        assert_eq!(
            narrowed(&parent, &list(&["C:\\work", "C:\\"])).unwrap_err(),
            "runtime.liveMountPaths: C:\\ is outside the folders the parent profile allows: C:\\work, D:\\docs"
        );
    }

    #[test]
    fn the_written_list_is_checked_item_by_item() {
        let found = |text: &str| {
            let mut report = Report::default();
            check(&serde_yaml::from_str(text).unwrap(), "runtime.liveMountPaths", &mut report);
            report.items.iter().map(|d| (d.code, d.path.clone())).collect::<Vec<_>>()
        };
        assert_eq!(found("['C:\\work', /Users/me/work]"), []);
        assert_eq!(found("[]"), [("empty-list", "runtime.liveMountPaths".to_owned())]);
        assert_eq!(
            found("['C:\\work', work, 'C:\\a\\..\\b', 7]"),
            [
                ("bad-path", "runtime.liveMountPaths[1]".to_owned()),
                ("bad-path", "runtime.liveMountPaths[2]".to_owned()),
            ]
        );
        assert_eq!(found("work"), []);
        let many = format!("[{}]", (0..=MAX_PATHS).map(|i| format!("'C:\\a{i}'")).collect::<Vec<_>>().join(", "));
        assert_eq!(found(&many), [("too-many", "runtime.liveMountPaths".to_owned())]);
    }
}
