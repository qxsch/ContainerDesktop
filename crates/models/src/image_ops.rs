//! Local image operations: pulling, tagging, archives (save and load), pins that protect images from pruning, and
//! the background jobs the long ones run as.

use serde::{Deserialize, Serialize};

// ---------- References ----------

/// An image reference taken apart: `registry.example:5000/team/app:1.2@sha256:…`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImageRef {
    /// Everything before the tag or digest, registry host included.
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl ImageRef {
    /// The reference as written, without a default tag.
    pub fn reference(&self) -> String {
        let mut out = self.repository.clone();
        if let Some(tag) = &self.tag {
            out.push(':');
            out.push_str(tag);
        }
        if let Some(digest) = &self.digest {
            out.push('@');
            out.push_str(digest);
        }
        out
    }
}

fn is_alnum_lower(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

/// One path component of a repository: lowercase letters and digits, joined by `.`, `_`, `__` or runs of `-`.
fn valid_path_component(part: &str) -> bool {
    let bytes = part.as_bytes();
    if bytes.is_empty() || !is_alnum_lower(bytes[0]) || !is_alnum_lower(bytes[bytes.len() - 1]) {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if is_alnum_lower(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !is_alnum_lower(bytes[i]) {
            i += 1;
        }
        let separator = &part[start..i];
        if !(separator == "." || separator == "_" || separator == "__" || separator.bytes().all(|c| c == b'-')) {
            return false;
        }
    }
    true
}

/// A registry host with an optional port, such as `ghcr.io`, `localhost:5000` or `[::1]:5000`.
fn valid_registry(domain: &str) -> bool {
    let (host, port) = match domain.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((host, tail)) => (host, tail.strip_prefix(':')),
            None => return false,
        },
        None => match domain.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (domain, None),
        },
    };
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    if domain.starts_with('[') {
        return !host.is_empty() && host.bytes().all(|c| c.is_ascii_hexdigit() || c == b':' || c == b'.');
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    })
}

fn valid_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("Enter an image name, such as nginx or ghcr.io/team/app.".into());
    }
    if name.len() > 255 {
        return Err("The image name is longer than 255 characters.".into());
    }
    let mut parts: Vec<&str> = name.split('/').collect();
    // Like the engine: a first part with a dot, a colon or capitals, or "localhost", is a registry.
    if parts.len() > 1 {
        let first = parts[0];
        if first.contains(['.', ':']) || first == "localhost" || first.bytes().any(|c| c.is_ascii_uppercase()) {
            if !valid_registry(first) {
                return Err(format!("{first} is not a valid registry host."));
            }
            parts.remove(0);
        }
    }
    for part in parts {
        if !valid_path_component(part) {
            return Err(if part.bytes().any(|c| c.is_ascii_uppercase()) {
                "Repository names are lowercase.".to_string()
            } else {
                format!("\"{part}\" is not a valid repository name. Use lowercase letters, digits and . _ - between them.")
            });
        }
    }
    Ok(())
}

fn valid_tag(tag: &str) -> Result<(), String> {
    let bytes = tag.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    if bytes.is_empty() {
        return Err("The tag after the colon is empty.".into());
    }
    if bytes.len() > 128 || !word(bytes[0]) || !bytes.iter().all(|c| word(*c) || *c == b'.' || *c == b'-') {
        return Err(format!("\"{tag}\" is not a valid tag. Tags use letters, digits, _ . - and start with a letter, digit or _ (128 characters at most)."));
    }
    Ok(())
}

fn valid_digest(digest: &str) -> Result<(), String> {
    let wrong = || format!("\"{digest}\" is not a valid digest. Write it like sha256:<64 hex digits>.");
    let (algorithm, hex) = digest.split_once(':').ok_or_else(wrong)?;
    let named = !algorithm.is_empty() && algorithm.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'_' | b'-'));
    let long_enough = if algorithm == "sha256" { hex.len() == 64 } else { hex.len() >= 32 };
    if named && long_enough && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(wrong())
    }
}

/// Reads an image reference the way the engine does, so a typo is caught before anything is sent.
pub fn parse_reference(text: &str) -> Result<ImageRef, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Enter an image name, such as nginx or ghcr.io/team/app:1.2.".into());
    }
    if text.chars().any(char::is_whitespace) {
        return Err("An image name has no spaces.".into());
    }
    let (rest, digest) = match text.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (text, None),
    };
    if let Some(digest) = digest {
        valid_digest(digest)?;
    }
    // A colon before the last slash belongs to a registry port.
    let last_slash = rest.rfind('/');
    let (name, tag) = match rest.rfind(':') {
        Some(colon) if last_slash.is_none_or(|slash| colon > slash) => (&rest[..colon], Some(&rest[colon + 1..])),
        _ => (rest, None),
    };
    valid_name(name)?;
    if let Some(tag) = tag {
        valid_tag(tag)?;
    }
    Ok(ImageRef { repository: name.to_string(), tag: tag.map(str::to_string), digest: digest.map(str::to_string) })
}

/// The name a new tag is given: a repository and a tag (`latest` when none is written), never a digest.
pub fn tag_target(text: &str) -> Result<(String, String), String> {
    let parsed = parse_reference(text)?;
    if parsed.digest.is_some() {
        return Err("A tag is a name, not a digest. Leave out the @sha256 part.".into());
    }
    Ok((parsed.repository, parsed.tag.unwrap_or_else(|| "latest".to_string())))
}

/// `repository:tag` for a tag target, as the image list shows it.
pub fn tag_reference(text: &str) -> Result<String, String> {
    tag_target(text).map(|(repository, tag)| format!("{repository}:{tag}"))
}

/// A file name to offer when saving images: `nginx-1.27.tar` for one tag, `images-3.tar` for several.
pub fn archive_name(images: &[String]) -> String {
    fn safe(text: &str) -> String {
        let mut out = String::new();
        for c in text.chars() {
            let c = if c.is_ascii_alphanumeric() || matches!(c, '.' | '_') { c } else { '-' };
            if c == '-' && out.ends_with('-') {
                continue;
            }
            out.push(c);
        }
        out.trim_matches(['-', '.']).chars().take(80).collect()
    }
    let name = match images {
        [] => String::new(),
        [one] => {
            let reference = one.rsplit_once('/').map_or(one.as_str(), |(_, last)| last);
            if reference.starts_with("sha256:") { format!("image-{}", crate::short_id(reference)) } else { safe(reference) }
        }
        many => format!("images-{}", many.len()),
    };
    if name.is_empty() { "image.tar".to_string() } else { format!("{name}.tar") }
}

// ---------- Background jobs ----------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ImageJobKind {
    /// docker pull of one reference.
    #[default]
    Pull,
    /// docker save of one or more images into a TAR file.
    Save,
    /// docker load of a TAR file.
    Load,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ImageJobState {
    #[default]
    Running,
    Done,
    Failed,
    Cancelled,
}

/// A long image operation. The backend owns it, so it goes on when the window navigates elsewhere; the window gets a
/// fresh snapshot on `events::IMAGE_JOB` whenever it moves on, and can ask for all of them again.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImageJob {
    pub id: String,
    pub kind: ImageJobKind,
    pub context: String,
    pub endpoint: String,
    /// The reference being pulled, or the file name of the archive.
    pub subject: String,
    /// What it is doing now, such as "Downloading" or "Writing".
    pub status: String,
    /// Bytes done so far: downloaded, written or sent.
    pub current: u64,
    /// Bytes expected; 0 while that is not known.
    pub total: u64,
    pub layers: u32,
    pub layers_done: u32,
    pub state: ImageJobState,
    /// Why it failed, in the engine's words.
    pub error: String,
    /// The outcome of a finished job: where an archive was saved, or which images a load added.
    pub detail: String,
    /// The archive file of a save or a load.
    pub path: String,
    /// Unix seconds.
    pub started: i64,
    pub finished: i64,
}

impl ImageJob {
    pub fn running(&self) -> bool {
        self.state == ImageJobState::Running
    }

    /// The share that is done, 0 to 100, when the total is known.
    pub fn percent(&self) -> Option<f64> {
        match self.state {
            ImageJobState::Done => Some(100.0),
            _ if self.total > 0 => Some((self.current as f64 / self.total as f64 * 100.0).clamp(0.0, 100.0)),
            _ => None,
        }
    }
}

// ---------- Pins ----------

/// An image the app's prune leaves alone. It is identified by the image ID, which no later pull or retag can change.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ImagePin {
    /// The image ID, `sha256:…`.
    pub id: String,
    /// The name it had when it was pinned, to recognise it by.
    pub label: String,
    /// Unix seconds.
    pub pinned: i64,
}

/// The image ID the way the engine writes it, so pins and listings compare equal.
pub fn normalize_image_id(id: &str) -> String {
    let id = id.trim().to_ascii_lowercase();
    if id.is_empty() || id.contains(':') { id } else { format!("sha256:{id}") }
}

/// What the app's prune did. `kept` counts the images that would have gone if they had not been pinned.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImagePrune {
    pub reclaimed: u64,
    pub deleted: u32,
    pub kept: u32,
    /// The reclaimed space is the sum of what the removed images own alone, not a figure the engine reported.
    pub estimated: bool,
    /// Images the engine would not remove for a reason other than being in use, with its words.
    pub failed: Vec<String>,
}

/// The outcome of adding a tag to an image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Retagged {
    pub tagged: String,
    /// The old tag that was taken off again, when asked.
    pub removed: Option<String>,
    /// The tag was added, but something after it did not work.
    pub warning: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_are_read_like_the_engine_does() {
        let ok = |text: &str| parse_reference(text).unwrap();
        assert_eq!(ok("nginx").reference(), "nginx");
        assert_eq!(ok("nginx:1.27").tag.as_deref(), Some("1.27"));
        assert_eq!(ok("localhost:5000/app").repository, "localhost:5000/app");
        assert_eq!(ok("localhost:5000/app:2").tag.as_deref(), Some("2"));
        assert_eq!(ok("GHCR.io/team/app").repository, "GHCR.io/team/app");
        assert_eq!(ok("registry.example:5000/a/b_c.d__e--f:v1.2-rc").tag.as_deref(), Some("v1.2-rc"));
        let digest = format!("alpine@sha256:{}", "ab".repeat(32));
        assert_eq!(ok(&digest).digest.as_deref(), Some(format!("sha256:{}", "ab".repeat(32)).as_str()));
        assert_eq!(ok("[::1]:5000/app").repository, "[::1]:5000/app");
        assert_eq!(ok(" nginx:latest ").reference(), "nginx:latest");
    }

    #[test]
    fn mistakes_in_a_reference_are_explained() {
        for bad in ["", "   ", "my image", "Nginx", "library/Nginx", "nginx:", "nginx:-1", "nginx:a b", "a//b", "ghcr.io/Team/app", "-a", "a-", "a..b", "a._b", "ghcr.io:port/a", "app@sha256:xyz", "app@sha256:abcd", ":tag"] {
            assert!(parse_reference(bad).is_err(), "{bad:?} should be refused");
        }
        assert_eq!(parse_reference("Nginx").unwrap_err(), "Repository names are lowercase.");
        assert!(parse_reference(&format!("a:{}", "t".repeat(129))).is_err());
        assert!(parse_reference(&format!("a:{}", "t".repeat(128))).is_ok());
    }

    #[test]
    fn a_new_tag_defaults_to_latest_and_never_takes_a_digest() {
        assert_eq!(tag_target("team/app").unwrap(), ("team/app".to_string(), "latest".to_string()));
        assert_eq!(tag_reference("localhost:5000/app:2").unwrap(), "localhost:5000/app:2");
        assert!(tag_target(&format!("app@sha256:{}", "0".repeat(64))).unwrap_err().contains("not a digest"));
    }

    #[test]
    fn archives_are_named_after_their_images() {
        assert_eq!(archive_name(&["nginx:1.27".into()]), "nginx-1.27.tar");
        assert_eq!(archive_name(&["ghcr.io/acme/shop-api:2.4.1".into()]), "shop-api-2.4.1.tar");
        assert_eq!(archive_name(&["sha256:0123456789abcdef0123".into()]), "image-0123456789ab.tar");
        assert_eq!(archive_name(&["a".into(), "b".into(), "c".into()]), "images-3.tar");
        assert_eq!(archive_name(&[]), "image.tar");
        assert_eq!(archive_name(&["..:..".into()]), "image.tar");
    }

    #[test]
    fn image_ids_compare_regardless_of_case_and_prefix() {
        assert_eq!(normalize_image_id(" SHA256:ABCD "), "sha256:abcd");
        assert_eq!(normalize_image_id("abcd"), "sha256:abcd");
        assert_eq!(normalize_image_id(""), "");
    }

    #[test]
    fn a_job_reports_its_share_only_when_the_size_is_known() {
        let mut job = ImageJob { current: 50, total: 200, ..Default::default() };
        assert_eq!(job.percent(), Some(25.0));
        job.total = 0;
        assert_eq!(job.percent(), None);
        job.state = ImageJobState::Done;
        assert_eq!(job.percent(), Some(100.0));
    }
}
