//! The registry bridge. Credentials only travel towards the backend, never in a response.

use serde::{Deserialize, Serialize};

pub const HUB: &str = "docker.io";
pub const PRESETS: [(&str, &str, &str); 4] = [
    (HUB, "Docker Hub", "library"),
    ("ghcr.io", "GitHub Container Registry", "devcontainers"),
    ("mcr.microsoft.com", "Microsoft Artifact Registry", ""),
    ("quay.io", "Quay.io", "prometheus"),
];

#[derive(Serialize, Deserialize)]
pub enum Request {
    Status,
    Login {
        username: String,
        secret: String,
    },
    Logout,
    UseDocker,
    Health,
    Repositories {
        namespace: String,
        cursor: String,
    },
    Tags {
        repository: String,
        after: String,
    },
    Inspect {
        repository: String,
        reference: String,
    },
    Referrers {
        repository: String,
        digest: String,
    },
    Files {
        repository: String,
        digest: String,
        path: Option<String>,
    },
    Filesystem {
        repository: String,
        layers: Vec<String>,
    },
    Pull {
        repository: String,
        tag: String,
    },
    Push {
        id: String,
        repository: String,
        tag: String,
    },
    Mirrors {
        save: Option<Vec<String>>,
    },
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Listing {
    pub items: Vec<String>,
    pub next: Option<String>,
    pub note: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Descriptor {
    pub digest: String,
    pub label: String,
    pub size: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub digest: String,
    pub manifest: String,
    pub config: Option<String>,
    pub platforms: Vec<Descriptor>,
    pub layers: Vec<Descriptor>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct File {
    pub path: String,
    pub size: u64,
    pub kind: String,
    pub readable: bool,
    /// Index in the requested layers, for fetching the visible file's contents.
    pub layer: usize,
}

#[derive(Serialize, Deserialize)]
pub enum Response {
    Status(String),
    Message(String),
    Repositories(Listing),
    Tags(Listing),
    Inspect(Manifest),
    Referrers(Vec<Descriptor>, String),
    Files(Vec<File>),
    Preview(String),
    Mirrors(Vec<String>),
}

/// Docker treats a single-label prefix without a port as a Hub namespace, not a host.
pub fn valid_host(host: &str) -> bool {
    let name = match host.split_once(':') {
        Some((name, port)) if port.parse::<u16>().is_ok_and(|n| n > 0 && n.to_string() == port) => name,
        Some(_) => return false,
        None if host.contains('.') || host == "localhost" => host,
        None => return false,
    };
    name.len() <= 253
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

pub fn valid_repository(repo: &str) -> bool {
    repo.len() <= 255
        && repo.split('/').all(|part| {
            let mut separator = None;
            for ch in part.bytes() {
                separator = match ch {
                    b'a'..=b'z' | b'0'..=b'9' => Some(0),
                    b'.' | b'_' | b'-' if separator == Some(0) => Some(ch),
                    b'-' if separator == Some(b'-') => Some(b'-'),
                    b'_' if separator == Some(b'_') => Some(1),
                    _ => return false,
                };
            }
            separator == Some(0)
        })
}

pub fn valid_tag(tag: &str) -> bool {
    (1..=128).contains(&tag.len())
        && !tag.starts_with(['.', '-'])
        && tag.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn valid_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|d| d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_cannot_change_origin_or_path() {
        for host in ["docker.io", "localhost:5000", "my-registry.example.org:443"] {
            assert!(valid_host(host));
        }
        for host in ["priv", "a.io:0", "a.io:443/path", "a.io@b.io", "a..io", "https://a.io", "a.io?x"] {
            assert!(!valid_host(host));
        }
        assert!(valid_repository("team/image__name/sub-app.v2"));
        for repo in ["", "-foo", "team//x", "team/..", "a:b", "foo/%2e", "image?bar", "a_"] {
            assert!(!valid_repository(repo));
        }
        assert!(valid_tag("v1.0-rc_1"));
        assert!(!valid_tag("latest/other"));
    }
}
