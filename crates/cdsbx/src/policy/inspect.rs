//! Opt-in, per-sandbox HTTPS rules. No authority exists for an ordinary CONNECT tunnel.
#[cfg(test)]
mod tests;
mod tls;
mod transfer;

use super::{check_len, domain, http, Action, BrokerProtocol, BrokerRule};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) use tls::Authority;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Inspection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<Headers>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git: Option<Git>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inject: Option<Inject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<Content>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Headers {
    pub require: BTreeMap<String, String>,
    pub deny: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Git {
    pub repositories: Vec<String>,
    pub operations: Vec<Operation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Fetch,
    Push,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inject {
    /// The name of a credential the host defines, never a secret.
    pub credential: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Content {
    #[serde(alias = "max_upload_bytes")]
    pub max_upload_bytes: u64,
    #[serde(alias = "max_download_bytes")]
    pub max_download_bytes: u64,
    #[serde(alias = "upload_types")]
    pub upload_types: Vec<String>,
    #[serde(alias = "download_types")]
    pub download_types: Vec<String>,
    #[serde(alias = "block_executables")]
    pub block_executables: bool,
}

impl Default for Content {
    fn default() -> Self {
        Self {
            max_upload_bytes: 4 * 1024 * 1024,
            max_download_bytes: 16 * 1024 * 1024,
            upload_types: vec![],
            download_types: vec![],
            block_executables: true,
        }
    }
}

const METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];
const MAX_NAMES: usize = 16;
const FORWARDED: &[&str] = &[
    "accept",
    "user-agent",
    "cache-control",
    "git-protocol",
    "content-type",
];

fn safe_path(path: &str) -> bool {
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-~".contains(&b))
        && http::canonical_path(path).as_deref() == Some(path)
}

fn media_type(value: &str) -> bool {
    let token = |s: &str| {
        (1..=127).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    };
    value
        .split_once('/')
        .is_some_and(|(t, sub)| token(t) && token(sub))
}

pub(super) fn validate(rule: &BrokerRule) -> Result<()> {
    let inspection = rule.inspection.as_ref().context("inspection not enabled")?;
    ensure!(
        rule.action == Action::Allow && rule.protocol == Some(BrokerProtocol::Https),
        "inspect needs an HTTPS allow rule"
    );
    ensure!(
        !rule.domains.is_empty()
            && rule
                .domains
                .iter()
                .all(|d| domain(d) && *d == d.to_ascii_lowercase()),
        "inspection needs exact lowercase DNS names"
    );
    ensure!(
        rule.domains.len() <= MAX_NAMES,
        "at most {MAX_NAMES} inspected DNS names per sandbox"
    );
    ensure!(
        rule.methods.iter().all(|m| METHODS.contains(&m.as_str())),
        "unsupported inspection method"
    );
    for pattern in &rule.paths {
        http::check_pattern(pattern)?;
    }
    if let Some(headers) = &inspection.headers {
        check_len(headers.require.len() + headers.deny.len(), "headers")?;
        let mut names = BTreeSet::new();
        for (name, value) in &headers.require {
            let lower = name.to_ascii_lowercase();
            ensure!(
                FORWARDED.contains(&lower.as_str()) && names.insert(lower)
                    && (1..=1024).contains(&value.len()) && value == value.trim()
                    && value.bytes().all(|b| (0x20..0x7f).contains(&b)),
                "headers.require needs distinct non-secret request headers with exact printable values"
            );
        }
        for name in &headers.deny {
            ensure!(
                (1..=128).contains(&name.len())
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !name.eq_ignore_ascii_case("host")
                    && names.insert(name.to_ascii_lowercase()),
                "invalid, duplicate or conflicting headers.deny entry"
            );
        }
    }
    if let Some(git) = &inspection.git {
        check_len(git.repositories.len(), "git.repositories")?;
        ensure!(
            !git.repositories.is_empty()
                && !git.operations.is_empty()
                && git.operations.len() <= 2
                && rule
                    .methods
                    .iter()
                    .all(|m| matches!(m.as_str(), "GET" | "POST")),
            "git needs repositories, fetch and/or push, and only GET/POST"
        );
        for repo in &git.repositories {
            ensure!(
                repo.len() <= 1024
                    && repo.ends_with(".git")
                    && safe_path(&format!("/{repo}"))
                    && !repo.split('/').any(|part| part.starts_with('.')),
                "git.repositories needs exact relative names such as team/project.git"
            );
        }
    }
    if let Some(content) = &inspection.content {
        const MAX: u64 = 64 * 1024 * 1024;
        ensure!(
            content.max_upload_bytes <= MAX && content.max_download_bytes <= MAX,
            "inspection body limits cannot exceed 64 MiB"
        );
        for types in [&content.upload_types, &content.download_types] {
            check_len(types.len(), "content types")?;
            ensure!(
                types.iter().all(|t| media_type(t)),
                "use exact MIME types without parameters"
            );
        }
    }
    if let Some(inject) = &inspection.inject {
        cdsbx_spec::credential::check_name(&inject.credential)
            .map_err(anyhow::Error::msg)
            .context("inject needs the name of a credential")?;
        ensure!(
            rule.ports.iter().all(|p| p.first == 443 && p.last == 443)
                && !rule.private
                && inspection.git.is_none(),
            "inject needs public DNS names on port 443 and no git"
        );
    }
    Ok(())
}

pub(super) fn simulate(rule: &BrokerRule, method: &str, path: &str) -> Result<()> {
    check_route(rule, method, path, None)
}

fn check_route(rule: &BrokerRule, method: &str, target: &str, mime: Option<&str>) -> Result<()> {
    let inspection = rule.inspection.as_ref().context("inspection not enabled")?;
    let path = http::canonical_path(target);
    ensure!(
        path.as_deref().is_some_and(|path| rule.paths.is_empty()
            || rule
                .paths
                .iter()
                .any(|p| http::pattern_matches(p, path, false)))
            && !target.contains(['#', '\\'])
            && target.bytes().all(|b| b.is_ascii_graphic())
            && METHODS.contains(&method)
            && (rule.methods.is_empty() || rule.methods.iter().any(|m| m == method)),
        "inspection method or path denied"
    );
    if let Some(git) = &inspection.git {
        ensure!(
            git.permits(method, target, mime),
            "Git operation or repository denied"
        );
    }
    Ok(())
}

impl Git {
    fn permits(&self, method: &str, target: &str, mime: Option<&str>) -> bool {
        self.operations.iter().any(|op| {
            let service = match op {
                Operation::Fetch => "git-upload-pack",
                Operation::Push => "git-receive-pack",
            };
            let suffix = match method {
                "GET" => format!("/info/refs?service={service}"),
                "POST" if mime.is_none_or(|m| m == format!("application/x-{service}-request")) => {
                    format!("/{service}")
                }
                _ => return false,
            };
            target
                .strip_prefix('/')
                .and_then(|t| t.strip_suffix(&suffix))
                .is_some_and(|repo| self.repositories.iter().any(|r| r == repo))
        })
    }
}
