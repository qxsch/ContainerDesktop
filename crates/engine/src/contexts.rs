//! Discovery of Docker contexts and endpoints (`~/.docker`), so the app follows whatever
//! engine the `docker` CLI would use: Docker Desktop, Rancher Desktop, plain Docker Engine, ...

use cd_models::ContextInfo;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub const DEFAULT_CONTEXT: &str = "default";
/// Pseudo-context: pick the first reachable engine automatically.
pub const AUTO: &str = "auto";

fn home_dir() -> PathBuf {
    #[cfg(windows)]
    let var = "USERPROFILE";
    #[cfg(not(windows))]
    let var = "HOME";
    std::env::var_os(var).map(PathBuf::from).unwrap_or_default()
}

pub fn config_dir() -> PathBuf {
    match std::env::var_os("DOCKER_CONFIG") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => home_dir().join(".docker"),
    }
}

pub fn default_endpoint() -> String {
    if let Ok(host) = std::env::var("DOCKER_HOST") {
        if !host.is_empty() {
            return host;
        }
    }
    #[cfg(windows)]
    {
        "npipe:////./pipe/docker_engine".to_string()
    }
    #[cfg(not(windows))]
    {
        "unix:///var/run/docker.sock".to_string()
    }
}

/// The context the `docker` CLI would use right now.
pub fn current_context() -> String {
    if let Ok(name) = std::env::var("DOCKER_CONTEXT") {
        if !name.is_empty() {
            return name;
        }
    }
    let config = config_dir().join("config.json");
    std::fs::read_to_string(config)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|v| v.get("currentContext").and_then(Value::as_str).map(str::to_string))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| DEFAULT_CONTEXT.to_string())
}

struct Meta {
    name: String,
    description: String,
    endpoint: String,
}

fn read_meta(path: &std::path::Path) -> Option<Meta> {
    let text = std::fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let name = v.get("Name")?.as_str()?.to_string();
    let description = v
        .pointer("/Metadata/Description")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let endpoint = v
        .pointer("/Endpoints/docker/Host")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Some(Meta { name, description, endpoint })
}

pub fn list_contexts() -> Vec<ContextInfo> {
    let current = current_context();
    let mut out = vec![ContextInfo {
        name: DEFAULT_CONTEXT.to_string(),
        endpoint: default_endpoint(),
        description: "Current DOCKER_HOST based configuration".to_string(),
        current: current == DEFAULT_CONTEXT,
    }];

    let meta_root = config_dir().join("contexts").join("meta");
    if let Ok(entries) = std::fs::read_dir(meta_root) {
        let mut found: Vec<Meta> = entries
            .flatten()
            .filter_map(|e| read_meta(&e.path().join("meta.json")))
            .filter(|m| !m.endpoint.is_empty() && m.name != DEFAULT_CONTEXT)
            .collect();
        found.sort_by(|a, b| a.name.cmp(&b.name));
        out.extend(found.into_iter().map(|m| ContextInfo {
            current: m.name == current,
            name: m.name,
            endpoint: m.endpoint,
            description: m.description,
        }));
    }
    out
}

/// Resolve a context name to its Docker endpoint.
pub fn endpoint_for(name: &str) -> Option<String> {
    if name == DEFAULT_CONTEXT {
        return Some(default_endpoint());
    }
    let hash = hex(&Sha256::digest(name.as_bytes()));
    let path = config_dir().join("contexts").join("meta").join(hash).join("meta.json");
    read_meta(&path)
        .filter(|m| m.name == name)
        .map(|m| m.endpoint)
        .filter(|e| !e.is_empty())
        .or_else(|| list_contexts().into_iter().find(|c| c.name == name).map(|c| c.endpoint))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Creates or updates a Docker context for an engine endpoint, the way `docker context create` does.
/// Returns whether the context file changed.
pub fn write_context(name: &str, description: &str, endpoint: &str) -> std::io::Result<bool> {
    let hash = hex(&Sha256::digest(name.as_bytes()));
    let dir = config_dir().join("contexts").join("meta").join(hash);
    let path = dir.join("meta.json");
    let meta = serde_json::json!({
        "Name": name,
        "Metadata": { "Description": description },
        "Endpoints": { "docker": { "Host": endpoint, "SkipTLSVerify": false } },
    });
    if std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).as_ref() == Some(&meta) {
        return Ok(false);
    }
    std::fs::create_dir_all(&dir)?;
    std::fs::write(&path, serde_json::to_string(&meta).map_err(std::io::Error::other)?)?;
    Ok(true)
}
