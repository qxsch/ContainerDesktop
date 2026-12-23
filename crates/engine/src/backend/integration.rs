//! Makes the bundled engine the one the `docker` CLI uses: a Docker context that points at its endpoint (the relay's
//! pipe on Windows, the forwarded socket on macOS),
//! and the folder with the `compose` and `buildx` plugins in the CLI's configuration.

use crate::contexts::{self, config_dir};
use serde_json::{json, Value};
use std::path::Path;

/// The Docker context of the bundled engine.
pub const CONTEXT: &str = "container-desktop";
/// Adds `dir` to `cliPluginsExtraDirs`. Returns whether the configuration changed.
fn add_plugin_dir(config: &mut Value, dir: &str) -> bool {
    let Some(map) = config.as_object_mut() else { return false };
    let dirs = map.entry("cliPluginsExtraDirs").or_insert_with(|| json!([]));
    let Some(list) = dirs.as_array_mut() else { return false };
    if list.iter().filter_map(Value::as_str).any(|d| d.eq_ignore_ascii_case(dir)) {
        return false;
    }
    list.push(json!(dir));
    true
}

/// Makes `name` the context the CLI uses. Returns whether the configuration changed.
fn set_current_context(config: &mut Value, name: &str) -> bool {
    let Some(map) = config.as_object_mut() else { return false };
    if map.get("currentContext").and_then(Value::as_str) == Some(name) {
        return false;
    }
    map.insert("currentContext".to_string(), json!(name));
    true
}

fn read_config(path: &Path) -> std::io::Result<Value> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(json!({})),
        Ok(text) => serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{} is not valid JSON: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e),
    }
}

/// Edits `config.json`: registers the plugin folder and, when `adopt` is set, makes the bundled engine the
/// current context. A copy of the original file is kept the first time it is changed.
fn update_config(path: &Path, plugin_dir: Option<&str>, adopt: bool) -> std::io::Result<()> {
    let mut config = read_config(path)?;
    if !config.is_object() {
        return Ok(());
    }
    let mut changed = false;
    if let Some(dir) = plugin_dir {
        changed |= add_plugin_dir(&mut config, dir);
    }
    if adopt {
        changed |= set_current_context(&mut config, CONTEXT);
    }
    if !changed {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let backup = path.with_file_name("config.json.cd-backup");
    if path.is_file() && !backup.exists() {
        let _ = std::fs::copy(path, &backup);
    }
    let text = serde_json::to_string_pretty(&config).map_err(std::io::Error::other)?;
    std::fs::write(path, text)
}

/// Sets the `docker` CLI up for the bundled engine at `endpoint`. `adopt` also makes it the CLI's current context;
/// the caller sets that once, so a later choice of the user for another engine is respected.
pub fn apply(endpoint: &str, description: &str, plugin_dir: Option<&Path>, adopt: bool) -> std::io::Result<()> {
    contexts::write_context(CONTEXT, description, endpoint)?;
    let plugin_dir = plugin_dir.filter(|d| d.is_dir()).map(|d| d.to_string_lossy().to_string());
    update_config(&config_dir().join("config.json"), plugin_dir.as_deref(), adopt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_the_plugin_folder_once() {
        let mut config = json!({ "auths": {}, "cliPluginsExtraDirs": ["C:\\other"] });
        assert!(add_plugin_dir(&mut config, r"C:\Program Files\Container Desktop\bin\cli-plugins"));
        assert!(!add_plugin_dir(&mut config, r"c:\program files\container desktop\bin\cli-plugins"));
        assert_eq!(config["cliPluginsExtraDirs"].as_array().unwrap().len(), 2);
        assert!(config["auths"].is_object());

        let mut fresh = json!({});
        assert!(add_plugin_dir(&mut fresh, "x"));
        assert_eq!(fresh["cliPluginsExtraDirs"], json!(["x"]));
    }

    #[test]
    fn switches_the_current_context() {
        let mut config = json!({ "currentContext": "rancher-desktop" });
        assert!(set_current_context(&mut config, CONTEXT));
        assert!(!set_current_context(&mut config, CONTEXT));
        assert_eq!(config["currentContext"], CONTEXT);
    }

    #[test]
    fn edits_the_file_and_keeps_a_backup_of_the_original() {
        let dir = std::env::temp_dir().join(format!("cd-config-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, "\u{feff}{\"credsStore\":\"wincred\",\"currentContext\":\"default\"}").unwrap();

        update_config(&path, Some("C:\\plugins"), true).unwrap();
        let edited: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(edited["credsStore"], "wincred");
        assert_eq!(edited["currentContext"], CONTEXT);
        assert_eq!(edited["cliPluginsExtraDirs"], json!(["C:\\plugins"]));
        let backup = std::fs::read_to_string(dir.join("config.json.cd-backup")).unwrap();
        assert!(backup.contains("\"default\""));

        let before = std::fs::read_to_string(&path).unwrap();
        update_config(&path, Some("C:\\plugins"), false).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        std::fs::write(&path, "not json").unwrap();
        assert!(update_config(&path, Some("C:\\plugins"), true).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
