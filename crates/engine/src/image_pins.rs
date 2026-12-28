//! The images the app's prune leaves alone. Pins are kept per engine, by the immutable image ID, in one small JSON file.

use anyhow::{anyhow, Context, Result};
use cd_models::{normalize_image_id, ImagePin};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const VERSION: u32 = 1;

/// Pins are read, changed and written back as a whole, so changes from different commands queue up.
static WRITING: Mutex<()> = Mutex::new(());

#[derive(Serialize, Deserialize, Default)]
struct PinFile {
    version: u32,
    engines: BTreeMap<String, Vec<ImagePin>>,
}

pub struct PinStore {
    path: PathBuf,
}

impl PinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A missing file means nothing is pinned yet. A file that cannot be read is an error and never an empty list, so
    /// that a damaged file cannot make a prune delete pinned images.
    fn read(&self) -> Result<PinFile> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PinFile { version: VERSION, ..Default::default() }),
            Err(e) => return Err(anyhow!("The pinned images list {} could not be read: {e}", self.path.display())),
        };
        let file: PinFile = serde_json::from_slice(&bytes)
            .map_err(|e| anyhow!("The pinned images list {} is damaged ({e}). Nothing was changed; fix or remove the file.", self.path.display()))?;
        if file.version > VERSION {
            return Err(anyhow!("The pinned images list {} was written by a newer version of the app.", self.path.display()));
        }
        Ok(file)
    }

    fn write(&self, file: &PinFile) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("Could not create {}", dir.display()))?;
        }
        let mut file = PinFile { version: VERSION, engines: file.engines.clone() };
        file.engines.retain(|_, pins| !pins.is_empty());
        let mut temp = self.path.clone().into_os_string();
        temp.push(".tmp");
        let temp = PathBuf::from(temp);
        std::fs::write(&temp, serde_json::to_vec_pretty(&file)?).with_context(|| format!("Could not write {}", temp.display()))?;
        std::fs::rename(&temp, &self.path).with_context(|| format!("Could not replace {}", self.path.display()))
    }

    pub fn list(&self, engine: &str) -> Result<Vec<ImagePin>> {
        let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self.read()?.engines.remove(engine).unwrap_or_default())
    }

    pub fn ids(&self, engine: &str) -> Result<HashSet<String>> {
        Ok(self.list(engine)?.into_iter().map(|pin| pin.id).collect())
    }

    /// Pins the image; pinning it again changes nothing. Returns the engine's pins.
    pub fn pin(&self, engine: &str, id: &str, label: &str, now: i64) -> Result<Vec<ImagePin>> {
        let id = normalize_image_id(id);
        if id.is_empty() {
            return Err(anyhow!("There is no image to pin."));
        }
        let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let mut file = self.read()?;
        let pins = file.engines.entry(engine.to_string()).or_default();
        if !pins.iter().any(|p| p.id == id) {
            pins.push(ImagePin { id, label: label.trim().to_string(), pinned: now });
            self.write(&file)?;
        }
        Ok(file.engines.remove(engine).unwrap_or_default())
    }

    pub fn unpin(&self, engine: &str, id: &str) -> Result<Vec<ImagePin>> {
        let id = normalize_image_id(id);
        let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let mut file = self.read()?;
        if let Some(pins) = file.engines.get_mut(engine) {
            let before = pins.len();
            pins.retain(|p| p.id != id);
            if pins.len() != before {
                self.write(&file)?;
            }
        }
        Ok(file.engines.remove(engine).unwrap_or_default())
    }

    /// Drops the pins of images the engine no longer has, so a later image that gets the same ID by chance is not
    /// protected by a pin from long ago. `present` must come from a successful listing of the engine's images.
    pub fn forget_missing(&self, engine: &str, present: &HashSet<String>) -> Result<usize> {
        let _guard = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let mut file = self.read()?;
        let Some(pins) = file.engines.get_mut(engine) else { return Ok(0) };
        let before = pins.len();
        pins.retain(|p| present.contains(&p.id));
        let dropped = before - pins.len();
        if dropped > 0 {
            self.write(&file)?;
        }
        Ok(dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> PinStore {
        let dir = std::env::temp_dir().join(format!("cd-pins-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        PinStore::new(dir.join("image-pins.json"))
    }

    #[test]
    fn pins_are_kept_per_engine_by_image_id() {
        let store = store("per-engine");
        assert!(store.list("default").unwrap().is_empty());
        store.pin("default", "sha256:AAAA", "nginx:1.27", 10).unwrap();
        store.pin("default", "aaaa", "again", 20).unwrap();
        store.pin("desktop-linux", "sha256:bbbb", "redis", 30).unwrap();
        let pins = store.list("default").unwrap();
        assert_eq!(pins, vec![ImagePin { id: "sha256:aaaa".into(), label: "nginx:1.27".into(), pinned: 10 }]);
        assert_eq!(store.ids("desktop-linux").unwrap(), HashSet::from(["sha256:bbbb".to_string()]));
        // A new store on the same file sees them: they survive a restart.
        let reopened = PinStore::new(store.path());
        assert_eq!(reopened.list("default").unwrap().len(), 1);
        reopened.unpin("default", "SHA256:AAAA").unwrap();
        assert!(reopened.list("default").unwrap().is_empty());
        assert_eq!(reopened.list("desktop-linux").unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(store.path().parent().unwrap());
    }

    #[test]
    fn a_damaged_file_is_an_error_and_is_left_alone() {
        let store = store("damaged");
        std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
        std::fs::write(store.path(), b"{ not json").unwrap();
        assert!(store.list("default").unwrap_err().to_string().contains("damaged"));
        assert!(store.pin("default", "sha256:aaaa", "x", 1).is_err());
        assert_eq!(std::fs::read(store.path()).unwrap(), b"{ not json");
        let _ = std::fs::remove_dir_all(store.path().parent().unwrap());
    }

    #[test]
    fn pins_of_vanished_images_are_dropped() {
        let store = store("forget");
        store.pin("default", "sha256:aaaa", "a", 1).unwrap();
        store.pin("default", "sha256:bbbb", "b", 2).unwrap();
        let present = HashSet::from(["sha256:bbbb".to_string()]);
        assert_eq!(store.forget_missing("default", &present).unwrap(), 1);
        assert_eq!(store.ids("default").unwrap(), present);
        assert_eq!(store.forget_missing("other", &present).unwrap(), 0);
        let _ = std::fs::remove_dir_all(store.path().parent().unwrap());
    }
}
