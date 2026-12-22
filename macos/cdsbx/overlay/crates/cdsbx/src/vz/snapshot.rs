//! Templates: a VM that `cdsbx-vmm` saved once its guest was quiescent, before it attached a project, a working disk
//! or a workload. A template directory holds [`KEY_FILE`], [`DESCRIPTION_FILE`] and [`OPENVMM_DIR`] with the saved
//! state and the VM's machine identity, which a restore presents again.

use super::{process::Exited, vm::VmDir};
use anyhow::{ensure, Context, Result};
use nvx::host::runtime::RuntimeIdentity;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::File::options().write(true).create(true).truncate(true).mode(0o600).open(path)?.write_all(bytes)?;
    Ok(())
}

pub const KEY_FILE: &str = "key.json";
pub const DESCRIPTION_FILE: &str = "snapshot.json";
/// The saved VM: `state.vzvmsave` and `machine.id`.
pub const OPENVMM_DIR: &str = "vz";
pub(crate) const STATE_FILE: &str = "state.vzvmsave";
pub(crate) const MACHINE_ID_FILE: &str = "machine.id";

/// What a restore must match: the runtime, and the VM's processors, memory and disk geometry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotKey {
    pub(crate) runtime: RuntimeIdentity,
    pub(crate) processors: u32,
    pub(crate) memory_mib: u64,
    pub(crate) image_bytes: u64,
    pub(crate) scratch_bytes: u64,
}

impl SnapshotKey {
    pub fn runtime(&self) -> &RuntimeIdentity {
        &self.runtime
    }
}

/// What a capture records once its VM saved itself.
#[derive(Debug, Clone)]
pub struct CaptureContext {
    pub(crate) key: SnapshotKey,
}

pub struct Snapshot {
    dir: PathBuf,
    key: SnapshotKey,
}

impl Snapshot {
    pub fn open(dir: &Path) -> Result<Self> {
        let key: SnapshotKey = serde_json::from_slice(&fs::read(dir.join(KEY_FILE)).context("reading the template key")?)
            .context("invalid template key")?;
        for name in [STATE_FILE, MACHINE_ID_FILE] {
            let path = dir.join(OPENVMM_DIR).join(name);
            ensure!(path.is_file(), "the template lacks {}", path.display());
        }
        Ok(Self { dir: dir.to_path_buf(), key })
    }

    pub fn key(&self) -> &SnapshotKey {
        &self.key
    }

    /// The saved VM, which `cdsbx-vmm` restores.
    pub(crate) fn state_dir(&self) -> PathBuf {
        self.dir.join(OPENVMM_DIR)
    }
}

/// Checks that the capture VM saved itself and records what a restore must match.
pub fn finish_capture(dir: &VmDir, context: &CaptureContext, _exited: &Exited) -> Result<()> {
    let report = super::vm::read_report(&dir.path().join("outcome.json"))?.context("the capture VM left no outcome")?;
    ensure!(
        report.category.as_deref() == Some("captured") && report.status_code == Some(0),
        "the capture VM did not save itself: {report:?}"
    );
    Snapshot::state_files(dir.path())?;
    write_private(&dir.path().join(KEY_FILE), &serde_json::to_vec_pretty(&context.key)?)?;
    write_private(
        &dir.path().join(DESCRIPTION_FILE),
        &serde_json::to_vec_pretty(&serde_json::json!({
            "hypervisor": "Virtualization.framework",
            "processors": context.key.processors,
            "memoryMiB": context.key.memory_mib,
        }))?,
    )?;
    Ok(())
}

impl Snapshot {
    fn state_files(dir: &Path) -> Result<()> {
        for name in [STATE_FILE, MACHINE_ID_FILE] {
            let path = dir.join(OPENVMM_DIR).join(name);
            ensure!(path.is_file(), "the capture did not write {}", path.display());
        }
        Ok(())
    }
}
