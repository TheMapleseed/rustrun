//! Runtime `mounts add|remove` against a live container.

use std::fs;
use std::path::Path;

use crun_oci_spec::Mount;

use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;

impl RuntimeContext {
    /// Add mounts from an OCI mounts JSON file into a running/created container.
    ///
    /// `file` is a JSON array of OCI `Mount` objects (same shape as
    /// `config.json` `mounts`).
    pub fn mounts_add(&self, id: &str, file: &str) -> Result<()> {
        let status = self.store().read_status(id)?;
        let mounts = load_mounts_file(file)?;
        crun_linux::make_runtime_mounts(status.pid as i32, &mounts)
            .map_err(|e| Error::Message(e.to_string()))?;
        crun_linux::restrict_mounts_in_container(status.pid as i32, &mounts)
            .map_err(|e| Error::Message(e.to_string()))?;
        Ok(())
    }

    /// Remove (umount) destinations listed in an OCI mounts JSON file.
    pub fn mounts_remove(&self, id: &str, file: &str) -> Result<()> {
        let status = self.store().read_status(id)?;
        let mounts = load_mounts_file(file)?;
        crun_linux::destroy_runtime_mounts(status.pid as i32, &mounts)
            .map_err(|e| Error::Message(e.to_string()))?;
        Ok(())
    }
}

fn load_mounts_file(file: &str) -> Result<Vec<Mount>> {
    let path = Path::new(file);
    let text = fs::read_to_string(path)
        .map_err(|e| Error::Message(format!("read mounts file `{}`: {e}", path.display())))?;
    let mounts: Vec<Mount> = serde_json::from_str(&text)
        .map_err(|e| Error::Message(format!("parse mounts file `{}`: {e}", path.display())))?;
    if mounts.is_empty() {
        return Err(Error::Message(
            "mounts file must contain a non-empty JSON array".into(),
        ));
    }
    Ok(mounts)
}
