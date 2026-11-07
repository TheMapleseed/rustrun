//! OCI `start` — open `exec.fifo` for writing so the create child can proceed.

use std::fs::OpenOptions;
use std::io::Write;

use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;
use crate::status::{ContainerState, exec_fifo_path, resolve_state};

impl RuntimeContext {
    /// OCI `start`: wake the created container by writing to `exec.fifo`.
    pub fn start(&self, id: &str) -> Result<()> {
        let store = self.store();
        let status = store.read_status(id)?;
        let state = resolve_state(&store, id, &status);
        if !matches!(state, ContainerState::Created) {
            return Err(Error::Message(format!(
                "cannot start a container that is not in `created` state: `{id}` is `{}`",
                state.as_str()
            )));
        }
        let dir = store.state_dir(id)?;
        let fifo = exec_fifo_path(&dir);
        let mut f = OpenOptions::new()
            .write(true)
            .open(&fifo)
            .map_err(|e| Error::Message(format!("open exec.fifo: {e}")))?;
        f.write_all(b"0")
            .map_err(|e| Error::Message(format!("write exec.fifo: {e}")))?;

        // Best-effort poststart: load config from state dir if present.
        let config_path = dir.join("config.json");
        if let Ok(json) = std::fs::read_to_string(&config_path) {
            if let Ok(spec) = crate::oci_spec::Spec::from_json(&json) {
                let stdin =
                    crate::hooks::hook_state_json(&spec, id, status.pid, &status.bundle, "running");
                let _ = crate::hooks::run_named_hooks(
                    spec.hooks.as_ref(),
                    "poststart",
                    true,
                    Some(std::path::Path::new(&status.bundle)),
                    &stdin,
                    spec.annotations.as_ref(),
                );
            }
        }
        Ok(())
    }
}
