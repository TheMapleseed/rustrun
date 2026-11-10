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
        // C `libcrun_status_write_exec_fifo`: open WRONLY, unlink, then write.
        // Presence of exec.fifo is what `resolve_state` uses for `created`.
        let mut f = OpenOptions::new()
            .write(true)
            .open(&fifo)
            .map_err(|e| Error::Message(format!("open exec.fifo: {e}")))?;
        std::fs::remove_file(&fifo)
            .map_err(|e| Error::Message(format!("unlink exec.fifo: {e}")))?;
        f.write_all(&[0])
            .map_err(|e| Error::Message(format!("write exec.fifo: {e}")))?;

        // C: poststart failures fail start and force-delete the container.
        let config_path = dir.join("config.json");
        if let Ok(json) = std::fs::read_to_string(&config_path) {
            if let Ok(spec) = crate::oci_spec::Spec::from_json(&json) {
                let stdin =
                    crate::hooks::hook_state_json(&spec, id, status.pid, &status.bundle, "running");
                if let Err(e) = crate::hooks::run_named_hooks(
                    spec.hooks.as_ref(),
                    "poststart",
                    false,
                    Some(std::path::Path::new(&status.bundle)),
                    &stdin,
                    spec.annotations.as_ref(),
                ) {
                    let _ = self.delete(id, true);
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}
