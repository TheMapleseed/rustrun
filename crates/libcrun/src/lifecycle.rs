//! Container delete / kill / pause / resume (pure Rust; hooks/cgroup destroy still incomplete).

use crun_cgroup::{self, CgroupError};
use crun_linux::{kill_cgroup_procs, kill_pid, parse_signal};
use libcrun_sys::rustix::process::Signal;

use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;
use crate::status::{ContainerState, StatusError, check_pid_valid, resolve_state};

impl From<crun_linux::SignalError> for Error {
    fn from(value: crun_linux::SignalError) -> Self {
        Error::Message(value.to_string())
    }
}

impl From<CgroupError> for Error {
    fn from(value: CgroupError) -> Self {
        Error::Message(value.to_string())
    }
}

impl RuntimeContext {
    /// Delete container state. With `force`, SIGKILL first when still alive.
    ///
    /// Not yet: full cgroup destroy retries on busy controllers.
    pub fn delete(&self, id: &str, force: bool) -> Result<()> {
        let store = self.store();
        let status = match store.read_status(id) {
            Ok(s) => s,
            Err(StatusError::NotFound(_)) if force => {
                // Force delete tolerates missing status; try removing the dir anyway.
                match store.delete_status(id) {
                    Ok(()) | Err(StatusError::NotFound(_)) => return Ok(()),
                    Err(e) => return Err(e.into()),
                }
            }
            Err(e) => return Err(e.into()),
        };

        let state = resolve_state(&store, id, &status);
        let mut force = force;
        if !force {
            match state {
                ContainerState::Stopped | ContainerState::Created => {
                    // Created is treated like force (C does the same).
                    if matches!(state, ContainerState::Created) {
                        force = true;
                    }
                }
                ContainerState::Running | ContainerState::Paused | ContainerState::Creating => {
                    return Err(Error::Message(format!(
                        "the container `{id}` is not in `created` or `stopped` state"
                    )));
                }
            }
        }

        if force {
            let _ = kill_pid(status.pid, Signal::KILL);
            if !status.cgroup_path.is_empty() {
                let _ = kill_cgroup_procs(&status.cgroup_path, Signal::KILL);
            }
        }

        let config_path = store.state_dir(id)?.join("config.json");
        if let Ok(json) = std::fs::read_to_string(&config_path) {
            if let Ok(spec) = crate::oci_spec::Spec::from_json(&json) {
                let stdin =
                    crate::hooks::hook_state_json(&spec, id, status.pid, &status.bundle, "stopped");
                let _ = crate::hooks::run_named_hooks(
                    spec.hooks.as_ref(),
                    "poststop",
                    true,
                    Some(std::path::Path::new(&status.bundle)),
                    &stdin,
                    spec.annotations.as_ref(),
                );
                let _ = crun_linux::destroy_intelrdt(
                    id,
                    spec.linux.as_ref().and_then(|l| l.intel_rdt.as_ref()),
                );
            }
        }

        if status.systemd_cgroup && !status.scope.is_empty() {
            let _ = crun_cgroup::destroy_systemd_scope(&status.scope, false);
        }
        if !status.cgroup_path.is_empty() {
            let _ = crun_cgroup::destroy_cgroup_path(&status.cgroup_path);
        }

        match store.delete_status(id) {
            Ok(()) => Ok(()),
            Err(StatusError::NotFound(_)) if force => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Signal the container init process.
    pub fn kill(&self, id: &str, signal: &str) -> Result<()> {
        let sig = parse_signal(signal)?;
        let status = self.store().read_status(id)?;
        match kill_pid(status.pid, sig) {
            Ok(()) => Ok(()),
            Err(crun_linux::SignalError::Kill(e)) if e == libcrun_sys::rustix::io::Errno::SRCH => {
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Signal all processes in the container cgroup, or init if no cgroup path.
    pub fn killall(&self, id: &str, signal: &str) -> Result<()> {
        let sig = parse_signal(signal)?;
        let status = self.store().read_status(id)?;
        if status.cgroup_path.is_empty() {
            return self.kill(id, signal);
        }
        match kill_cgroup_procs(&status.cgroup_path, sig) {
            Ok(()) => Ok(()),
            Err(crun_linux::SignalError::Message(_)) => {
                // Fall back to init if cgroup.procs is unavailable.
                self.kill(id, signal)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn require_running(&self, id: &str) -> Result<crate::status::StatusFile> {
        let status = self.store().read_status(id)?;
        if !check_pid_valid(&status) {
            return Err(Error::Message(format!(
                "the container `{id}` is not running"
            )));
        }
        Ok(status)
    }

    /// Freeze the container cgroup (OCI `pause`).
    pub fn pause(&self, id: &str) -> Result<()> {
        let status = self.require_running(id)?;
        crun_cgroup::pause(&status.cgroup_path)?;
        Ok(())
    }

    /// Thaw the container cgroup (OCI `resume` / C `unpause`).
    pub fn resume(&self, id: &str) -> Result<()> {
        let status = self.require_running(id)?;
        crun_cgroup::unpause(&status.cgroup_path)?;
        Ok(())
    }

    /// PIDs in the container cgroup (`recurse` walks sub-cgroups).
    pub fn read_pids(&self, id: &str, recurse: bool) -> Result<Vec<i32>> {
        let status = self.store().read_status(id)?;
        Ok(crun_cgroup::read_pids_from_path(
            &status.cgroup_path,
            recurse,
        )?)
    }

    /// Update cgroup resources from an OCI `linux.resources` JSON object.
    pub fn update_from_json(&self, id: &str, resources_json: &str) -> Result<()> {
        let resources = crun_oci_spec::LinuxResources::from_json(resources_json)
            .map_err(|e| Error::Message(format!("cannot parse resources: {e}")))?;
        let status = self.store().read_status(id)?;
        crun_cgroup::update_cgroup_resources(&status.cgroup_path, &resources)?;
        Ok(())
    }

    /// Update cgroup resources from a JSON file.
    pub fn update_from_file(&self, id: &str, path: &str) -> Result<()> {
        let content = std::fs::read_to_string(path)?;
        self.update_from_json(id, &content)
    }

    /// Build resources JSON from CLI `(section, name, numeric, value)` triples and apply.
    pub fn update_from_values(
        &self,
        id: &str,
        values: &[(String, String, bool, String)],
    ) -> Result<()> {
        let mut sorted = values.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut root = serde_json::Map::new();
        let mut i = 0;
        while i < sorted.len() {
            let section = sorted[i].0.clone();
            let mut section_map = serde_json::Map::new();
            while i < sorted.len() && sorted[i].0 == section {
                let (_, ref name, numeric, ref value) = sorted[i];
                let v = if numeric {
                    match value.parse::<i64>() {
                        Ok(n) => serde_json::json!(n),
                        Err(_) => serde_json::Value::String(value.clone()),
                    }
                } else {
                    serde_json::Value::String(value.clone())
                };
                section_map.insert(name.clone(), v);
                i += 1;
            }
            root.insert(section, serde_json::Value::Object(section_map));
        }
        let json = serde_json::Value::Object(root).to_string();
        self.update_from_json(id, &json)
    }
}
