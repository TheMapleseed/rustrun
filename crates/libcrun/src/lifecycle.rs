//! Container delete / kill / pause / resume (pure Rust).

use crun_cgroup::{self, CgroupError};
use crun_linux::{kill_linux, parse_signal};
use libcrun_sys::rustix::process::Signal;

use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;
use crate::status::{ContainerState, StatusError, is_container_running, resolve_state_result};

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

        // C `container_delete_internal`: propagate `is_container_running` errors;
        // running without fifo → refuse; created (fifo) → force.
        let mut force = force;
        if !force {
            match resolve_state_result(&store, id, &status)? {
                ContainerState::Stopped => {}
                ContainerState::Created => force = true,
                ContainerState::Running | ContainerState::Paused | ContainerState::Creating => {
                    return Err(Error::Message(format!(
                        "the container `{id}` is not in `created` or `stopped` state"
                    )));
                }
            }
        }

        if force {
            // C `libcrun_container_delete`: with a new pid ns (or no cgroup),
            // `libcrun_kill_linux(SIGKILL)` is enough; otherwise cgroup killall.
            let has_new_pidns = Self::spec_has_new_pidns(&store, id);
            if has_new_pidns || status.cgroup_path.is_empty() {
                match kill_linux(&status, Signal::KILL) {
                    Ok(()) => {
                        if !has_new_pidns {
                            let _ = Self::warn_no_cgroup_no_pidns_at(&store, id);
                        }
                    }
                    Err(e) if e.is_gone() => {}
                    Err(e) => return Err(e.into()),
                }
            } else if let Err(e) =
                crun_cgroup::cgroup_killall_path(&status.cgroup_path, Signal::KILL)
            {
                // Best-effort like C when the cgroup is already gone.
                if !matches!(
                    &e,
                    CgroupError::Io(io) if io.kind() == std::io::ErrorKind::NotFound
                ) {
                    return Err(e.into());
                }
            }
        }

        // C `container_delete_internal`: destroy intelRDT (report only), destroy
        // the cgroup/scope (fatal: the status is the only record of it, so it
        // is kept for a retry), unmount the rootfs, run poststop with pid 0,
        // and only then delete the status.
        let config_path = store.state_dir(id)?.join("config.json");
        let json = std::fs::read_to_string(&config_path).map_err(|e| {
            Error::Message(format!(
                "read from file `{}`: {}",
                config_path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        let spec = crate::oci_spec::Spec::from_json(&json)
            .map_err(|e| Error::Message(format!("parse `{}`: {e}", config_path.display())))?;

        if let Err(e) =
            crun_linux::destroy_intelrdt(id, spec.linux.as_ref().and_then(|l| l.intel_rdt.as_ref()))
        {
            eprintln!("{e}");
        }

        // C `libcrun_destroy_cgroup_systemd`: a StopUnit failure is released, not
        // fatal, because systemd has usually already removed the scope once the
        // container exited (NoSuchUnit). Only failing to remove the cgroup is fatal.
        if status.systemd_cgroup && !status.scope.is_empty() {
            let _ = crun_cgroup::destroy_systemd_scope(&status.scope, false);
        }
        if !status.cgroup_path.is_empty() {
            crun_cgroup::destroy_cgroup_path(&status.cgroup_path)?;
        }

        // C `unmount_host_mntns_rootfs`: detach rootfs bind (+ nested mounts)
        // created without a private mount namespace.
        if status.rootfs_mount_id != 0 {
            let rootfs = if status.rootfs.starts_with('/') {
                std::path::PathBuf::from(&status.rootfs)
            } else {
                std::path::Path::new(&status.bundle).join(&status.rootfs)
            };
            crun_linux::unmount_host_mntns_rootfs(&rootfs, status.rootfs_mount_id);
        }

        // C `run_poststop_hooks`: the container is gone, so the hooks get pid 0.
        if let Err(e) =
            crate::hooks::run_poststop_hooks(spec.hooks.as_ref(), id, 0, &status.bundle, &spec)
        {
            eprintln!("{e}");
        }

        match store.delete_status(id) {
            Ok(()) => Ok(()),
            Err(StatusError::NotFound(_)) if force => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Signal the container init process (C `libcrun_container_kill`).
    pub fn kill(&self, id: &str, signal: &str) -> Result<()> {
        let sig = parse_signal(signal)?;
        let status = self.store().read_status(id)?;
        kill_linux(&status, sig)?;
        Ok(())
    }

    /// Signal all processes in the container cgroup, or init if no cgroup path.
    pub fn killall(&self, id: &str, signal: &str) -> Result<()> {
        let sig = parse_signal(signal)?;
        let status = self.store().read_status(id)?;
        // C `libcrun_container_killall`: without a cgroup only init can be
        // signaled; an already-gone init is not an error and not a warning.
        if status.cgroup_path.is_empty() {
            match kill_linux(&status, sig) {
                Ok(()) => self.warn_no_cgroup_no_pidns(id)?,
                Err(e) if e.is_gone() => {}
                Err(e) => return Err(e.into()),
            }
            return Ok(());
        }
        match crun_cgroup::cgroup_killall_path(&status.cgroup_path, sig) {
            Ok(()) => Ok(()),
            // The cgroup directory is gone: fall back to init, like C's
            // killall on a container without a cgroup. Any other failure
            // (e.g. EPERM) is reported, not papered over with an init-only kill.
            Err(CgroupError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                match kill_linux(&status, sig) {
                    Ok(()) => Ok(()),
                    Err(e) if e.is_gone() => Ok(()),
                    Err(e) => Err(e.into()),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// C `NO_CGROUP_NO_PIDNS_KILL_MSG` when kill/delete can only reach init.
    fn warn_no_cgroup_no_pidns(&self, id: &str) -> Result<()> {
        Self::warn_no_cgroup_no_pidns_at(&self.store(), id)
    }

    fn spec_has_new_pidns(store: &crate::status::StatusStore, id: &str) -> bool {
        let Ok(dir) = store.state_dir(id) else {
            return false;
        };
        let Ok(json) = std::fs::read_to_string(dir.join("config.json")) else {
            return false;
        };
        let Ok(spec) = crate::oci_spec::Spec::from_json(&json) else {
            return false;
        };
        spec.linux
            .as_ref()
            .and_then(|l| l.namespaces.as_ref())
            .is_some_and(|ns| {
                ns.iter().any(|n| {
                    n.r#type.as_deref() == Some("pid")
                        && n.path.as_ref().is_none_or(|p| p.is_empty())
                })
            })
    }

    fn warn_no_cgroup_no_pidns_at(store: &crate::status::StatusStore, id: &str) -> Result<()> {
        if !Self::spec_has_new_pidns(store, id) {
            // Match C `libcrun_error(0, …)` — printed to stderr as a warning.
            eprintln!(
                "the container has no cgroup and no private PID namespace, so only its init process is signaled"
            );
        }
        Ok(())
    }

    pub(crate) fn require_running(&self, id: &str) -> Result<crate::status::StatusFile> {
        let status = self.store().read_status(id)?;
        if !is_container_running(&status)? {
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
        let mut resources = crun_oci_spec::LinuxResources::from_json(resources_json)
            .map_err(|e| Error::Message(format!("cannot parse resources: {e}")))?;
        let status = self.store().read_status(id)?;
        // C `check_memory_before_update` then `complete_cpu_max` before writes.
        crun_cgroup::check_memory_before_update(&status.cgroup_path, &resources)?;
        crun_cgroup::complete_cpu_max(&status.cgroup_path, &mut resources)?;
        if status.systemd_cgroup && !status.scope.is_empty() {
            // C `libcrun_update_resources_systemd` → SetUnitProperties.
            crun_cgroup::update_systemd_resources(
                &status.scope,
                &status.cgroup_path,
                &resources,
                false,
                Some(self.store().run_dir.as_path()),
            )?;
        } else {
            crun_cgroup::update_cgroup_resources(&status.cgroup_path, &resources)?;
        }
        Ok(())
    }

    /// Update cgroup resources from a JSON file.
    ///
    /// Path `-` means stdin (C `read_all_file`; containerd/`go-runc` pass
    /// `update --resources=-` and write the LinuxResources JSON on stdin).
    pub fn update_from_file(&self, id: &str, path: &str) -> Result<()> {
        let content = if path == "-" {
            use std::io::Read;
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf).map_err(|e| {
                Error::Message(format!(
                    "read resources from stdin: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
            buf
        } else {
            std::fs::read_to_string(path).map_err(|e| {
                Error::Message(format!(
                    "open `{}`: {}",
                    path,
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?
        };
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

    /// Update Intel RDT L3 / memory-bandwidth / schemata (C `libcrun_container_update_intel_rdt`).
    pub fn update_intel_rdt(
        &self,
        id: &str,
        l3_cache_schema: Option<&str>,
        mem_bw_schema: Option<&str>,
        schemata: Option<&[String]>,
    ) -> Result<()> {
        let config_path = self.store().state_dir(id)?.join("config.json");
        let json = std::fs::read_to_string(&config_path)?;
        let spec = crate::oci_spec::Spec::from_json(&json)
            .map_err(|e| Error::Message(format!("parse `{}`: {e}", config_path.display())))?;
        let rdt = spec.linux.as_ref().and_then(|l| l.intel_rdt.as_ref());
        crun_linux::update_intel_rdt(id, rdt, l3_cache_schema, mem_bw_schema, schemata)
            .map_err(|e| Error::Message(e.to_string()))
    }
}
