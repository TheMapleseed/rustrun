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
        let (userns, owned) = load_mount_context(self, id)?;
        let mount_spec = owned.as_runtime();
        crun_linux::make_runtime_mounts(&status, &mounts, &userns, &mount_spec)
            .map_err(|e| Error::Message(e.to_string()))?;
        crun_linux::restrict_mounts_in_container(status.pid as i32, &mounts)
            .map_err(|e| Error::Message(e.to_string()))?;
        Ok(())
    }

    /// Remove (umount) destinations listed in an OCI mounts JSON file.
    pub fn mounts_remove(&self, id: &str, file: &str) -> Result<()> {
        let status = self.store().read_status(id)?;
        let mounts = load_mounts_file(file)?;
        let (userns, _) = load_mount_context(self, id)?;
        crun_linux::destroy_runtime_mounts(&status, &mounts, &userns)
            .map_err(|e| Error::Message(e.to_string()))?;
        Ok(())
    }
}

/// Load userns + OCI linux/process for runtime mounts (held for the call).
fn load_mount_context(
    ctx: &RuntimeContext,
    id: &str,
) -> Result<(crun_linux::RuntimeUsernsInfo, OwnedMountSpec)> {
    // A missing or invalid state config is fatal (C reads it unconditionally).
    let config_path = ctx.store().state_dir(id)?.join("config.json");
    let json = fs::read_to_string(&config_path).map_err(|e| {
        Error::Message(format!(
            "read from file `{}`: {}",
            config_path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let spec = crate::oci_spec::Spec::from_json(&json)
        .map_err(|e| Error::Message(format!("parse `{}`: {e}", config_path.display())))?;
    // C `check_container_userns` seeds `new_userns = (host_uid != 0)` before
    // scanning OCI namespaces (implicit rootless userns).
    let mut info = crun_linux::RuntimeUsernsInfo {
        new_userns: libcrun_sys::rustix::process::geteuid().as_raw() != 0,
        path: None,
    };
    if let Some(linux) = spec.linux.as_ref()
        && let Some(namespaces) = linux.namespaces.as_ref()
    {
        for ns in namespaces {
            if ns.r#type.as_deref() != Some("user") {
                continue;
            }
            info.new_userns = ns.path.is_none();
            info.path = ns.path.clone();
            break;
        }
    }
    let context_type =
        crate::annotations::mount_context_type(spec.annotations.as_ref()).map(str::to_string);
    Ok((
        info,
        OwnedMountSpec {
            linux: spec.linux,
            process: spec.process,
            context_type,
        },
    ))
}

/// Owned OCI fields so `RuntimeMountSpec` can borrow for `make_runtime_mounts`.
#[derive(Default)]
struct OwnedMountSpec {
    linux: Option<crate::oci_spec::Linux>,
    process: Option<crate::oci_spec::Process>,
    context_type: Option<String>,
}

impl OwnedMountSpec {
    fn as_runtime(&self) -> crun_linux::RuntimeMountSpec<'_> {
        crun_linux::RuntimeMountSpec {
            linux: self.linux.as_ref(),
            process: self.process.as_ref(),
            context_type: self.context_type.as_deref(),
        }
    }
}

fn load_mounts_file(file: &str) -> Result<Vec<Mount>> {
    let path = Path::new(file);
    let text = fs::read_to_string(path).map_err(|e| {
        Error::Message(format!(
            "open `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let mounts: Vec<Mount> = serde_json::from_str(&text)
        .map_err(|e| Error::Message(format!("parse mounts file `{}`: {e}", path.display())))?;
    if mounts.is_empty() {
        return Err(Error::Message(
            "mounts file must contain a non-empty JSON array".into(),
        ));
    }
    Ok(mounts)
}
