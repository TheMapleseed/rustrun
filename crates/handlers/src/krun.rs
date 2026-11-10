//! krun / libkrun handler (C `handlers/krun.c`).
//!
//! Behind feature `krun`. Pure-Rust scaffolding for OCI selection, feature
//! tags, and device allow-lists. Full `libkrun` microVM launch still needs a
//! safe Rust binding to libkrun (C uses `dlopen`); until then `run` returns a
//! clear error rather than claiming support.

use std::path::Path;

use crate::{ConfigurePhase, Cookie, Handler, HandlerContainerView, HandlerError, Result};

/// Presence of this file marks a confidential SEV workload (C `KRUN_SEV_FILE`).
const KRUN_SEV_FILE: &str = "/krun-sev.json";
/// MicroVM configuration file read by the handler (C `KRUN_VM_FILE`).
const KRUN_VM_FILE: &str = "/.krun_vm.json";
/// Config dump consumed inside the guest (C `KRUN_CONFIG_FILE`).
const KRUN_CONFIG_FILE: &str = ".krun_config.json";

/// Handler matching C `handler_libkrun`.
pub struct KrunHandler;

impl Handler for KrunHandler {
    fn name(&self) -> &str {
        "krun"
    }

    fn feature_string(&self) -> Option<&str> {
        Some("LIBKRUN")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        // C dlopens libkrun / libkrun-sev / libkrun-awsnitro. No safe Rust
        // binding yet — keep cookie empty and fail at `run` with a clear
        // message so feature tags still advertise LIBKRUN correctly.
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        // C has no `can_handle_container` on krun — selection is by name /
        // argv0 (`crun-krun` / `--handler=krun`). Still accept the annotation
        // form used by other handlers for consistency.
        if let Some(ann) = container
            .annotations
            .and_then(|a| a.get("run.oci.handler"))
            .and_then(|v| v.as_deref())
        {
            return Ok(ann == "krun");
        }
        Ok(false)
    }

    fn configure_container(
        &self,
        _cookie: Option<&Cookie>,
        phase: ConfigurePhase,
        rootfs: &str,
    ) -> Result<()> {
        // C writes `.krun_config.json` under the rootfs during configure.
        // Mirror the file drop so guests that expect it still see the path;
        // full libkrun wiring lands with the FFI binding.
        if phase != ConfigurePhase::AfterMounts && phase != ConfigurePhase::Mounts {
            return Ok(());
        }
        let path = Path::new(rootfs).join(KRUN_CONFIG_FILE);
        if path.exists() {
            return Ok(());
        }
        // Minimal valid JSON object; libkrun replaces/extends this later.
        std::fs::write(&path, b"{}\n").map_err(|e| {
            HandlerError::Message(format!("write krun config `{}`: {e}", path.display()))
        })?;
        let _ = (KRUN_SEV_FILE, KRUN_VM_FILE);
        Ok(())
    }

    fn modify_oci_configuration(
        &self,
        _cookie: Option<&Cookie>,
        spec: &mut crun_oci_spec::Spec,
    ) -> Result<()> {
        // C `libkrun_modify_oci_configuration`: allow /dev/kvm (and SEV /
        // nitro devices when present) so the microVM can open them.
        allow_host_char_device(spec, "/dev/kvm")?;
        allow_host_char_device(spec, "/dev/sev")?;
        allow_host_char_device(spec, "/dev/nitro_enclaves")?;
        Ok(())
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, _args: &[String]) -> Result<()> {
        Err(HandlerError::Message(format!(
            "handler `krun` cannot exec `{pathname}`: libkrun launch is not linked in this build \
             (safe Rust bindings pending; C used dlopen of libkrun.so)"
        )))
    }
}

fn allow_host_char_device(spec: &mut crun_oci_spec::Spec, path: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;

        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(()),
        };
        // Linux: st_rdev carries the device number for char/block devices.
        let rdev = meta.rdev();
        if rdev == 0 {
            return Ok(());
        }
        let major = i64::from(libcrun_sys::rustix::fs::major(rdev as _));
        let minor = i64::from(libcrun_sys::rustix::fs::minor(rdev as _));

        let linux = spec.linux.get_or_insert_with(Default::default);
        let resources = linux.resources.get_or_insert_with(Default::default);
        let devices = resources.devices.get_or_insert_with(Vec::new);
        devices.push(crun_oci_spec::LinuxDeviceCgroup {
            allow: Some(true),
            r#type: Some("c".into()),
            major: Some(major),
            minor: Some(minor),
            access: Some("rwm".into()),
        });
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (spec, path);
    }
    Ok(())
}
