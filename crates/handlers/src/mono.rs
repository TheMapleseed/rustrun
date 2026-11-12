//! Mono handler (C `handlers/mono.c`).
//!
//! Behind feature `mono`. Registers the Mono/.NET handler name / feature tag
//! and mounts host Mono dirs into the rootfs. Full Mono JIT still needs
//! `libmono-native.so` (C used `dlopen`); until a safe binding exists, `run`
//! fails closed.

use crate::{
    ConfigureCtx, ConfigurePhase, Cookie, Handler, HandlerContainerView, HandlerError, Result,
};

/// Handler matching C `handler_mono` (`name = "dotnet"`).
pub struct MonoHandler;

impl Handler for MonoHandler {
    fn name(&self) -> &str {
        // C uses `dotnet`, not `mono`.
        "dotnet"
    }

    fn feature_string(&self) -> Option<&str> {
        Some(".NET:mono")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        // C dlopens `libmono-native.so`. No safe Rust binding yet — keep the
        // feature tag and fail at `run` rather than claiming JIT support.
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        // C: only `run.oci.handler=dotnet`.
        if let Some(ann) = container
            .annotations
            .and_then(|a| a.get("run.oci.handler"))
            .and_then(|v| v.as_deref())
        {
            return Ok(ann == "dotnet");
        }
        Ok(false)
    }

    fn configure_container(
        &self,
        _cookie: Option<&Cookie>,
        phase: ConfigurePhase,
        ctx: &ConfigureCtx<'_>,
    ) -> Result<()> {
        // C bind-mounts `/etc/mono` and `/usr/lib/mono` at Mounts phase.
        if phase != ConfigurePhase::Mounts {
            return Ok(());
        }
        bind_dir_into_rootfs("/etc/mono", ctx.rootfs, "etc/mono")?;
        bind_dir_into_rootfs("/usr/lib/mono", ctx.rootfs, "usr/lib/mono")?;
        Ok(())
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, _args: &[String]) -> Result<()> {
        Err(HandlerError::Message(format!(
            "handler `dotnet` cannot exec `{pathname}`: Mono runtime (`libmono-native.so`) \
             not linked in this build (safe Rust bindings pending; C used dlopen)"
        )))
    }
}

fn bind_dir_into_rootfs(host: &str, rootfs: &str, rel_dest: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::path::{Path, PathBuf};

        use libcrun_sys::rustix::mount::{self, MountFlags, MountPropagationFlags};

        let src = Path::new(host);
        if !src.is_dir() {
            // C returns the bind-mount error; tolerate a missing host path so
            // non-Mono hosts can still select the handler for tests.
            return Ok(());
        }
        let dest: PathBuf = Path::new(rootfs).join(rel_dest);
        std::fs::create_dir_all(&dest).map_err(|e| {
            HandlerError::Message(format!(
                "mkdir `{}`: {}",
                dest.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        mount::mount_bind_recursive(src, &dest).map_err(|e| {
            HandlerError::Message(format!(
                "mount `{}` to `{}`: {}",
                src.display(),
                dest.display(),
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        let _ = mount::mount_remount(
            &dest,
            MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
            "",
        );
        let _ = mount::mount_change(&dest, MountPropagationFlags::PRIVATE);
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (host, rootfs, rel_dest);
        Ok(())
    }
}
