//! Wasmedge handler (C `handlers/wasmedge.c`).
//!
//! Behind feature `wasmedge`. Selection / feature-tag scaffolding plus the
//! optional `/usr/lib/wasmedge` plugin bind-mount. Wasmedge's C API is reached
//! via `dlopen` in C; a pure-Rust binding is not wired yet, so `run` fails
//! closed with a clear message.

use crate::{
    ConfigureCtx, ConfigurePhase, Cookie, Handler, HandlerContainerView, HandlerError, Result,
    wasm_can_handle_container,
};

/// Handler matching C `handler_wasmedge`.
pub struct WasmedgeHandler;

impl Handler for WasmedgeHandler {
    fn name(&self) -> &str {
        "wasmedge"
    }

    fn alias(&self) -> Option<&str> {
        Some("wasm")
    }

    fn feature_string(&self) -> Option<&str> {
        Some("WASM:wasmedge")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        Ok(wasm_can_handle_container(container))
    }

    fn configure_container(
        &self,
        _cookie: Option<&Cookie>,
        phase: ConfigurePhase,
        ctx: &ConfigureCtx<'_>,
    ) -> Result<()> {
        // C mounts `/usr/lib/wasmedge` after mounts when WASI-NN plugin env
        // vars are present.
        if phase != ConfigurePhase::AfterMounts {
            return Ok(());
        }
        if !needs_wasmedge_plugin_mount() {
            return Ok(());
        }
        bind_dir_into_rootfs("/usr/lib/wasmedge", ctx.rootfs, "usr/lib/wasmedge")
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, _args: &[String]) -> Result<()> {
        Err(HandlerError::Message(format!(
            "handler `wasmedge` cannot exec `{pathname}`: Wasmedge C API not linked \
             (pure-Rust Wasmedge binding pending)"
        )))
    }
}

fn needs_wasmedge_plugin_mount() -> bool {
    // C scans the process env for these exact prefixes.
    std::env::vars().any(|(k, _)| {
        k.starts_with("WASMEDGE_PLUGIN_PATH=")
            || k == "WASMEDGE_PLUGIN_PATH"
            || k.starts_with("WASMEDGE_WASINN_PRELOAD=")
            || k == "WASMEDGE_WASINN_PRELOAD"
    })
}

fn bind_dir_into_rootfs(host: &str, rootfs: &str, rel_dest: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::path::{Path, PathBuf};

        use libcrun_sys::rustix::mount::{self, MountFlags, MountPropagationFlags};

        let src = Path::new(host);
        if !src.is_dir() {
            // C ignores ENOENT for the plugin directory.
            return Ok(());
        }
        let dest: PathBuf = Path::new(rootfs).join(rel_dest);
        if dest.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(&dest).map_err(|e| {
            HandlerError::Message(format!(
                "mkdir `{}`: {}",
                dest.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        match mount::mount_bind_recursive(src, &dest) {
            Ok(()) => {}
            Err(e) if e == libcrun_sys::rustix::io::Errno::NOENT => return Ok(()),
            Err(e) => {
                return Err(HandlerError::Message(format!(
                    "mount `{}` to `{}`: {}",
                    src.display(),
                    dest.display(),
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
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
