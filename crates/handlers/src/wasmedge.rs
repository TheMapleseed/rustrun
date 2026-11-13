//! Wasmedge handler (C `handlers/wasmedge.c`).
//!
//! Behind feature `wasmedge`. C `dlopen`s `libwasmedge.so.0` and calls the C
//! API in-process. There is no pure-Rust WasmEdge engine, so the Rust path
//! runs the host `wasmedge` CLI (spin-style bind-mount + exec) — no FFI,
//! no `unsafe`.

use std::path::PathBuf;

use crate::host_engine::{bind_host_file_into_rootfs, exec_program, find_host_binary};
use crate::{
    ConfigureCtx, ConfigurePhase, Cookie, Handler, HandlerContainerView, HandlerError, Result,
    wasm_can_handle_container,
};

const HOST_CANDIDATES: &[&str] = &[
    "/usr/local/bin/wasmedge",
    "/usr/bin/wasmedge",
];
/// Path inside the container after bind-mount.
const CONTAINER_BIN: &str = "/usr/local/bin/wasmedge";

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
        let host = find_host_binary(HOST_CANDIDATES)?;
        Ok(Some(Box::new(host)))
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        Ok(wasm_can_handle_container(container))
    }

    fn configure_container(
        &self,
        cookie: Option<&Cookie>,
        phase: ConfigurePhase,
        ctx: &ConfigureCtx<'_>,
    ) -> Result<()> {
        if phase == ConfigurePhase::Mounts {
            let host = cookie_host(cookie)?;
            bind_host_file_into_rootfs(host, ctx.rootfs, "usr/local/bin/wasmedge")?;
        }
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

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, args: &[String]) -> Result<()> {
        // Match C: WASI preopen `/:/`, run `_start` via the CLI.
        // `wasmedge --dir /:/ <wasm> [arg…]`
        let mut cli_args: Vec<&str> = vec!["--dir", "/:/", pathname];
        // Skip argv0 when it duplicates pathname (OCI argv[0] is often the wasm).
        let rest = match args.first().map(String::as_str) {
            Some(a0) if a0 == pathname || a0.ends_with(pathname) => &args[1..],
            _ => args,
        };
        for a in rest {
            cli_args.push(a.as_str());
        }
        exec_program(CONTAINER_BIN, &cli_args)
    }
}

fn cookie_host(cookie: Option<&Cookie>) -> Result<&PathBuf> {
    cookie
        .and_then(|c| c.downcast_ref::<PathBuf>())
        .ok_or_else(|| {
            HandlerError::Message(
                "handler `wasmedge`: missing host binary cookie (load failed?)".into(),
            )
        })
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
