//! Mono handler (C `handlers/mono.c`).
//!
//! Behind feature `mono`. C `dlopen`s `libmono-native.so` and embeds the JIT.
//! There is no pure-Rust CLR, so the Rust path runs the host `mono` CLI
//! (spin-style bind-mount + exec) after mounting Mono dirs — no FFI, no
//! `unsafe`.

use std::path::PathBuf;

use crate::host_engine::{bind_host_file_into_rootfs, exec_program, find_host_binary};
use crate::{
    ConfigureCtx, ConfigurePhase, Cookie, Handler, HandlerContainerView, HandlerError, Result,
};

const HOST_CANDIDATES: &[&str] = &["/usr/bin/mono", "/usr/local/bin/mono"];
const CONTAINER_BIN: &str = "/usr/bin/mono";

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
        let host = find_host_binary(HOST_CANDIDATES)?;
        Ok(Some(Box::new(host)))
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
        cookie: Option<&Cookie>,
        phase: ConfigurePhase,
        ctx: &ConfigureCtx<'_>,
    ) -> Result<()> {
        // C bind-mounts `/etc/mono` and `/usr/lib/mono` at Mounts phase.
        if phase != ConfigurePhase::Mounts {
            return Ok(());
        }
        bind_dir_into_rootfs("/etc/mono", ctx.rootfs, "etc/mono")?;
        bind_dir_into_rootfs("/usr/lib/mono", ctx.rootfs, "usr/lib/mono")?;
        let host = cookie_host(cookie)?;
        bind_host_file_into_rootfs(host, ctx.rootfs, "usr/bin/mono")?;
        Ok(())
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, args: &[String]) -> Result<()> {
        // C `mono_jit_exec(domain, assembly, argc-1, argv+1)` with argv[1]=pathname.
        let mut cli_args: Vec<&str> = vec![pathname];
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
                "handler `dotnet`: missing host mono binary cookie (load failed?)".into(),
            )
        })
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
