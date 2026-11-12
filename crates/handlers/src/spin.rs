//! Spin handler (C `handlers/spin.c`).
//!
//! Behind feature `spin`. Matches C selection (`entrypoint == "/"`), host
//! `spin` binary probe, bind-mount into the rootfs, and `spin up` exec.

use std::path::Path;
use std::process::Command;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::{
    ConfigureCtx, ConfigurePhase, Cookie, Handler, HandlerContainerView, HandlerError, Result,
};

const SPIN_HOST_PATH: &str = "/usr/local/bin/spin";
const SPIN_CONTAINER_PATH: &str = "/bin/spin";

/// Handler matching C `handler_spin`.
pub struct SpinHandler;

impl Handler for SpinHandler {
    fn name(&self) -> &str {
        "spin"
    }

    fn feature_string(&self) -> Option<&str> {
        // C `handler_spin.feature_string`.
        Some("WASM:spin")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        // C `spin_load`: require the statically linked spin CLI on the host.
        if !Path::new(SPIN_HOST_PATH).is_file() {
            return Err(HandlerError::Message(format!(
                "Could not find statically linked spin cli at `{SPIN_HOST_PATH}` on host file system"
            )));
        }
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        // C: `strcmp(entrypoint, "/") ? 0 : 1` — only when args[0] is "/".
        let Some(args) = container.process_args else {
            return Ok(false);
        };
        Ok(args.first().map(String::as_str) == Some("/"))
    }

    fn configure_container(
        &self,
        _cookie: Option<&Cookie>,
        phase: ConfigurePhase,
        ctx: &ConfigureCtx<'_>,
    ) -> Result<()> {
        // C `spin_configure_container`: bind-mount host spin at Mounts phase.
        if phase != ConfigurePhase::Mounts {
            return Ok(());
        }
        bind_host_path_into_rootfs(SPIN_HOST_PATH, ctx.rootfs, "bin/spin")
    }

    fn run(&self, _cookie: Option<&Cookie>, _pathname: &str, _args: &[String]) -> Result<()> {
        // C `spin_exec`: mkdir /tmp, execve `/bin/spin up --listen 0.0.0.0:80`
        // with `HOME=/root`.
        if let Err(e) = std::fs::create_dir_all("/tmp")
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(HandlerError::Message(format!(
                "mkdir `/tmp`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )));
        }

        let mut cmd = Command::new(SPIN_CONTAINER_PATH);
        cmd.args(["up", "--listen", "0.0.0.0:80"]);
        cmd.env_clear();
        cmd.env("HOME", "/root");

        #[cfg(unix)]
        {
            let err = cmd.exec();
            Err(HandlerError::Message(format!(
                "exec `{SPIN_CONTAINER_PATH}`: {}",
                crun_utils::errno_message(err.raw_os_error().unwrap_or(0))
            )))
        }
        #[cfg(not(unix))]
        {
            let _ = cmd;
            Err(HandlerError::Message(
                "handler `spin` requires a Unix host".into(),
            ))
        }
    }
}

fn bind_host_path_into_rootfs(host: &str, rootfs: &str, rel_dest: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::path::PathBuf;

        use libcrun_sys::rustix::mount::{self, MountFlags, MountPropagationFlags};

        let src = Path::new(host);
        if !src.exists() {
            return Ok(());
        }
        let dest: PathBuf = Path::new(rootfs).join(rel_dest);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                HandlerError::Message(format!(
                    "mkdir `{}`: {}",
                    parent.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        }
        // Ensure a mount target exists for a file bind.
        if !dest.exists() {
            std::fs::File::create(&dest).map_err(|e| {
                HandlerError::Message(format!(
                    "create file `{}`: {}",
                    dest.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        }
        mount::mount_bind_recursive(src, &dest).map_err(|e| {
            HandlerError::Message(format!(
                "mount `{}` to `{}`: {}",
                src.display(),
                dest.display(),
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        // Match C options: ro,nosuid,nodev,rprivate (approx via remount + propagation).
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
