//! Shared helpers for handlers that run an external host engine binary
//! (spin-style) instead of `dlopen` / FFI into a C library.
//!
//! After pivot_root the process only sees the container rootfs, so the host
//! binary must be bind-mounted in during configure. No `unsafe`, no FFI.

use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::{HandlerError, Result};

/// Locate the first existing candidate path on the host.
pub fn find_host_binary(candidates: &[&str]) -> Result<PathBuf> {
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    Err(HandlerError::Message(format!(
        "could not find engine binary on host (tried: {})",
        candidates.join(", ")
    )))
}

/// Bind-mount a host file into `rootfs/rel_dest` (ro,nosuid,nodev,private).
pub fn bind_host_file_into_rootfs(host: &Path, rootfs: &str, rel_dest: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use libcrun_sys::rustix::mount::{self, MountFlags, MountPropagationFlags};

        if !host.exists() {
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
        if !dest.exists() {
            std::fs::File::create(&dest).map_err(|e| {
                HandlerError::Message(format!(
                    "create file `{}`: {}",
                    dest.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        }
        mount::mount_bind_recursive(host, &dest).map_err(|e| {
            HandlerError::Message(format!(
                "mount `{}` to `{}`: {}",
                host.display(),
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

/// `execve` into `program` with `args` (must not return on success).
pub fn exec_program(program: &str, args: &[impl AsRef<std::ffi::OsStr>]) -> Result<()> {
    #[cfg(unix)]
    {
        let mut cmd = Command::new(program);
        cmd.args(args);
        let err = cmd.exec();
        Err(HandlerError::Message(format!(
            "exec `{program}`: {}",
            crun_utils::errno_message(err.raw_os_error().unwrap_or(0))
        )))
    }
    #[cfg(not(unix))]
    {
        let _ = (program, args);
        Err(HandlerError::Message(format!(
            "exec `{program}` requires a Unix host"
        )))
    }
}
