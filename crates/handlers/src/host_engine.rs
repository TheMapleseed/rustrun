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

/// Bind-mount a host file into `rootfs/rel_dest` (ro,nosuid,nodev,rprivate).
/// A missing host file is skipped.
pub fn bind_host_file_into_rootfs(host: &Path, rootfs: &str, rel_dest: &str) -> Result<()> {
    if !host.exists() {
        return Ok(());
    }
    bind_host_path_into_rootfs(host, rootfs, rel_dest, false)
}

/// Bind-mount `host` read-only, nosuid, nodev and rprivate onto `rel_dest`
/// inside `rootfs`, creating the destination (a directory when `as_dir`).
///
/// The destination is created and opened relative to a rootfs fd, so a
/// symlink in the rootfs cannot redirect the mount to a host path, and the
/// flags are applied to the new mount before it is attached when the kernel
/// supports `open_tree`; otherwise the classic bind is remounted through a
/// fresh in-root fd. Errors are returned, never ignored.
pub fn bind_host_path_into_rootfs(
    host: &Path,
    rootfs: &str,
    rel_dest: &str,
    as_dir: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        bind_host_path_linux(host, rootfs, rel_dest, as_dir)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (host, rootfs, rel_dest, as_dir);
        Ok(())
    }
}

/// Open `rel_dest` under `rootfs` without following symlinks out of it;
/// `Ok(None)` when it does not exist.
pub fn open_in_rootfs(rootfs: &str, rel_dest: &str) -> Result<Option<std::os::fd::OwnedFd>> {
    #[cfg(target_os = "linux")]
    {
        use libcrun_sys::rustix::fs::{Mode, OFlags};

        let root_fd = open_rootfs(rootfs)?;
        match crun_utils::safe_openat(
            &root_fd,
            Some(rootfs),
            rel_dest,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(fd)),
            Err(e) if e.raw_os_error() == Some(libc_enoent()) => Ok(None),
            Err(e) => Err(HandlerError::Message(e.to_string())),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (rootfs, rel_dest);
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn libc_enoent() -> i32 {
    libcrun_sys::rustix::io::Errno::NOENT.raw_os_error()
}

#[cfg(target_os = "linux")]
fn open_rootfs(rootfs: &str) -> Result<std::os::fd::OwnedFd> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};

    open(
        rootfs,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        HandlerError::Message(format!(
            "open `{rootfs}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(target_os = "linux")]
fn bind_host_path_linux(host: &Path, rootfs: &str, rel_dest: &str, as_dir: bool) -> Result<()> {
    use std::os::fd::{AsFd, AsRawFd};

    use libcrun_sys::rustix::fs::{Mode, OFlags, statfs};
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::mount::{
        self, MountFlags, MountPropagationFlags, MoveMountFlags, move_mount,
    };
    use libcrun_sys::{
        AT_RECURSIVE, MOUNT_ATTR_NODEV, MOUNT_ATTR_NOSUID, MOUNT_ATTR_RDONLY, MountAttr,
        OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, mount_setattr, open_tree,
    };

    const MS_PRIVATE: u64 = 1 << 18;
    let host_s = host.to_string_lossy();
    let err = |what: String, e: Errno| {
        HandlerError::Message(format!(
            "{what}: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    };
    let mount_what = || format!("mount `{host_s}` to `/{rel_dest}`");

    let root_fd = open_rootfs(rootfs)?;
    let dest_fd = crun_utils::safe_create_and_open_ref_at(
        &root_fd,
        rootfs,
        rel_dest,
        as_dir,
        Mode::from_bits_truncate(0o755),
    )
    .map_err(|e| HandlerError::Message(e.to_string()))?;

    if let Ok(tree) = open_tree(
        None,
        &host_s,
        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE,
    ) {
        let attr = MountAttr {
            attr_set: MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
            propagation: MS_PRIVATE,
            ..MountAttr::default()
        };
        mount_setattr(tree.as_fd(), true, &attr).map_err(|e| err(mount_what(), e))?;
        return move_mount(
            tree.as_fd(),
            "",
            dest_fd.as_fd(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .map_err(|e| err(mount_what(), e));
    }

    let target = format!("/proc/self/fd/{}", dest_fd.as_raw_fd());
    mount::mount_bind_recursive(host, target.as_str()).map_err(|e| err(mount_what(), e))?;
    // `dest_fd` is now underneath the new mount: reopen it in-root.
    let new_fd = crun_utils::safe_openat(
        &root_fd,
        Some(rootfs),
        rel_dest,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| HandlerError::Message(e.to_string()))?;
    let via = format!("/proc/self/fd/{}", new_fd.as_raw_fd());
    mount::mount_change(
        via.as_str(),
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| err(format!("mount `/{rel_dest}`"), e))?;
    let flags = MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV;
    match mount::mount_remount(via.as_str(), flags, "") {
        Ok(()) => Ok(()),
        // Keep flags locked by the source mount (e.g. noexec) and retry.
        Err(e) if e == Errno::PERM => {
            let locked = statfs(via.as_str())
                .map(|s| MountFlags::from_bits_truncate(s.f_flags as u32 & 0x8))
                .unwrap_or(MountFlags::empty());
            mount::mount_remount(via.as_str(), flags | locked, "")
                .map_err(|e| err(format!("remount `/{rel_dest}`"), e))
        }
        Err(e) => Err(err(format!("remount `/{rel_dest}`"), e)),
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
