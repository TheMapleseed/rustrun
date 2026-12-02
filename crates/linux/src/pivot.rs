//! pivot_root / chroot into the container rootfs.

use std::path::Path;

#[derive(Debug)]
pub enum PivotError {
    Message(String),
}

impl std::fmt::Display for PivotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PivotError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for PivotError {}

/// How to enter the container rootfs (C `do_pivot` / `move_root` / `chroot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PivotMode {
    /// Classic `pivot_root(".")`.
    Pivot,
    /// C `--no-pivot`: `MS_MOVE` + `chroot` (requires a private mount namespace).
    MoveRoot,
    /// Plain `chroot` (no mount ns, or `--no-pivot` inside a user namespace).
    Chroot,
    /// `pivot_root` like C, falling back to `chroot` only when the kernel
    /// refuses the pivot (`EINVAL` / `EPERM`, e.g. nested Docker or OrbStack
    /// where the rootfs is not a movable mount). A chrooted process cannot
    /// create a user namespace later, so the pivot is preferred.
    PivotOrChroot,
    /// OPEN_TREE_NAMESPACE `setns` already made rootfs `/` — only `chdir("/")`.
    None,
}

/// Enter `rootfs` as the new `/`.
#[cfg(target_os = "linux")]
pub fn do_pivot_root(rootfs: &Path, no_pivot: bool) -> Result<(), PivotError> {
    do_pivot_root_with_mode(
        rootfs,
        if no_pivot {
            PivotMode::Chroot
        } else {
            PivotMode::Pivot
        },
    )
}

/// Enter `rootfs` using an explicit [`PivotMode`].
#[cfg(target_os = "linux")]
pub fn do_pivot_root_with_mode(rootfs: &Path, mode: PivotMode) -> Result<(), PivotError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::mount::{MountPropagationFlags, UnmountFlags, mount_change, unmount};
    use libcrun_sys::rustix::process::{chdir, chroot, fchdir, pivot_root};

    let rootfs_s = rootfs.display().to_string();
    match mode {
        PivotMode::None => {
            chdir("/").map_err(|e| {
                PivotError::Message(format!(
                    "chdir to newroot: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
            reopen_dev_null()?;
            return Ok(());
        }
        PivotMode::Chroot => {
            // C `libcrun_do_pivot_root` without NEWNS: `chroot to \`rootfs\``.
            chroot(rootfs).map_err(|e| {
                PivotError::Message(format!(
                    "chroot to `{rootfs_s}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
            chdir("/").map_err(|e| {
                PivotError::Message(format!(
                    "chdir to `{rootfs_s}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
            reopen_dev_null()?;
            return Ok(());
        }
        PivotMode::MoveRoot => return move_root(rootfs),
        PivotMode::Pivot | PivotMode::PivotOrChroot => {}
    }

    let oldroot = open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::PATH,
        Mode::empty(),
    )
    .map_err(|e| {
        PivotError::Message(format!(
            "open `/`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let newroot = open(
        rootfs,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::PATH,
        Mode::empty(),
    )
    .map_err(|e| {
        PivotError::Message(format!(
            "open `{rootfs_s}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // C uses `fchdir \`rootfs\`` for both newroot and oldroot steps.
    fchdir(newroot.as_fd()).map_err(|e| {
        PivotError::Message(format!(
            "fchdir `{rootfs_s}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    if let Err(e) = pivot_root(".", ".") {
        use libcrun_sys::rustix::io::Errno;
        // A refused pivot changed nothing yet except the cwd, which is already
        // the new root, so `chroot(".")` is a safe fallback.
        if mode == PivotMode::PivotOrChroot && (e == Errno::INVAL || e == Errno::PERM) {
            chroot(".").map_err(|e| {
                PivotError::Message(format!(
                    "chroot to `{rootfs_s}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
            chdir("/").map_err(|e| {
                PivotError::Message(format!(
                    "chdir to `{rootfs_s}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
            reopen_dev_null()?;
            return Ok(());
        }
        return Err(PivotError::Message(format!(
            "pivot_root: {}",
            crun_utils::errno_message(e.raw_os_error())
        )));
    }
    fchdir(oldroot.as_fd()).map_err(|e| {
        PivotError::Message(format!(
            "fchdir `{rootfs_s}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    mount_change(
        ".",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| {
        PivotError::Message(format!(
            "make oldroot private: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // C requires the first umount to succeed, then drains leftovers.
    unmount(".", UnmountFlags::DETACH).map_err(|e| {
        PivotError::Message(format!(
            "umount2 oldroot: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    loop {
        match unmount(".", UnmountFlags::DETACH) {
            Ok(()) => {}
            Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL => break,
            Err(e) => {
                return Err(PivotError::Message(format!(
                    "umount2 oldroot: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    }

    chdir("/").map_err(|e| {
        PivotError::Message(format!(
            "chdir to newroot: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    reopen_dev_null()?;
    Ok(())
}

/// C `move_root`: hide host `/proc`/`/sys`, `MS_MOVE` rootfs onto `/`, chroot.
///
/// Only safe inside a private mount namespace — never call without `CLONE_NEWNS`.
#[cfg(target_os = "linux")]
fn move_root(rootfs: &Path) -> Result<(), PivotError> {
    use libcrun_sys::rustix::mount::mount_move;
    use libcrun_sys::rustix::process::{chdir, chroot};

    let rootfs_s = rootfs.display().to_string();
    chdir(rootfs).map_err(|e| {
        PivotError::Message(format!(
            "chdir to `{rootfs_s}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    umount_or_hide("/sys")?;
    umount_or_hide("/proc")?;

    match mount_move(".", "/") {
        Ok(()) => {}
        Err(_) => {
            mount_move(rootfs, "/").map_err(|e| {
                PivotError::Message(format!(
                    "mount MS_MOVE to `/`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
        }
    }

    chroot(".").map_err(|e| {
        PivotError::Message(format!(
            "chroot to `{rootfs_s}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    chdir("/").map_err(|e| {
        PivotError::Message(format!(
            "chdir to `{rootfs_s}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    reopen_dev_null()?;
    Ok(())
}

/// C `umount_or_hide`: detach, or cover with an empty tmpfs when locked.
#[cfg(target_os = "linux")]
fn umount_or_hide(target: &str) -> Result<(), PivotError> {
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

    match unmount(target, UnmountFlags::DETACH) {
        Ok(()) => Ok(()),
        Err(e) if e == Errno::INVAL => {
            let data = c"size=0k";
            mount("tmpfs", target, "tmpfs", MountFlags::empty(), Some(data))
                .map_err(|e2| PivotError::Message(format!("hide `{target}` with tmpfs: {e2}")))?;
            Ok(())
        }
        Err(_) => Ok(()),
    }
}

/// Re-point stdin/out/err at container `/dev/null` when they were host null.
///
/// Matches C `libcrun_reopen_dev_null`: fail if `/dev/null` cannot be opened
/// with `O_NOFOLLOW` or is not the null device (blocks symlink breakouts).
#[cfg(target_os = "linux")]
pub fn reopen_dev_null() -> Result<(), PivotError> {
    use libcrun_sys::rustix::fs::{FileType, Mode, OFlags, fstat, major, minor, open};
    use libcrun_sys::rustix::stdio::{dup2_stderr, dup2_stdin, dup2_stdout, stderr, stdin, stdout};

    let null = open(
        "/dev/null",
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| {
        PivotError::Message(format!(
            "open `/dev/null`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let null_stat = fstat(&null).map_err(|e| {
        PivotError::Message(format!(
            "stat `/dev/null`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let is_dev_null = FileType::from_raw_mode(null_stat.st_mode) == FileType::CharacterDevice
        && major(null_stat.st_rdev) == 1
        && minor(null_stat.st_rdev) == 3;
    if !is_dev_null {
        return Err(PivotError::Message(
            "`/dev/null` is not the null device".into(),
        ));
    }

    let is_null = |st: &libcrun_sys::rustix::fs::Stat| {
        FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice
            && major(st.st_rdev) == 1
            && minor(st.st_rdev) == 3
    };

    let st0 = fstat(stdin()).map_err(|e| {
        PivotError::Message(format!(
            "stat fd `0`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    if is_null(&st0) {
        dup2_stdin(&null).map_err(|e| {
            PivotError::Message(format!(
                "dup2 `0`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    let st1 = fstat(stdout()).map_err(|e| {
        PivotError::Message(format!(
            "stat fd `1`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    if is_null(&st1) {
        dup2_stdout(&null).map_err(|e| {
            PivotError::Message(format!(
                "dup2 `1`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    let st2 = fstat(stderr()).map_err(|e| {
        PivotError::Message(format!(
            "stat fd `2`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    if is_null(&st2) {
        dup2_stderr(&null).map_err(|e| {
            PivotError::Message(format!(
                "dup2 `2`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn do_pivot_root(_rootfs: &Path, _no_pivot: bool) -> Result<(), PivotError> {
    Err(PivotError::Message("pivot_root requires Linux".into()))
}

#[cfg(not(target_os = "linux"))]
pub fn do_pivot_root_with_mode(_rootfs: &Path, _mode: PivotMode) -> Result<(), PivotError> {
    Err(PivotError::Message("pivot_root requires Linux".into()))
}

#[cfg(not(target_os = "linux"))]
pub fn reopen_dev_null() -> Result<(), PivotError> {
    Ok(())
}
