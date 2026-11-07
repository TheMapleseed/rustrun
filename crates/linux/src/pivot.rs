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

/// Enter `rootfs` as the new `/` (C `do_pivot` / chroot fallback).
#[cfg(target_os = "linux")]
pub fn do_pivot_root(rootfs: &Path, no_pivot: bool) -> Result<(), PivotError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::mount::{MountPropagationFlags, UnmountFlags, mount_change, unmount};
    use libcrun_sys::rustix::process::{chdir, chroot, fchdir, pivot_root};

    if no_pivot {
        chroot(rootfs).map_err(|e| PivotError::Message(format!("chroot: {e}")))?;
        chdir("/").map_err(|e| PivotError::Message(format!("chdir /: {e}")))?;
        reopen_dev_null()?;
        return Ok(());
    }

    let oldroot = open(
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::PATH,
        Mode::empty(),
    )
    .map_err(|e| PivotError::Message(format!("open `/`: {e}")))?;
    let newroot = open(
        rootfs,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::PATH,
        Mode::empty(),
    )
    .map_err(|e| PivotError::Message(format!("open `{}`: {e}", rootfs.display())))?;

    fchdir(newroot.as_fd()).map_err(|e| PivotError::Message(format!("fchdir rootfs: {e}")))?;
    pivot_root(".", ".").map_err(|e| PivotError::Message(format!("pivot_root: {e}")))?;
    fchdir(oldroot.as_fd()).map_err(|e| PivotError::Message(format!("fchdir oldroot: {e}")))?;

    mount_change(
        ".",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .map_err(|e| PivotError::Message(format!("make oldroot private: {e}")))?;

    loop {
        match unmount(".", UnmountFlags::DETACH) {
            Ok(()) => {}
            Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL => break,
            Err(e) => {
                return Err(PivotError::Message(format!("umount2 oldroot: {e}")));
            }
        }
    }

    chdir("/").map_err(|e| PivotError::Message(format!("chdir /: {e}")))?;
    reopen_dev_null()?;
    Ok(())
}

/// Re-point stdin/out/err at container `/dev/null` when they were host null.
#[cfg(target_os = "linux")]
pub fn reopen_dev_null() -> Result<(), PivotError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, fstat, major, minor, open};
    use libcrun_sys::rustix::stdio::{dup2_stderr, dup2_stdin, dup2_stdout, stderr, stdin, stdout};

    let null = match open(
        "/dev/null",
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return Ok(()), // Best-effort; container may lack /dev/null yet.
    };
    let null_stat = match fstat(&null) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };

    let is_null = |st: &libcrun_sys::rustix::fs::Stat| {
        st.st_rdev == null_stat.st_rdev || (major(st.st_rdev) == 1 && minor(st.st_rdev) == 3)
    };

    if let Ok(st) = fstat(stdin()) {
        if is_null(&st) {
            let _ = dup2_stdin(&null);
        }
    }
    if let Ok(st) = fstat(stdout()) {
        if is_null(&st) {
            let _ = dup2_stdout(&null);
        }
    }
    if let Ok(st) = fstat(stderr()) {
        if is_null(&st) {
            let _ = dup2_stderr(&null);
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn do_pivot_root(_rootfs: &Path, _no_pivot: bool) -> Result<(), PivotError> {
    Err(PivotError::Message("pivot_root requires Linux".into()))
}

#[cfg(not(target_os = "linux"))]
pub fn reopen_dev_null() -> Result<(), PivotError> {
    Ok(())
}
