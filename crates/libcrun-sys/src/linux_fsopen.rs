//! `fsopen` / `fsconfig` / `fsmount` (new mount API).

use std::ffi::CString;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use rustix::io::Errno;

/// `FSOPEN_CLOEXEC`
pub const FSOPEN_CLOEXEC: u32 = 0x0000_0001;
/// `FSMOUNT_CLOEXEC`
pub const FSMOUNT_CLOEXEC: u32 = 0x0000_0001;

/// `FSCONFIG_SET_FLAG`
pub const FSCONFIG_SET_FLAG: u32 = 0;
/// `FSCONFIG_SET_STRING`
pub const FSCONFIG_SET_STRING: u32 = 1;
/// `FSCONFIG_CMD_CREATE`
pub const FSCONFIG_CMD_CREATE: u32 = 6;

fn errno_last() -> Errno {
    Errno::from_raw_os_error(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL),
    )
}

/// `fsopen(fs_name, flags)`.
pub fn fsopen(fs_name: &str, flags: u32) -> Result<OwnedFd, Errno> {
    let name = CString::new(fs_name).map_err(|_| Errno::INVAL)?;
    // SAFETY: fsopen with NUL-terminated fs name.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::syscall(libc::SYS_fsopen, name.as_ptr(), flags as libc::c_uint) };
    if ret < 0 {
        return Err(errno_last());
    }
    // SAFETY: fresh fd from fsopen.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
}

/// `fsconfig(fd, cmd, key, value, aux)`.
pub fn fsconfig(
    fd: impl std::os::fd::AsFd,
    cmd: u32,
    key: Option<&str>,
    value: Option<&str>,
    aux: i32,
) -> Result<(), Errno> {
    use std::os::fd::AsRawFd;
    let key_c = key
        .map(CString::new)
        .transpose()
        .map_err(|_| Errno::INVAL)?;
    let val_c = value
        .map(CString::new)
        .transpose()
        .map_err(|_| Errno::INVAL)?;
    let key_ptr = key_c
        .as_ref()
        .map(|c| c.as_ptr())
        .unwrap_or(std::ptr::null());
    let val_ptr = val_c
        .as_ref()
        .map(|c| c.as_ptr())
        .unwrap_or(std::ptr::null());
    // SAFETY: fsconfig with optional NUL-terminated strings.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fd.as_fd().as_raw_fd(),
            cmd as libc::c_uint,
            key_ptr,
            val_ptr,
            aux as libc::c_int,
        )
    };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

/// `fsmount(fs_fd, flags, attr_flags)`.
pub fn fsmount(
    fs_fd: impl std::os::fd::AsFd,
    flags: u32,
    attr_flags: u32,
) -> Result<OwnedFd, Errno> {
    use std::os::fd::AsRawFd;
    // SAFETY: fsmount on an open fscontext fd.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            fs_fd.as_fd().as_raw_fd(),
            flags as libc::c_uint,
            attr_flags as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(errno_last());
    }
    // SAFETY: fresh mount fd from fsmount.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
}

/// Open a detached filesystem mount via fsopen → create → fsmount.
///
/// Optional `source` and `context` (`context` / `rootcontext` style) are set
/// as string attributes when provided.
pub fn fsopen_mount(
    fstype: &str,
    source: Option<&str>,
    context_key: Option<&str>,
    context_val: Option<&str>,
) -> Result<OwnedFd, Errno> {
    fsopen_mount_with_data(fstype, source, context_key, context_val, &[])
}

/// Like [`fsopen_mount`], also applying `key=value` / flag options via fsconfig
/// (overlay `lowerdir=` / `upperdir=` / `workdir=`, tmpfs `mode=`, …).
pub fn fsopen_mount_with_data(
    fstype: &str,
    source: Option<&str>,
    context_key: Option<&str>,
    context_val: Option<&str>,
    data: &[String],
) -> Result<OwnedFd, Errno> {
    let fsfd = fsopen(fstype, FSOPEN_CLOEXEC)?;
    let src = source.unwrap_or(fstype);
    // Pseudo file systems (tmpfs, proc, ...) reject "source"; real failures
    // surface at FSCONFIG_CMD_CREATE (C).
    let _ = fsconfig(&fsfd, FSCONFIG_SET_STRING, Some("source"), Some(src), 0);
    // An unlabeled mount must not silently replace a requested label: the
    // caller decides whether to retry without it.
    if let Some(key) = context_key {
        fsconfig(&fsfd, FSCONFIG_SET_STRING, Some(key), context_val, 0)?;
    }
    for opt in data {
        if let Some((k, v)) = opt.split_once('=') {
            fsconfig(&fsfd, FSCONFIG_SET_STRING, Some(k), Some(v), 0)?;
        } else if !opt.is_empty() {
            fsconfig(&fsfd, FSCONFIG_SET_FLAG, Some(opt.as_str()), None, 0)?;
        }
    }
    fsconfig(&fsfd, FSCONFIG_CMD_CREATE, None, None, 0)?;
    fsmount(&fsfd, FSMOUNT_CLOEXEC, 0)
}
