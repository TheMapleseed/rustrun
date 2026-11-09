//! `openat2(2)` with `RESOLVE_*` flags.

use std::ffi::CString;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use rustix::io::Errno;

/// `RESOLVE_NO_XDEV` — do not cross mount points.
pub const RESOLVE_NO_XDEV: u64 = 0x01;
/// `RESOLVE_NO_MAGICLINKS` — block procfs-style magic links.
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
/// `RESOLVE_NO_SYMLINKS` — block all symlinks.
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
/// `RESOLVE_BENEATH` — path must stay under dirfd.
pub const RESOLVE_BENEATH: u64 = 0x08;
/// `RESOLVE_IN_ROOT` — treat dirfd as root for resolution.
pub const RESOLVE_IN_ROOT: u64 = 0x10;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// `openat2(dirfd, path, flags, mode, resolve)`.
pub fn openat2(
    dirfd: Option<BorrowedFd<'_>>,
    path: &str,
    flags: u64,
    mode: u64,
    resolve: u64,
) -> Result<OwnedFd, Errno> {
    let c_path = CString::new(path).map_err(|_| Errno::INVAL)?;
    let how = OpenHow {
        flags,
        mode,
        resolve,
    };
    let raw_dir: RawFd = dirfd.map(|d| d.as_raw_fd()).unwrap_or(libc::AT_FDCWD);
    // SAFETY: openat2 with NUL path and stack-local open_how.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            raw_dir,
            c_path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if ret < 0 {
        Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOSYS),
        ))
    } else {
        // SAFETY: fresh fd from openat2.
        #[allow(unsafe_code)]
        Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
    }
}
