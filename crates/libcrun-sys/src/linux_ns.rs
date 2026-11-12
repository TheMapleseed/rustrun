//! Namespace ioctl helpers (`NS_GET_USERNS`, `NS_GET_PARENT`).

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use rustix::io::Errno;

/// `NSIO` ioctl type for namespace operations.
const NSIO: libc::c_ulong = 0xb7;
/// `NS_GET_USERNS` — owning user namespace of a namespace fd.
const NS_GET_USERNS: libc::c_ulong = nix_io(NSIO, 0x1);
/// `NS_GET_PARENT` — parent of a user/pid namespace fd.
const NS_GET_PARENT: libc::c_ulong = nix_io(NSIO, 0x2);

const fn nix_io(ty: libc::c_ulong, nr: libc::c_ulong) -> libc::c_ulong {
    // _IO(type, nr) on Linux: (IOC_NONE << 30) | (type << 8) | nr
    (ty << 8) | nr
}

fn errno_last() -> Errno {
    Errno::from_raw_os_error(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL),
    )
}

fn ns_ioctl(fd: BorrowedFd<'_>, req: libc::c_ulong) -> Result<OwnedFd, Errno> {
    // SAFETY: NS_GET_* ioctls return a fresh owned namespace fd.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::ioctl(fd.as_raw_fd(), req as _, 0_usize) };
    if ret < 0 {
        return Err(errno_last());
    }
    // SAFETY: kernel returned a new fd owned by the caller.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
}

/// `setns(2)` with an explicit `nstype` bit mask (C `setns(pidfd, all_flags)`).
pub fn setns_flags(ns_fd: impl AsFd, nstype: u64) -> Result<(), Errno> {
    // SAFETY: setns on a valid namespace/pidfd with CLONE_NEW* bits.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::setns(ns_fd.as_fd().as_raw_fd(), nstype as libc::c_int) };
    if ret < 0 {
        Err(errno_last())
    } else {
        Ok(())
    }
}

/// Owning user namespace of `ns_fd` (`ioctl(NS_GET_USERNS)`).
pub fn ns_get_userns(ns_fd: impl AsFd) -> Result<OwnedFd, Errno> {
    ns_ioctl(ns_fd.as_fd(), NS_GET_USERNS)
}

/// Parent namespace of a user/pid namespace (`ioctl(NS_GET_PARENT)`).
pub fn ns_get_parent(ns_fd: impl AsFd) -> Result<OwnedFd, Errno> {
    ns_ioctl(ns_fd.as_fd(), NS_GET_PARENT)
}
