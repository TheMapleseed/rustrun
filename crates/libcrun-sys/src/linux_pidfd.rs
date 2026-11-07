//! `pidfd_open(2)` wrapper.

use std::os::fd::OwnedFd;

use rustix::io::Errno;

/// `pidfd_open(pid, flags)` — returns an owned pidfd.
pub fn pidfd_open(pid: i32, flags: u32) -> Result<OwnedFd, Errno> {
    // SAFETY: pidfd_open takes a process id and flags; returns a new fd.
    #[allow(unsafe_code)]
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, flags) };
    if fd < 0 {
        Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL),
        ))
    } else {
        // SAFETY: syscall returned a fresh owned fd.
        #[allow(unsafe_code)]
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }
}

use std::os::fd::FromRawFd;
