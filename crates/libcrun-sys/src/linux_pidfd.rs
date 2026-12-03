//! `pidfd_open(2)` / `pidfd_send_signal(2)` wrappers.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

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

/// Reap the process behind `pidfd` (`waitid(P_PIDFD, fd, WEXITED)`).
///
/// Unlike `waitpid(pid)`, this can only ever observe that one process, so a
/// pid that was already reaped and reused by another child is never touched.
/// `ECHILD` means the process was already reaped.
pub fn pidfd_wait_exit(pidfd: &OwnedFd) -> Result<(), Errno> {
    /// `P_PIDFD` (Linux 5.4+): the id argument is a pidfd.
    const P_PIDFD: libc::idtype_t = 3;
    loop {
        // SAFETY: `siginfo_t` is plain old data; zero is a valid initial value
        // and `waitid` fills it on success.
        #[allow(unsafe_code)]
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `pidfd` is a valid owned fd for the call; `info` is a valid
        // out-pointer for the duration of the call.
        #[allow(unsafe_code)]
        let ret = unsafe {
            libc::waitid(
                P_PIDFD,
                pidfd.as_raw_fd() as libc::id_t,
                &mut info,
                libc::WEXITED,
            )
        };
        if ret == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(Errno::from_raw_os_error(
                err.raw_os_error().unwrap_or(libc::EINVAL),
            ));
        }
    }
}

/// `pidfd_send_signal(pidfd, sig, NULL, 0)` (C `syscall_pidfd_send_signal`).
pub fn pidfd_send_signal(pidfd: &OwnedFd, sig: i32) -> Result<(), Errno> {
    // SAFETY: kernel ignores `info`/`flags` when both are null/0 as C does.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd() as libc::c_int,
            sig as libc::c_int,
            std::ptr::null::<libc::c_void>(),
            0u32,
        )
    };
    if ret < 0 {
        Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL),
        ))
    } else {
        Ok(())
    }
}
