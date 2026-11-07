//! Terminal ioctl helpers (`TIOCGPTPEER`, `TIOCSCTTY`, `TIOCSWINSZ`).

use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::io::Errno;

/// `TIOCGPTPEER` — `_IO('T', 0x41)` (not always in older libc headers).
const TIOCGPTPEER: libc::c_ulong = 0x5441;

/// Open the pty slave via `TIOCGPTPEER` (Linux ≥ 4.13), or return `Err` to fall back.
pub fn ioctl_tiocgptpeer(master: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    // SAFETY: TIOCGPTPEER on a ptmx master returns a new slave fd.
    #[allow(unsafe_code)]
    let fd = unsafe {
        libc::ioctl(
            master.as_raw_fd(),
            TIOCGPTPEER as _,
            (libc::O_RDWR | libc::O_CLOEXEC) as libc::c_int,
        )
    };
    if fd < 0 {
        Err(errno_last())
    } else {
        // SAFETY: ioctl returned a fresh owned fd.
        #[allow(unsafe_code)]
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

/// Make the calling process a session leader controlling tty on `fd` (`TIOCSCTTY`).
pub fn ioctl_tiocsctty(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    // SAFETY: TIOCSCTTY on a slave pty fd.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSCTTY as _, 0) };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

/// Set window size on `fd` (`TIOCSWINSZ`).
pub fn ioctl_tiocswinsz(fd: BorrowedFd<'_>, rows: u16, cols: u16) -> Result<(), Errno> {
    let mut ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ with a winsize we own.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSWINSZ as _, &mut ws as *mut _) };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

use std::os::fd::FromRawFd;

fn errno_last() -> Errno {
    Errno::from_raw_os_error(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL),
    )
}

/// Dup `src` onto stdin/stdout/stderr (fds 0,1,2) without CLOEXEC.
pub fn dup_to_stdio(src: RawFd) -> Result<(), Errno> {
    for dst in 0..3 {
        // SAFETY: dup2 onto well-known stdio fds.
        #[allow(unsafe_code)]
        let ret = unsafe { libc::dup2(src, dst) };
        if ret < 0 {
            return Err(errno_last());
        }
    }
    Ok(())
}
