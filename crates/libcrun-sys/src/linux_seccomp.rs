//! `seccomp(2)` load helpers (NEW_LISTENER / filter flags) + user-notify ioctl.

use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use rustix::io::Errno;

/// `SECCOMP_SET_MODE_FILTER`
pub const SECCOMP_SET_MODE_FILTER: u32 = 1;

/// `SECCOMP_FILTER_FLAG_TSYNC`
pub const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1;
/// `SECCOMP_FILTER_FLAG_LOG`
pub const SECCOMP_FILTER_FLAG_LOG: u32 = 1 << 1;
/// `SECCOMP_FILTER_FLAG_SPEC_ALLOW`
pub const SECCOMP_FILTER_FLAG_SPEC_ALLOW: u32 = 1 << 2;
/// `SECCOMP_FILTER_FLAG_NEW_LISTENER`
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: u32 = 1 << 3;
/// `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`
pub const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: u32 = 1 << 5;

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const u8,
}

/// Load a classic BPF seccomp filter via `seccomp(2)`.
///
/// When [`SECCOMP_FILTER_FLAG_NEW_LISTENER`] is set in `flags`, the returned
/// fd is the userspace notification listener (caller owns it). Otherwise
/// returns `Ok(None)`.
pub fn seccomp_set_mode_filter(bpf: &[u8], flags: u32) -> Result<Option<OwnedFd>, Errno> {
    if !bpf.len().is_multiple_of(8) {
        return Err(Errno::INVAL);
    }
    let ninsn = bpf.len() / 8;
    if ninsn > u16::MAX as usize {
        return Err(Errno::INVAL);
    }
    let prog = SockFprog {
        len: ninsn as u16,
        filter: bpf.as_ptr(),
    };
    // SAFETY: `bpf` is a well-formed sock_filter array for the duration of
    // the syscall; ownership of a NEW_LISTENER fd is transferred on success.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER as libc::c_long,
            flags as libc::c_ulong,
            &prog as *const SockFprog as *const libc::c_void,
        )
    };
    if ret < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ));
    }
    if flags & SECCOMP_FILTER_FLAG_NEW_LISTENER != 0 {
        #[allow(unsafe_code)]
        // SAFETY: kernel returned a fresh listener fd on success.
        Ok(Some(unsafe { OwnedFd::from_raw_fd(ret as i32) }))
    } else {
        Ok(None)
    }
}

/// Kernel `struct seccomp_notif_sizes` (via `SECCOMP_GET_NOTIF_SIZES`).
#[derive(Debug, Clone, Copy)]
pub struct SeccompNotifSizes {
    pub notif: u16,
    pub notif_resp: u16,
    pub data: u16,
}

/// Query notification structure sizes (`SECCOMP_GET_NOTIF_SIZES`).
pub fn seccomp_get_notif_sizes() -> Result<SeccompNotifSizes, Errno> {
    let mut sizes = libc::seccomp_notif_sizes {
        seccomp_notif: 0,
        seccomp_notif_resp: 0,
        seccomp_data: 0,
    };
    // SAFETY: sizes out-param owned by us for the syscall duration.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_NOTIF_SIZES as libc::c_long,
            0_u32 as libc::c_ulong,
            &mut sizes as *mut _ as *mut libc::c_void,
        )
    };
    if ret < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ));
    }
    Ok(SeccompNotifSizes {
        notif: sizes.seccomp_notif,
        notif_resp: sizes.seccomp_notif_resp,
        data: sizes.seccomp_data,
    })
}

/// `SECCOMP_IOCTL_NOTIF_RECV` into a zeroed buffer of `sizes.notif` bytes.
pub fn seccomp_notif_recv(fd: RawFd, notif_buf: &mut [u8]) -> Result<(), Errno> {
    notif_buf.fill(0);
    // SAFETY: ioctl with libc-defined SECCOMP_IOCTL_NOTIF_RECV; buffer sized
    // by caller from GET_NOTIF_SIZES / header sizeof.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::ioctl(
            fd,
            libc::SECCOMP_IOCTL_NOTIF_RECV,
            notif_buf.as_mut_ptr() as *mut libc::c_void,
        )
    };
    if ret < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ));
    }
    Ok(())
}

/// `SECCOMP_IOCTL_NOTIF_SEND` from a prepared response buffer.
pub fn seccomp_notif_send(fd: RawFd, resp_buf: &[u8]) -> Result<(), Errno> {
    // SAFETY: ioctl with libc-defined SECCOMP_IOCTL_NOTIF_SEND.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::ioctl(
            fd,
            libc::SECCOMP_IOCTL_NOTIF_SEND,
            resp_buf.as_ptr() as *const libc::c_void,
        )
    };
    if ret < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ));
    }
    Ok(())
}

/// One notification: recv, respond with `-ENOTSUP` (C default when no plugin
/// handles the request). Returns `Ok(false)` on `ENOENT` (spurious wake).
pub fn seccomp_notif_reply_enotsup(fd: RawFd) -> Result<bool, Errno> {
    let sizes = seccomp_get_notif_sizes()?;
    let mut req = vec![0_u8; sizes.notif as usize];
    let mut resp = vec![0_u8; sizes.notif_resp as usize];
    match seccomp_notif_recv(fd, &mut req) {
        Ok(()) => {}
        Err(e) if e == Errno::NOENT => return Ok(false),
        Err(e) => return Err(e),
    }
    // Layout of `struct seccomp_notif_resp` (linux/seccomp.h):
    //   u64 id; s32 error; u32 val; u32 flags;
    // Copy id from request (first 8 bytes of seccomp_notif).
    if req.len() >= 8 && resp.len() >= 16 {
        resp[..8].copy_from_slice(&req[..8]);
        let err = (-libc::ENOTSUP).to_ne_bytes();
        resp[8..12].copy_from_slice(&err);
        // val + flags already zero.
    }
    match seccomp_notif_send(fd, &resp) {
        Ok(()) => Ok(true),
        Err(e) if e == Errno::NOENT => Ok(false),
        Err(e) => Err(e),
    }
}
