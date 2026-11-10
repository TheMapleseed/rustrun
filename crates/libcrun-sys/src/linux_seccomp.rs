//! `seccomp(2)` load helpers (NEW_LISTENER / filter flags).

use std::os::fd::{FromRawFd, OwnedFd};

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
    if bpf.len() % 8 != 0 {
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
