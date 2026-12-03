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

/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (linux/seccomp.h).
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

/// Zeroed, 8-byte aligned buffer at least as large as both the kernel's
/// structure and the `libc` definition, so the kernel and the field accessors
/// never touch memory outside it.
struct AlignedBuf {
    words: Vec<u64>,
}

impl AlignedBuf {
    fn zeroed(kernel_len: u16, min_len: usize) -> Self {
        let len = usize::from(kernel_len).max(min_len);
        Self {
            words: vec![0; len.div_ceil(8)],
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.words.len() * 8
    }

    fn clear(&mut self) {
        self.words.fill(0);
    }

    fn as_mut_ptr(&mut self) -> *mut libc::c_void {
        self.words.as_mut_ptr().cast()
    }

    fn as_ptr(&self) -> *const libc::c_void {
        self.words.as_ptr().cast()
    }
}

/// How the final `seccomp_notif_resp` is completed (C
/// `libcrun_seccomp_notify_plugins`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompNotifResponse {
    /// No handler: fail the syscall with `-ENOTSUP`, flags cleared.
    Enotsup,
    /// Send the response as prepared by a plugin.
    AsPrepared,
    /// Send the plugin response with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` added.
    Continue,
}

/// Request/response scratch space for `SECCOMP_IOCTL_NOTIF_*`, sized from
/// `SECCOMP_GET_NOTIF_SIZES`.
pub struct SeccompNotifBuffers {
    sizes: SeccompNotifSizes,
    req: AlignedBuf,
    resp: AlignedBuf,
}

impl SeccompNotifBuffers {
    pub fn new() -> Result<Self, Errno> {
        Ok(Self::with_sizes(seccomp_get_notif_sizes()?))
    }

    pub fn with_sizes(sizes: SeccompNotifSizes) -> Self {
        Self {
            sizes,
            req: AlignedBuf::zeroed(sizes.notif, std::mem::size_of::<libc::seccomp_notif>()),
            resp: AlignedBuf::zeroed(
                sizes.notif_resp,
                std::mem::size_of::<libc::seccomp_notif_resp>(),
            ),
        }
    }

    pub fn sizes(&self) -> SeccompNotifSizes {
        self.sizes
    }

    /// `SECCOMP_IOCTL_NOTIF_RECV` into the zeroed request; the response is
    /// zeroed as well (C `memset` both before receiving).
    pub fn recv(&mut self, fd: RawFd) -> Result<(), Errno> {
        self.req.clear();
        self.resp.clear();
        // SAFETY: the request buffer is aligned and at least as large as the
        // kernel's `struct seccomp_notif` (GET_NOTIF_SIZES).
        #[allow(unsafe_code)]
        let ret = unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV, self.req.as_mut_ptr()) };
        if ret < 0 {
            return Err(errno_last());
        }
        Ok(())
    }

    /// Fill in the response id (and error/flags per `kind`), then
    /// `SECCOMP_IOCTL_NOTIF_SEND`.
    pub fn send(&mut self, fd: RawFd, kind: SeccompNotifResponse) -> Result<(), Errno> {
        let id = self.request().id;
        let resp = self.response_mut();
        match kind {
            SeccompNotifResponse::Enotsup => {
                resp.error = -libc::ENOTSUP;
                resp.flags = 0;
            }
            SeccompNotifResponse::AsPrepared => {}
            SeccompNotifResponse::Continue => resp.flags |= SECCOMP_USER_NOTIF_FLAG_CONTINUE,
        }
        resp.id = id;
        // SAFETY: the response buffer is aligned and at least as large as the
        // kernel's `struct seccomp_notif_resp`.
        #[allow(unsafe_code)]
        let ret = unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND, self.resp.as_ptr()) };
        if ret < 0 {
            return Err(errno_last());
        }
        Ok(())
    }

    pub fn request(&self) -> &libc::seccomp_notif {
        // SAFETY: aligned, zero-initialised and at least `size_of::<seccomp_notif>()`
        // bytes; every bit pattern is a valid `seccomp_notif`.
        #[allow(unsafe_code)]
        unsafe {
            &*self.req.as_ptr().cast::<libc::seccomp_notif>()
        }
    }

    pub fn response_mut(&mut self) -> &mut libc::seccomp_notif_resp {
        // SAFETY: aligned, zero-initialised and at least
        // `size_of::<seccomp_notif_resp>()` bytes; all bit patterns are valid.
        #[allow(unsafe_code)]
        unsafe {
            &mut *self.resp.as_mut_ptr().cast::<libc::seccomp_notif_resp>()
        }
    }

    /// Raw pointers for the C plugin ABI (`handle_request`).
    pub(crate) fn raw_parts(
        &mut self,
    ) -> (*mut libc::seccomp_notif, *mut libc::seccomp_notif_resp) {
        (self.req.as_mut_ptr().cast(), self.resp.as_mut_ptr().cast())
    }

    #[cfg(test)]
    fn lens(&self) -> (usize, usize) {
        (self.req.len(), self.resp.len())
    }
}

fn errno_last() -> Errno {
    Errno::from_raw_os_error(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO),
    )
}

/// One notification: recv, respond with `-ENOTSUP` (C default when no plugin
/// handles the request). Returns `Ok(false)` on `ENOENT` (spurious wake).
pub fn seccomp_notif_reply_enotsup(fd: RawFd) -> Result<bool, Errno> {
    let mut bufs = SeccompNotifBuffers::new()?;
    match bufs.recv(fd) {
        Ok(()) => {}
        Err(e) if e == Errno::NOENT => return Ok(false),
        Err(e) => return Err(e),
    }
    match bufs.send(fd, SeccompNotifResponse::Enotsup) {
        Ok(()) => Ok(true),
        Err(e) if e == Errno::NOENT => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod notif_tests {
    use super::*;

    #[test]
    fn buffers_cover_libc_structs_even_for_small_kernel_sizes() {
        let bufs = SeccompNotifBuffers::with_sizes(SeccompNotifSizes {
            notif: 8,
            notif_resp: 8,
            data: 8,
        });
        let (req, resp) = bufs.lens();
        assert!(req >= std::mem::size_of::<libc::seccomp_notif>());
        assert!(resp >= std::mem::size_of::<libc::seccomp_notif_resp>());
    }

    #[test]
    fn enotsup_response_sets_error_not_val() {
        let mut bufs = SeccompNotifBuffers::with_sizes(SeccompNotifSizes {
            notif: 80,
            notif_resp: 24,
            data: 64,
        });
        let r = bufs.response_mut();
        r.val = 7;
        r.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        // Exercise the field logic without a listener fd: send fails with EBADF
        // after the response has been completed.
        assert!(bufs.send(-1, SeccompNotifResponse::Enotsup).is_err());
        let r = bufs.response_mut();
        assert_eq!(r.error, -libc::ENOTSUP);
        assert_eq!(r.flags, 0);
        assert_eq!(r.val, 7);

        r.flags = 0;
        assert!(bufs.send(-1, SeccompNotifResponse::Continue).is_err());
        assert_eq!(bufs.response_mut().flags, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
    }
}
