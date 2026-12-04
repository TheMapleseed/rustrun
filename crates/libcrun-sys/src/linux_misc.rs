//! Safe wrappers for Linux syscalls not yet covered by rustix.

use std::ffi::CString;
use std::os::raw::{c_char, c_long, c_ulong};

use rustix::io::Errno;

/// `PER_LINUX` — native Linux personality.
pub const PER_LINUX: c_ulong = 0;
/// `PER_LINUX32` — 32-bit personality on 64-bit kernels.
pub const PER_LINUX32: c_ulong = 8;

const KEYCTL_JOIN_SESSION_KEYRING: c_ulong = 1;

/// `personality(2)` — set the process execution domain.
pub fn personality(persona: c_ulong) -> Result<c_ulong, Errno> {
    // SAFETY: personality takes only an integer domain value.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::personality(persona) };
    if ret < 0 {
        Err(errno_last())
    } else {
        Ok(ret as c_ulong)
    }
}

/// `keyctl(KEYCTL_JOIN_SESSION_KEYRING, name)` — join/create a session keyring.
pub fn keyctl_join_session_keyring(name: Option<&str>) -> Result<c_long, Errno> {
    let c_name = match name {
        Some(n) if !n.is_empty() => Some(CString::new(n).map_err(|_| Errno::INVAL)?),
        _ => None,
    };
    let ptr = c_name
        .as_ref()
        .map(|s| s.as_ptr())
        .unwrap_or(std::ptr::null());
    // SAFETY: KEYCTL_JOIN_SESSION_KEYRING with optional C string; remaining args unused.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_JOIN_SESSION_KEYRING,
            ptr as c_ulong,
            0_u64,
            0_u64,
            0_u64,
        )
    };
    if ret < 0 { Err(errno_last()) } else { Ok(ret) }
}

/// Bring up the loopback interface (`lo`) in the current netns.
///
/// C `libcrun_configure_network`: prefer `AF_INET` + `SIOCSIFFLAGS`; when the
/// datagram socket cannot be created, fall back to `RTM_NEWLINK` on
/// `NETLINK_ROUTE` (ifi_index=1, `IFF_UP`).
///
/// On error returns `(errno, C op text)` so callers can format like
/// `crun_make_error(err, errno, "ioctl SIOCSIFFLAGS")`.
pub fn set_loopback_up() -> Result<(), (Errno, &'static str)> {
    // SAFETY: open an AF_INET datagram socket for ioctl.
    #[allow(unsafe_code)]
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock >= 0 {
        let mut ifr = Ifreq::lo_up();
        // SAFETY: sock owned by us; ifr has name "lo" and IFF_UP|IFF_RUNNING.
        #[allow(unsafe_code)]
        let ret = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &mut ifr as *mut _) };
        let err = if ret < 0 { Some(errno_last()) } else { None };
        // SAFETY: close the socket we opened.
        #[allow(unsafe_code)]
        let _ = unsafe { libc::close(sock) };
        return match err {
            Some(e) => Err((e, "ioctl SIOCSIFFLAGS")),
            None => Ok(()),
        };
    }
    set_loopback_up_netlink()
}

/// C netlink fallback when `socket(AF_INET, SOCK_DGRAM, 0)` fails.
fn set_loopback_up_netlink() -> Result<(), (Errno, &'static str)> {
    #[repr(C)]
    struct IfInfoMsg {
        family: u8,
        _pad: u8,
        type_: u16,
        index: i32,
        flags: u32,
        change: u32,
    }
    #[repr(C)]
    struct NlMsgHdr {
        len: u32,
        type_: u16,
        flags: u16,
        seq: u32,
        pid: u32,
    }
    const RTM_NEWLINK: u16 = 16;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_ACK: u16 = 0x04;
    const NLMSG_ERROR: u16 = 0x02;

    let hdr_len = std::mem::size_of::<NlMsgHdr>() + std::mem::size_of::<IfInfoMsg>();
    // C uses `sizeof(nlmsghdr) + sizeof(nlmsgerr)` for the send/recv buffer.
    let mut buf = vec![0_u8; std::mem::size_of::<NlMsgHdr>() + 4 + hdr_len];
    let hdr = NlMsgHdr {
        len: hdr_len as u32,
        type_: RTM_NEWLINK,
        flags: NLM_F_REQUEST | NLM_F_ACK,
        seq: 1,
        pid: 0,
    };
    let msg = IfInfoMsg {
        family: libc::AF_UNSPEC as u8,
        _pad: 0,
        type_: 0,
        index: 1,
        flags: libc::IFF_UP as u32,
        change: libc::IFF_UP as u32,
    };
    // SAFETY: write fixed headers into the buffer.
    #[allow(unsafe_code)]
    unsafe {
        std::ptr::write_unaligned(buf.as_mut_ptr() as *mut NlMsgHdr, hdr);
        std::ptr::write_unaligned(
            buf.as_mut_ptr().add(std::mem::size_of::<NlMsgHdr>()) as *mut IfInfoMsg,
            msg,
        );
    }

    // SAFETY: PF_NETLINK SOCK_RAW|CLOEXEC NETLINK_ROUTE.
    #[allow(unsafe_code)]
    let sock = unsafe {
        libc::socket(
            libc::PF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if sock < 0 {
        return Err((errno_last(), "socket PF_NETLINK"));
    }

    // SAFETY: sockaddr_nl POD; zeroed is a valid empty address.
    #[allow(unsafe_code)]
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: getpid is always defined for the calling process.
    #[allow(unsafe_code)]
    {
        addr.nl_pid = unsafe { libc::getpid() as u32 };
    }
    // SAFETY: bind to netlink.
    #[allow(unsafe_code)]
    let bind_ret = unsafe {
        libc::bind(
            sock,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of_val(&addr) as libc::socklen_t,
        )
    };
    if bind_ret < 0 {
        let e = errno_last();
        // SAFETY: close on failure.
        #[allow(unsafe_code)]
        unsafe {
            libc::close(sock);
        }
        return Err((e, "bind PF_NETLINK"));
    }

    // SAFETY: sockaddr_nl for kernel (nl_pid=0).
    #[allow(unsafe_code)]
    let mut addr_to: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr_to.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: send RTM_NEWLINK request.
    #[allow(unsafe_code)]
    let sent = unsafe {
        libc::sendto(
            sock,
            buf.as_ptr() as *const _,
            buf.len(),
            0,
            &addr_to as *const _ as *const libc::sockaddr,
            std::mem::size_of_val(&addr_to) as libc::socklen_t,
        )
    };
    if sent < 0 {
        let e = errno_last();
        // SAFETY: close on failure.
        #[allow(unsafe_code)]
        unsafe {
            libc::close(sock);
        }
        return Err((e, "sendto PF_NETLINK"));
    }

    // SAFETY: receive ACK / error.
    #[allow(unsafe_code)]
    let got = unsafe {
        libc::recvfrom(
            sock,
            buf.as_mut_ptr() as *mut _,
            buf.len(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    // SAFETY: close after recv.
    #[allow(unsafe_code)]
    unsafe {
        libc::close(sock);
    }
    if got < 0 {
        return Err((errno_last(), "recvfrom PF_NETLINK"));
    }
    if (got as usize) < std::mem::size_of::<NlMsgHdr>() {
        return Err((Errno::INVAL, "netlink error while configuring network"));
    }
    // SAFETY: buffer holds at least an nlmsghdr.
    #[allow(unsafe_code)]
    let hdr_recv = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const NlMsgHdr) };
    if hdr_recv.type_ == NLMSG_ERROR {
        if (got as usize) < std::mem::size_of::<NlMsgHdr>() + 4 {
            return Err((Errno::INVAL, "netlink error while configuring network"));
        }
        // nlmsgerr.error is an i32 immediately after the header.
        // SAFETY: ACK payload present.
        #[allow(unsafe_code)]
        let err_code = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(std::mem::size_of::<NlMsgHdr>()) as *const i32)
        };
        // 0 means success acknowledgement (NLM_F_ACK).
        if err_code < 0 {
            return Err((
                Errno::from_raw_os_error(-err_code),
                "netlink error while configuring network",
            ));
        }
    }
    Ok(())
}

fn errno_last() -> Errno {
    Errno::from_raw_os_error(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL),
    )
}

/// Well-known signal numbers for wait loops (avoid rustix `Signal` naming gaps).
pub mod signal_number {
    pub const CHLD: u32 = libc::SIGCHLD as u32;
    pub const WINCH: u32 = libc::SIGWINCH as u32;
}

/// `kill(pid, sig)` with a raw signal number (C `kill(pid, ssi_signo)`).
pub fn kill_raw(pid: rustix::process::Pid, sig: i32) -> Result<(), Errno> {
    let raw = pid.as_raw_nonzero().get();
    // SAFETY: positive pid from `Pid`; sig is a kernel signal number.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::kill(raw, sig) };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

/// `_exit(2)` — terminate immediately without running atexit/`Drop` (C `_safe_exit`).
///
/// Must be used after `fork`/`clone` in the child: `std::process::exit` runs
/// libc `exit` handlers that are unsafe in a forked process.
pub fn exit_immediately(code: i32) -> ! {
    // SAFETY: `_exit` never returns; no libc atexit / Rust destructors run.
    #[allow(unsafe_code)]
    unsafe {
        libc::_exit(code)
    }
}

/// `clearenv(3)` — drop the process environment (C `setup_environment`).
///
/// Only safe in a single-threaded child after fork/clone.
pub fn clearenv() -> Result<(), Errno> {
    // SAFETY: libc clearenv; child is single-threaded on the create path.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::clearenv() };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

/// `setenv(3)` — set `name=value`, overwriting any previous value.
pub fn setenv(name: &str, value: &str) -> Result<(), Errno> {
    let c_name = CString::new(name).map_err(|_| Errno::INVAL)?;
    let c_value = CString::new(value).map_err(|_| Errno::INVAL)?;
    // SAFETY: setenv copies name/value; pointers need only be valid for the call.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::setenv(c_name.as_ptr(), c_value.as_ptr(), 1) };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

/// `prctl(PR_SET_CHILD_SUBREAPER, 1)` — become subreaper for orphaned children.
///
/// Required so a pid-namespace intermediate can exit and the container init is
/// still waitable by the runtime (C `libcrun_container_run_internal`).
pub fn set_child_subreaper() -> Result<(), Errno> {
    // rustix takes `Option<Pid>`; any nonzero enables. Use pid 1 as the flag.
    let flag = rustix::process::Pid::from_raw(1).ok_or(Errno::INVAL)?;
    rustix::process::set_child_subreaper(Some(flag))
}

/// `prctl(PR_SET_DUMPABLE, dumpable)` — control core dumps / `/proc/self` access.
pub fn set_dumpable(dumpable: bool) -> Result<(), Errno> {
    use rustix::process::{DumpableBehavior, set_dumpable_behavior};
    let cfg = if dumpable {
        DumpableBehavior::Dumpable
    } else {
        DumpableBehavior::NotDumpable
    };
    set_dumpable_behavior(cfg)
}

/// `prctl(PR_SET_NAME, name)` — set the thread name (C handler path before `run_func`).
///
/// The kernel truncates to 15 bytes; pass the handler vtable name as C does.
pub fn set_process_name(name: &str) -> Result<(), Errno> {
    let cname = CString::new(name).map_err(|_| Errno::INVAL)?;
    rustix::thread::set_name(&cname)
}

/// Block all signals (C `block_signals` via `sigprocmask(SIG_BLOCK, fillset)`).
pub fn block_all_signals() -> Result<(), Errno> {
    // SAFETY: stack-allocated sigset_t filled then passed to sigprocmask.
    #[allow(unsafe_code)]
    unsafe {
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigfillset(mask.as_mut_ptr()) < 0 {
            return Err(errno_last());
        }
        if libc::sigprocmask(libc::SIG_BLOCK, mask.as_ptr(), std::ptr::null_mut()) < 0 {
            return Err(errno_last());
        }
    }
    Ok(())
}

/// `signalfd(-1, mask, SFD_CLOEXEC)` over a filled signal set (C `create_signalfd`).
///
/// Caller should already have blocked the same set via [`block_all_signals`].
pub fn create_signalfd() -> Result<rustix::fd::OwnedFd, Errno> {
    use std::os::fd::{FromRawFd, RawFd};
    // SAFETY: fillset then signalfd; transfer ownership into rustix OwnedFd.
    #[allow(unsafe_code)]
    unsafe {
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigfillset(mask.as_mut_ptr()) < 0 {
            return Err(errno_last());
        }
        let fd = libc::signalfd(-1, mask.as_ptr(), libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(errno_last());
        }
        Ok(rustix::fd::OwnedFd::from_raw_fd(fd as RawFd))
    }
}

/// Read one `signalfd_siginfo` and return `ssi_signo`.
pub fn read_signalfd_signo(fd: impl std::os::fd::AsFd) -> Result<u32, Errno> {
    use std::os::fd::AsRawFd;
    // SAFETY: read into a kernel-defined signalfd_siginfo on the stack.
    #[allow(unsafe_code)]
    unsafe {
        let mut info: libc::signalfd_siginfo = std::mem::zeroed();
        let nbytes = std::mem::size_of_val(&info);
        let ret = libc::read(
            fd.as_fd().as_raw_fd(),
            (&raw mut info) as *mut libc::c_void,
            nbytes,
        );
        if ret < 0 {
            return Err(errno_last());
        }
        if ret as usize != nbytes {
            return Err(Errno::INVAL);
        }
        Ok(info.ssi_signo)
    }
}

/// Unblock all signals and reset handlers to `SIG_DFL` (C `unblock_signals`).
pub fn unblock_all_signals() -> Result<(), Errno> {
    // SAFETY: fillset + sigprocmask + per-signal sigaction(SIG_DFL).
    #[allow(unsafe_code)]
    unsafe {
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigfillset(mask.as_mut_ptr()) < 0 {
            return Err(errno_last());
        }
        if libc::sigprocmask(libc::SIG_UNBLOCK, mask.as_ptr(), std::ptr::null_mut()) < 0 {
            return Err(errno_last());
        }
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = libc::SIG_DFL;
        // Signals are 1..=_NSIG (64, SIGRTMAX); C loops below glibc `NSIG`
        // (65). EINVAL for unused slots is ignored (C parity).
        for sig in 1..=64 {
            let ret = libc::sigaction(sig, &act, std::ptr::null_mut());
            if ret < 0 {
                let e = errno_last();
                if e != Errno::INVAL {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

/// Restore `SIGPIPE` to `SIG_DFL`.
///
/// The Rust runtime sets `SIGPIPE` to `SIG_IGN` before `main`, so a write to a
/// closed pipe (`crun --version | head -1`) panics inside `println!` instead of
/// terminating the process like a C program, and every child inherits the
/// ignored disposition across `exec`.
pub fn restore_default_sigpipe() -> Result<(), Errno> {
    set_default_disposition(libc::SIGPIPE)
}

/// Restore `SIGCHLD` to `SIG_DFL` without `SA_NOCLDWAIT`.
///
/// Both are inherited across `exec` from whoever started us. Either one makes
/// the kernel reap our children itself and discard their exit status, so the
/// container's exit code is lost (`waitpid` reports `ECHILD`).
pub fn restore_default_sigchld() -> Result<(), Errno> {
    set_default_disposition(libc::SIGCHLD)
}

fn set_default_disposition(signo: libc::c_int) -> Result<(), Errno> {
    // SAFETY: `sigaction` with `SIG_DFL`, no flags and a zeroed mask; no
    // handler runs.
    #[allow(unsafe_code)]
    unsafe {
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = libc::SIG_DFL;
        if libc::sigaction(signo, &act, std::ptr::null_mut()) < 0 {
            return Err(errno_last());
        }
    }
    Ok(())
}

static FORWARD_TO_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
/// pidfd of [`FORWARD_TO_PID`], or -1 when the kernel has no pidfds.
static FORWARD_TO_PIDFD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Signal handler that re-sends the signal to the forwarding target.
///
/// Through its pidfd when there is one: that can only ever reach the process
/// it was opened for, never a later process that reused the pid.
#[allow(unsafe_code)]
extern "C" fn forward_signal_handler(sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    // SAFETY: errno is thread-local; saved and restored so the interrupted
    // code does not see the forwarding syscall's error.
    let saved_errno = unsafe { *libc::__errno_location() };
    let pidfd = FORWARD_TO_PIDFD.load(Ordering::SeqCst);
    if pidfd >= 0 {
        // SAFETY: async-signal-safe raw syscall; a closed or reused fd number
        // only makes it fail (EBADF, or EINVAL for a non-pidfd).
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            );
        }
    } else {
        let pid = FORWARD_TO_PID.load(Ordering::SeqCst);
        if pid > 0 {
            // SAFETY: kill a positive pid with the same signal we received.
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }
    // SAFETY: see above.
    unsafe { *libc::__errno_location() = saved_errno };
}

/// Holds the signal-forwarding target for the lifetime of a wait loop.
///
/// Dropping it clears the target; drop it as soon as the forwarded-to process
/// has been reaped (C stops forwarding then too).
#[must_use = "the forwarding target is cleared when this guard is dropped"]
pub struct SignalForwarder {
    _pidfd: Option<std::os::fd::OwnedFd>,
}

impl Drop for SignalForwarder {
    fn drop(&mut self) {
        // Before the pidfd itself is closed (fields drop after this).
        clear_signal_forwarder();
    }
}

/// Install handlers that forward `SIGINT`/`SIGTERM`/`SIGUSR1`/`SIGUSR2`/
/// `SIGHUP`/`SIGQUIT` to `pid` (C run-time signal forwarding).
///
/// Also unblocks those signals so the handlers can run. `SIGCHLD` / `SIGWINCH`
/// stay blocked for the signalfd wait loop. The returned guard clears the
/// target on drop.
pub fn install_signal_forwarder(pid: i32) -> Result<SignalForwarder, Errno> {
    use std::os::fd::AsRawFd;
    use std::sync::atomic::Ordering;
    if pid <= 0 {
        return Err(Errno::INVAL);
    }
    // ENOSYS before Linux 5.3: fall back to kill(pid).
    let pidfd = crate::linux_pidfd::pidfd_open(pid, 0).ok();
    FORWARD_TO_PID.store(pid, Ordering::SeqCst);
    FORWARD_TO_PIDFD.store(
        pidfd.as_ref().map_or(-1, |fd| fd.as_raw_fd()),
        Ordering::SeqCst,
    );
    let forwarder = SignalForwarder { _pidfd: pidfd };
    let signals = [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGUSR1,
        libc::SIGUSR2,
        libc::SIGHUP,
        libc::SIGQUIT,
    ];
    for sig in signals {
        // SAFETY: install a simple SA_RESTART handler; no SA_SIGINFO.
        #[allow(unsafe_code)]
        let ret = unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = forward_signal_handler as *const () as libc::sighandler_t;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut())
        };
        if ret < 0 {
            return Err(errno_last());
        }
    }
    // SAFETY: unblock only the forwardable set; leave CHLD/WINCH blocked.
    #[allow(unsafe_code)]
    unsafe {
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigemptyset(mask.as_mut_ptr()) < 0 {
            return Err(errno_last());
        }
        for sig in signals {
            if libc::sigaddset(mask.as_mut_ptr(), sig) < 0 {
                return Err(errno_last());
            }
        }
        if libc::sigprocmask(libc::SIG_UNBLOCK, mask.as_ptr(), std::ptr::null_mut()) < 0 {
            return Err(errno_last());
        }
    }
    Ok(forwarder)
}

/// Clear the forwarder target (after wait completes).
fn clear_signal_forwarder() {
    use std::sync::atomic::Ordering;
    FORWARD_TO_PIDFD.store(-1, Ordering::SeqCst);
    FORWARD_TO_PID.store(0, Ordering::SeqCst);
}

/// `CLOSE_RANGE_CLOEXEC` — mark fds CLOEXEC instead of closing.
pub const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

/// `close_range(first, last, flags)` — close or CLOEXEC a range of fds.
pub fn close_range(first: u32, last: u32, flags: u32) -> Result<(), Errno> {
    // SAFETY: close_range syscall; EINVAL/ENOSYS/EPERM mean unsupported.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first as libc::c_uint,
            last as libc::c_uint,
            flags as libc::c_uint,
        )
    };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

/// C `open_proc` — detached `fsopen("proc")` when available, else `open(/proc)`.
pub fn open_proc() -> Result<std::os::fd::OwnedFd, Errno> {
    use rustix::fs::{Mode, OFlags, open};

    if let Ok(fd) = crate::fsopen_mount("proc", None, None, None) {
        return Ok(fd);
    }
    open(
        "/proc",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// C `check_proc_super_magic` — ensure `fd` is on procfs.
pub fn check_proc_super_magic(fd: impl std::os::fd::AsFd) -> Result<(), Errno> {
    use rustix::fs::{PROC_SUPER_MAGIC, fstatfs};

    let sfs = fstatfs(fd)?;
    if sfs.f_type != PROC_SUPER_MAGIC {
        // C: errno 0 + "not on a procfs"; map to INVAL for Result<(), Errno>.
        return Err(Errno::INVAL);
    }
    Ok(())
}

/// C `libcrun_open_proc_file` without a cached container proc fd.
pub fn open_proc_file(
    path: &str,
    flags: rustix::fs::OFlags,
) -> Result<std::os::fd::OwnedFd, Errno> {
    use rustix::fs::{Mode, OFlags, openat};

    let proc_fd = open_proc()?;
    openat(&proc_fd, path, flags | OFlags::CLOEXEC, Mode::empty())
}

/// Close (or mark CLOEXEC) all fds ≥ `n` (C `mark_or_close_fds_ge_than`).
///
/// Prefers `close_range`; falls back to scanning `self/fd` via a verified
/// procfs root (C `libcrun_open_proc_file` + `check_proc_super_magic`).
///
/// Under a seccomp filter that rejects `close_range` (common with the OCI
/// default profile), the fallback must not close the directory fd while a
/// `DIR*` still owns it — Rust's `closedir` then sees `EBADF` and panics.
/// C skips `dirfd(dir)`; we snapshot names first, then act.
pub fn mark_or_close_fds_ge(n: i32, close_now: bool) -> Result<(), Errno> {
    use std::os::fd::AsRawFd;

    use rustix::fs::{Dir, OFlags};

    let flags = if close_now { 0 } else { CLOSE_RANGE_CLOEXEC };
    match close_range(n as u32, u32::MAX, flags) {
        Ok(()) => return Ok(()),
        Err(e) if e == Errno::INVAL || e == Errno::NOSYS || e == Errno::PERM => {}
        Err(e) => return Err(e),
    }

    // C: openat(proc, "self/fd") then verify PROC_SUPER_MAGIC, then fdopendir.
    let dir_owned = open_proc_file("self/fd", OFlags::RDONLY | OFlags::DIRECTORY)?;
    check_proc_super_magic(&dir_owned)?;
    let dir = Dir::new(dir_owned)?;
    let dir_fd = dir.fd()?.as_raw_fd();

    let mut fds = Vec::new();
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Ok(s) = std::str::from_utf8(name.to_bytes()) else {
            continue;
        };
        if s.starts_with('.') {
            continue;
        }
        let Ok(fd) = s.parse::<i32>() else {
            continue;
        };
        if fd >= n && fd != dir_fd {
            fds.push(fd);
        }
    }
    // `Dir` dropped — its dirfd is closed (C closedir).

    for fd in fds {
        // Re-check still open (fd numbers can be reused after Dir drop).
        // SAFETY: F_GETFD probes whether `fd` is still open in this process.
        #[allow(unsafe_code)]
        let still_open = unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 };
        if !still_open {
            continue;
        }
        if close_now {
            // SAFETY: close an fd we found under verified procfs self/fd.
            #[allow(unsafe_code)]
            let ret = unsafe { libc::close(fd) };
            if ret < 0 {
                return Err(errno_last());
            }
        } else {
            // SAFETY: F_SETFD CLOEXEC on that fd.
            #[allow(unsafe_code)]
            let ret = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            if ret < 0 {
                return Err(errno_last());
            }
        }
    }
    Ok(())
}

/// Parse `/proc/self/stat` mm string bounds (arg_start/end, env_start/end).
///
/// Used for C `erase_initial_environment` / `rewrite_argv` without needing the
/// original `argv` pointer array (which Rust `main` does not receive).
fn proc_self_mm_arg_env() -> Option<(usize, usize, usize, usize)> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // `comm` may contain spaces/parens; fields after the final `)` are reliable.
    let rest = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // man proc(5): field 3 = state = fields[0] here; 48..=51 → indices 45..=48.
    let arg_start: usize = fields.get(45)?.parse().ok()?;
    let arg_end: usize = fields.get(46)?.parse().ok()?;
    let env_start: usize = fields.get(47)?.parse().ok()?;
    let env_end: usize = fields.get(48)?.parse().ok()?;
    Some((arg_start, arg_end, env_start, env_end))
}

/// C `erase_initial_environment` — zero leftover initial environ strings on the
/// stack after `clearenv(3)` (visible via `/proc/self/environ` until exec).
///
/// Best-effort; no-ops when `/proc/self/stat` mm fields are unavailable.
pub fn erase_initial_environment() {
    let Some((_arg_start, _arg_end, env_start, env_end)) = proc_self_mm_arg_env() else {
        return;
    };
    if env_end <= env_start {
        return;
    }
    let len = env_end - env_start;
    // SAFETY: env_start..env_end is this process's initial environ string
    // region on the stack (kernel mm); writable and not concurrently used
    // after clearenv in the single-threaded container init/exec child.
    #[allow(unsafe_code)]
    unsafe {
        std::ptr::write_bytes(env_start as *mut u8, 0, len);
    }
}

/// C `rewrite_argv` — replace `/proc/self/cmdline` contents with
/// `[libcrun:name]` + NUL-separated process args (truncated to the original
/// argv string region). Used on the create-time custom-handler path.
pub fn rewrite_argv(handler_name: &str, args: &[String]) {
    let Some((arg_start, arg_end, _env_start, _env_end)) = proc_self_mm_arg_env() else {
        return;
    };
    if arg_end <= arg_start {
        return;
    }
    let available = arg_end - arg_start;
    let mut buf = Vec::new();
    buf.extend_from_slice(format!("[libcrun:{handler_name}]").as_bytes());
    buf.push(0);
    let needed_tail: usize = args.iter().map(|a| a.len() + 1).sum();
    if available >= buf.len() + needed_tail {
        for a in args {
            buf.extend_from_slice(a.as_bytes());
            buf.push(0);
        }
    }
    let mut so_far = buf.len();
    if so_far >= available {
        so_far = available.saturating_sub(1);
    }
    // SAFETY: arg_start..arg_end is this process's initial argv string region.
    #[allow(unsafe_code)]
    unsafe {
        let ptr = arg_start as *mut u8;
        std::ptr::write_bytes(ptr, 0, available);
        if so_far > 0 {
            std::ptr::copy_nonoverlapping(buf.as_ptr(), ptr, so_far);
        }
    }
}

/// Install `pre_exec` that marks fds ≥ 3 CLOEXEC (C `run_process_child` before
/// hook `execvpe`).
///
/// Best-effort: ignore mark-fds errors (and never panic) so a flaky
/// `/proc/self/fd` walk cannot abort the hook child under `panic=abort`.
pub fn command_mark_fds_cloexec_at_exec(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: `pre_exec` runs in the forked child before exec; single-threaded.
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(|| {
            let _ = mark_or_close_fds_ge(3, false);
            Ok(())
        });
    }
}

/// Run a hook like C `run_process_with_stdin_timeout_envp` (fork + exec + wait).
///
/// Avoids `std::process::Command`/`pre_exec`, which raced under join-pidns +
/// `PR_SET_CHILD_SUBREAPER` (createContainer flaked with a silent init death).
///
/// `argv` is the full argv including argv0. `env` is `KEY=VAL` entries; `None`
/// inherits the current environment (`environ`). Returns the process exit code
/// (0 = success). `timeout_secs == 0` means wait indefinitely.
#[allow(clippy::too_many_arguments)]
pub fn run_hook_process(
    path: &str,
    argv: &[&str],
    cwd: Option<&str>,
    env: Option<&[String]>,
    stdin_bytes: &[u8],
    out_fd: Option<std::os::fd::RawFd>,
    err_fd: Option<std::os::fd::RawFd>,
    timeout_secs: u64,
) -> Result<i32, Errno> {
    use std::io::Write;
    use std::os::fd::FromRawFd;

    // C only blocks SIGCHLD when timeout > 0; always blocking is safe and
    // avoids SIGCHLD races with PR_SET_CHILD_SUBREAPER parents.
    let _sig = block_sigchld()?;

    // SAFETY: pipe2 with CLOEXEC.
    #[allow(unsafe_code)]
    let (pipe_r_raw, pipe_w_raw) = unsafe {
        let mut fds = [0; 2];
        if libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) < 0 {
            return Err(errno_last());
        }
        (fds[0], fds[1])
    };

    let fork_res = crate::linux_process::fork()?;
    match fork_res {
        crate::linux_process::ForkResult::Child => {
            // SAFETY: child — dup2/exec/_exit only (no Rust Drop after fork).
            #[allow(unsafe_code)]
            unsafe {
                // Match C `run_process_child`: mark fds ≥ 3 CLOEXEC before
                // wiring stdin/stdout/stderr.
                if mark_or_close_fds_ge(3, false).is_err() {
                    exit_immediately(1);
                }
                let _ = libc::close(pipe_w_raw);
                if libc::dup2(pipe_r_raw, 0) < 0 {
                    exit_immediately(1);
                }
                let _ = libc::close(pipe_r_raw);

                let need_null = out_fd.is_none() || err_fd.is_none();
                let null_fd = if need_null {
                    libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC)
                } else {
                    -1
                };
                if need_null && null_fd < 0 {
                    exit_immediately(1);
                }
                let out = out_fd.unwrap_or(null_fd);
                let err = err_fd.unwrap_or(null_fd);
                if libc::dup2(out, 1) < 0 || libc::dup2(err, 2) < 0 {
                    exit_immediately(1);
                }
                // C closes the originals after dup2 (dup2 clears CLOEXEC on 1/2).
                if null_fd >= 0 {
                    let _ = libc::close(null_fd);
                }
                if let Some(fd) = out_fd
                    && fd != 1
                    && fd != 2
                {
                    let _ = libc::close(fd);
                }
                if let Some(fd) = err_fd
                    && fd != 1
                    && fd != 2
                    && Some(fd) != out_fd
                {
                    let _ = libc::close(fd);
                }
                if let Some(dir) = cwd
                    && let Ok(c) = std::ffi::CString::new(dir)
                    && libc::chdir(c.as_ptr()) < 0
                {
                    // createContainer passes cwd=NULL; host hooks may ignore
                    // EACCES/EPERM like C `can_ignore_chdir_errors`.
                    let e = *libc::__errno_location();
                    if e != libc::EACCES && e != libc::EPERM {
                        exit_immediately(1);
                    }
                }

                let Ok(c_path) = std::ffi::CString::new(path) else {
                    exit_immediately(1);
                };
                let c_args: Vec<std::ffi::CString> = argv
                    .iter()
                    .filter_map(|a| std::ffi::CString::new(*a).ok())
                    .collect();
                if c_args.is_empty() {
                    exit_immediately(1);
                }
                let mut arg_ptrs: Vec<*const libc::c_char> =
                    c_args.iter().map(|s| s.as_ptr()).collect();
                arg_ptrs.push(std::ptr::null());

                match env {
                    Some(entries) => {
                        let c_env: Vec<std::ffi::CString> = entries
                            .iter()
                            .filter_map(|e| std::ffi::CString::new(e.as_str()).ok())
                            .collect();
                        let mut env_ptrs: Vec<*const libc::c_char> =
                            c_env.iter().map(|s| s.as_ptr()).collect();
                        env_ptrs.push(std::ptr::null());
                        libc::execvpe(c_path.as_ptr(), arg_ptrs.as_ptr(), env_ptrs.as_ptr());
                    }
                    None => {
                        // Inherit environ (C `env = environ`).
                        libc::execvp(c_path.as_ptr(), arg_ptrs.as_ptr());
                    }
                }
                exit_immediately(1);
            }
        }
        crate::linux_process::ForkResult::Parent(pid) => {
            // SAFETY: close read end; take write end as File.
            #[allow(unsafe_code)]
            let mut pipe_w = unsafe {
                let _ = libc::close(pipe_r_raw);
                std::fs::File::from_raw_fd(pipe_w_raw)
            };
            // C ignores EPIPE if the hook already exited.
            let _ = pipe_w.write_all(stdin_bytes);
            drop(pipe_w);

            let status = if timeout_secs > 0 {
                let deadline =
                    std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
                loop {
                    match crate::linux_process::waitpid_ignore_stopped(
                        Some(pid),
                        rustix::process::WaitOptions::NOHANG,
                    ) {
                        Ok(Some((_p, st))) => break st,
                        Ok(None) if std::time::Instant::now() > deadline => {
                            let _ =
                                rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                            let _ = crate::linux_process::waitpid_ignore_stopped(
                                Some(pid),
                                rustix::process::WaitOptions::empty(),
                            );
                            return Err(Errno::TIMEDOUT);
                        }
                        Ok(None) => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(e) => return Err(e),
                    }
                }
            } else {
                match crate::linux_process::waitpid_ignore_stopped(
                    Some(pid),
                    rustix::process::WaitOptions::empty(),
                )? {
                    Some((_p, st)) => st,
                    None => return Err(Errno::CHILD),
                }
            };
            Ok(crate::linux_process::get_process_exit_status(status))
        }
    }
}

/// RAII guard that blocks SIGCHLD (C hook wait path).
pub struct SigchldBlockGuard {
    old: libc::sigset_t,
}

/// Block SIGCHLD until the returned guard is dropped.
pub fn block_sigchld() -> Result<SigchldBlockGuard, Errno> {
    // SAFETY: stack sigsets + sigprocmask; restore in Drop.
    #[allow(unsafe_code)]
    unsafe {
        let mut old = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigemptyset(mask.as_mut_ptr()) < 0
            || libc::sigaddset(mask.as_mut_ptr(), libc::SIGCHLD) < 0
        {
            return Err(errno_last());
        }
        if libc::sigprocmask(libc::SIG_BLOCK, mask.as_ptr(), old.as_mut_ptr()) < 0 {
            return Err(errno_last());
        }
        Ok(SigchldBlockGuard {
            old: old.assume_init(),
        })
    }
}

impl Drop for SigchldBlockGuard {
    fn drop(&mut self) {
        // SAFETY: restore mask captured by [`block_sigchld`].
        #[allow(unsafe_code)]
        unsafe {
            let _ = libc::sigprocmask(libc::SIG_SETMASK, &self.old, std::ptr::null_mut());
        }
    }
}

#[repr(C)]
struct Ifreq {
    name: [c_char; libc::IF_NAMESIZE],
    flags: libc::c_short,
    _pad: [u8; 22],
}

impl Ifreq {
    fn lo_up() -> Self {
        let mut name = [0; libc::IF_NAMESIZE];
        name[0] = b'l' as c_char;
        name[1] = b'o' as c_char;
        Self {
            name,
            flags: (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short,
            _pad: [0; 22],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run in a forked child: the disposition is process-wide and other tests
    /// wait for their own children concurrently.
    #[test]
    #[allow(unsafe_code)]
    fn restore_default_sigchld_keeps_child_exit_status() {
        // SAFETY: after fork the child only calls async-signal-safe functions
        // (sigaction, fork, waitpid, _exit) and never returns into the harness.
        unsafe {
            let child = libc::fork();
            assert!(child >= 0, "fork failed");
            if child == 0 {
                let mut ign: libc::sigaction = std::mem::zeroed();
                ign.sa_sigaction = libc::SIG_IGN;
                ign.sa_flags = libc::SA_NOCLDWAIT;
                if libc::sigaction(libc::SIGCHLD, &ign, std::ptr::null_mut()) < 0
                    || restore_default_sigchld().is_err()
                {
                    libc::_exit(2);
                }
                let mut now: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut now) < 0
                    || now.sa_sigaction != libc::SIG_DFL
                    || now.sa_flags & libc::SA_NOCLDWAIT != 0
                {
                    libc::_exit(3);
                }
                let grandchild = libc::fork();
                if grandchild == 0 {
                    libc::_exit(42);
                }
                let mut status = 0;
                if grandchild < 0 || libc::waitpid(grandchild, &mut status, 0) != grandchild {
                    libc::_exit(4);
                }
                let ok = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 42;
                libc::_exit(if ok { 0 } else { 5 });
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            assert!(libc::WIFEXITED(status), "child did not exit: {status:#x}");
            assert_eq!(libc::WEXITSTATUS(status), 0);
        }
    }

    /// Run in a forked child: the handlers and the target are process-wide.
    #[test]
    #[allow(unsafe_code)]
    fn signal_forwarder_forwards_until_dropped() {
        // SAFETY: after fork the child only calls async-signal-safe functions
        // and syscall wrappers that do not allocate, then `_exit`s.
        unsafe {
            let child = libc::fork();
            assert!(child >= 0, "fork failed");
            if child == 0 {
                let target = libc::fork();
                if target == 0 {
                    libc::pause();
                    libc::_exit(0);
                }
                if target < 0 {
                    libc::_exit(2);
                }
                let Ok(forwarder) = install_signal_forwarder(target) else {
                    libc::kill(target, libc::SIGKILL);
                    libc::_exit(3);
                };
                libc::raise(libc::SIGUSR1);
                let mut status = 0;
                if libc::waitpid(target, &mut status, 0) != target
                    || !libc::WIFSIGNALED(status)
                    || libc::WTERMSIG(status) != libc::SIGUSR1
                {
                    libc::_exit(4);
                }
                drop(forwarder);
                // The handler is still installed but has no target: this
                // must neither kill us nor reach anything else.
                libc::raise(libc::SIGUSR1);
                libc::_exit(0);
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            assert!(libc::WIFEXITED(status), "child did not exit: {status:#x}");
            assert_eq!(libc::WEXITSTATUS(status), 0);
        }
    }
}
