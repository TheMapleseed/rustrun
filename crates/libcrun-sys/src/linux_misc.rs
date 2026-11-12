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
pub fn set_loopback_up() -> Result<(), Errno> {
    // SAFETY: open an AF_INET datagram socket for ioctl.
    #[allow(unsafe_code)]
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(errno_last());
    }
    let mut ifr = Ifreq::lo_up();
    // SAFETY: sock owned by us; ifr has name "lo" and IFF_UP|IFF_RUNNING.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS, &mut ifr as *mut _) };
    // SAFETY: close the socket we opened.
    #[allow(unsafe_code)]
    let _ = unsafe { libc::close(sock) };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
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
    if ret < 0 {
        Err(errno_last())
    } else {
        Ok(())
    }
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
    if ret < 0 {
        Err(errno_last())
    } else {
        Ok(())
    }
}

/// `setenv(3)` — set `name=value`, overwriting any previous value.
pub fn setenv(name: &str, value: &str) -> Result<(), Errno> {
    let c_name = CString::new(name).map_err(|_| Errno::INVAL)?;
    let c_value = CString::new(value).map_err(|_| Errno::INVAL)?;
    // SAFETY: setenv copies name/value; pointers need only be valid for the call.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::setenv(c_name.as_ptr(), c_value.as_ptr(), 1) };
    if ret < 0 {
        Err(errno_last())
    } else {
        Ok(())
    }
}

/// `prctl(PR_SET_CHILD_SUBREAPER, 1)` — become subreaper for orphaned children.
///
/// Required so a pid-namespace intermediate can exit and the container init is
/// still waitable by the runtime (C `libcrun_container_run_internal`).
pub fn set_child_subreaper() -> Result<(), Errno> {
    // SAFETY: PR_SET_CHILD_SUBREAPER with arg1=1; remaining args unused.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1_isize, 0, 0, 0) };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}

/// `prctl(PR_SET_DUMPABLE, dumpable)` — control core dumps / `/proc/self` access.
pub fn set_dumpable(dumpable: bool) -> Result<(), Errno> {
    let v = if dumpable { 1_isize } else { 0_isize };
    // SAFETY: PR_SET_DUMPABLE with a 0/1 arg; remaining args unused.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, v, 0, 0, 0) };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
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
        // Linux `_NSIG` is 64; EINVAL for unused slots is ignored (C parity).
        for sig in 1..64 {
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

static FORWARD_TO_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// Signal handler that re-sends the signal to [`FORWARD_TO_PID`].
#[allow(unsafe_code)]
extern "C" fn forward_signal_handler(sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    let pid = FORWARD_TO_PID.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: kill a positive pid with the same signal we received.
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

/// Install handlers that forward `SIGINT`/`SIGTERM`/`SIGUSR1`/`SIGUSR2`/
/// `SIGHUP`/`SIGQUIT` to `pid` (C run-time signal forwarding).
///
/// Also unblocks those signals so the handlers can run. `SIGCHLD` / `SIGWINCH`
/// stay blocked for the signalfd wait loop.
pub fn install_signal_forwarder(pid: i32) -> Result<(), Errno> {
    use std::sync::atomic::Ordering;
    FORWARD_TO_PID.store(pid, Ordering::SeqCst);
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
    Ok(())
}

/// Clear the forwarder target (after wait completes).
pub fn clear_signal_forwarder() {
    use std::sync::atomic::Ordering;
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
    if sfs.f_type != i64::from(PROC_SUPER_MAGIC) {
        // C: errno 0 + "not on a procfs"; map to INVAL for Result<(), Errno>.
        return Err(Errno::INVAL);
    }
    Ok(())
}

/// C `libcrun_open_proc_file` without a cached container proc fd.
pub fn open_proc_file(path: &str, flags: rustix::fs::OFlags) -> Result<std::os::fd::OwnedFd, Errno> {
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
