//! Safe wrappers around Linux process/namespace primitives.

use std::os::fd::RawFd;

use rustix::io::Errno;
use rustix::process::Pid;
use rustix::thread::UnshareFlags;

/// Outcome of [`fork`] / [`clone3`].
#[derive(Debug)]
pub enum ForkResult {
    /// Running in the parent; holds the child's pid.
    Parent(Pid),
    /// Running in the child.
    Child,
}

/// `CLONE_INTO_CGROUP` — place the child into `clone_args.cgroup` (Linux 5.7+).
pub const CLONE_INTO_CGROUP: u64 = 0x0020_0000_0000;

/// Arguments for [`clone3`] (subset of `clone_args`).
#[derive(Debug, Clone, Default)]
pub struct Clone3Args {
    /// `clone_args.flags` (e.g. [`CLONE_INTO_CGROUP`]); `exit_signal` is always `SIGCHLD`.
    pub flags: u64,
    /// Cgroup directory fd when [`CLONE_INTO_CGROUP`] is set.
    pub cgroup_fd: Option<RawFd>,
}

#[repr(C, align(8))]
struct KernelClone3Args {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

/// `fork(2)` — caller must only use async-signal-safe ops in the child until
/// `exec`, and must not hold locks / thread state that fork would corrupt.
///
/// Preferred call site: single-threaded create path before extra threads.
///
/// Uses `libc::fork` directly: rustix 1.1 made `runtime::kernel_fork` crate-private.
pub fn fork() -> Result<ForkResult, Errno> {
    // SAFETY: same obligations as libc fork; create/exec path is single-threaded.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::fork() };
    if ret < 0 {
        return Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ));
    }
    if ret == 0 {
        Ok(ForkResult::Child)
    } else {
        let pid = Pid::from_raw(ret).ok_or(Errno::INVAL)?;
        Ok(ForkResult::Parent(pid))
    }
}

/// `clone3(2)` with `SIGCHLD`.
///
/// Returns `(result, used_clone3)`. On `ENOSYS`/`EINVAL`, falls back to [`fork`]
/// and returns `used_clone3 = false`.
///
/// Same async-signal-safety obligations as [`fork`] in the child.
pub fn clone3(args: &Clone3Args) -> Result<(ForkResult, bool), Errno> {
    let mut kargs = KernelClone3Args {
        flags: args.flags,
        pidfd: 0,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: 0,
    };
    if args.flags & CLONE_INTO_CGROUP != 0 {
        let fd = args.cgroup_fd.ok_or(Errno::INVAL)?;
        if fd < 0 {
            return Err(Errno::BADF);
        }
        kargs.cgroup = fd as u64;
    }

    // SAFETY: clone3 with a stackless child (like fork); single-threaded create path.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            std::ptr::addr_of!(kargs),
            core::mem::size_of::<KernelClone3Args>(),
        )
    };
    if ret < 0 {
        let err = Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOSYS),
        );
        if err == Errno::NOSYS || err == Errno::INVAL {
            return Ok((fork()?, false));
        }
        return Err(err);
    }
    let result = if ret == 0 {
        ForkResult::Child
    } else {
        let pid = Pid::from_raw(ret as i32).ok_or(Errno::INVAL)?;
        ForkResult::Parent(pid)
    };
    Ok((result, true))
}

/// Clone into `cgroup_fd` when possible; otherwise plain [`fork`].
///
/// The bool is `true` when the child was placed into the cgroup by `CLONE_INTO_CGROUP`.
pub fn clone3_or_fork(cgroup_fd: Option<RawFd>) -> Result<(ForkResult, bool), Errno> {
    match cgroup_fd {
        Some(fd) => {
            let args = Clone3Args {
                flags: CLONE_INTO_CGROUP,
                cgroup_fd: Some(fd),
            };
            let (result, used) = clone3(&args)?;
            Ok((result, used))
        }
        None => Ok((fork()?, false)),
    }
}

/// `unshare(2)` without `CLONE_FILES` — safe for our create path (no FD-table
/// split across threads).
pub fn unshare(flags: UnshareFlags) -> Result<(), Errno> {
    if flags.contains(UnshareFlags::FILES) {
        return Err(Errno::INVAL);
    }
    // SAFETY: FILES is rejected above; remaining flags do not split the FD table.
    #[allow(unsafe_code)]
    unsafe {
        rustix::thread::unshare_unsafe(flags)
    }
}

/// `waitpid` that ignores stopped/continued statuses (C `waitpid_ignore_stopped`).
///
/// Without this, a traced/job-control stop can be misread as exit code 0 and
/// `WNOHANG` can busy-loop on a stale stop report.
pub fn waitpid_ignore_stopped(
    pid: Option<Pid>,
    options: rustix::process::WaitOptions,
) -> Result<Option<(Pid, rustix::process::WaitStatus)>, Errno> {
    use rustix::process::{wait, waitpid};
    loop {
        // `waitpid(None, ..)` is `wait4(0, ..)` (children in our own process
        // group only). C uses `waitpid(-1, ..)`; a container init that called
        // `setsid` or was restored by CRIU lives in another group and must
        // still be reaped, so `None` means "any child" via `wait`.
        let waited = match pid {
            Some(p) => waitpid(Some(p), options)?,
            None => wait(options)?,
        };
        match waited {
            Some((_p, status)) if status.stopped() || status.continued() => continue,
            other => return Ok(other),
        }
    }
}

/// C `get_process_exit_status`.
pub fn get_process_exit_status(status: rustix::process::WaitStatus) -> i32 {
    if let Some(code) = status.exit_status() {
        return code;
    }
    if let Some(sig) = status.terminating_signal() {
        return 128 + sig;
    }
    -1
}

/// C `reap_subprocesses`: drain exited children; record main exit.
///
/// Returns `Ok(true)` when no children remain (`ECHILD`).
pub fn reap_subprocesses(main: &mut Option<Pid>, main_exit: &mut i32) -> Result<bool, Errno> {
    use rustix::process::WaitOptions;
    loop {
        match waitpid_ignore_stopped(None, WaitOptions::NOHANG) {
            Ok(None) => return Ok(false),
            Ok(Some((pid, status))) => {
                if main.is_some_and(|m| m == pid) {
                    *main_exit = get_process_exit_status(status);
                    // Once reaped, the pid can be reused by an unrelated process.
                    *main = None;
                }
            }
            Err(e) if e == Errno::INTR => continue,
            Err(e) if e == Errno::CHILD => return Ok(true),
            Err(e) => return Err(e),
        }
    }
}
