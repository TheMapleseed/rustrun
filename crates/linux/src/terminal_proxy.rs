//! Bidirectional pty master ↔ host stdio proxy while waiting for a child.
//!
//! Parity target: C `wait_for_process` + `channel_fd_pair` using a ring buffer.

use std::os::fd::OwnedFd;

#[derive(Debug)]
pub enum ProxyError {
    Message(String),
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProxyError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ProxyError {}

/// Pump stdin → pty master and pty master → stdout until `child` exits;
/// return the child's exit code.
///
/// Also drains a signalfd (C `wait_for_process`): SIGCHLD reaps, SIGWINCH
/// resizes the pty, other signals are forwarded to the child. When
/// `notify` is set, `READY=1` is forwarded via [`crate::send_sd_notify`].
#[cfg(target_os = "linux")]
pub fn wait_with_terminal_proxy(
    child: libcrun_sys::rustix::process::Pid,
    master: OwnedFd,
) -> Result<i32, ProxyError> {
    wait_with_terminal_proxy_notify(child, master, None, false)
}

/// Like [`wait_with_terminal_proxy`], with optional notify socket and detach.
///
/// When `detach` is true, return `0` after `READY=1` (C `wait_for_process`).
#[cfg(target_os = "linux")]
pub fn wait_with_terminal_proxy_notify(
    child: libcrun_sys::rustix::process::Pid,
    master: OwnedFd,
    notify: Option<std::os::unix::net::UnixDatagram>,
    detach: bool,
) -> Result<i32, ProxyError> {
    wait_with_terminal_proxy_full(child, master, notify, detach, None, |_| Ok(()))
}

/// Full C `wait_for_process` terminal path: notify + optional seccomp notify fd.
///
/// `on_seccomp` is invoked when `seccomp` is readable (plugins / default reply).
#[cfg(target_os = "linux")]
pub fn wait_with_terminal_proxy_full(
    child: libcrun_sys::rustix::process::Pid,
    master: OwnedFd,
    notify: Option<std::os::unix::net::UnixDatagram>,
    detach: bool,
    seccomp: Option<&OwnedFd>,
    mut on_seccomp: impl FnMut() -> Result<(), ProxyError>,
) -> Result<i32, ProxyError> {
    use std::os::fd::AsFd;

    use crun_utils::RingBuffer;
    use libcrun_sys::rustix::event::{PollFd, PollFlags, Timespec, poll};
    use libcrun_sys::rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::process::{Signal, kill_process};
    use libcrun_sys::rustix::stdio::{stdin, stdout};
    use libcrun_sys::rustix::termios::{tcgetwinsize, tcsetwinsize};

    fn set_nb(fd: impl AsFd) -> Result<(), ProxyError> {
        let flags =
            fcntl_getfl(&fd).map_err(|e| ProxyError::Message(format!("fcntl_getfl: {e}")))?;
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK)
            .map_err(|e| ProxyError::Message(format!("fcntl_setfl: {e}")))?;
        Ok(())
    }

    let _ = libcrun_sys::block_all_signals();
    let sfd = libcrun_sys::create_signalfd()
        .map_err(|e| ProxyError::Message(format!("signalfd: {e}")))?;

    set_nb(master.as_fd())?;
    let mut stdin_fwd = set_nb(stdin()).is_ok();
    let _ = set_nb(stdout());
    if let Some(ref sock) = notify {
        sock.set_nonblocking(true)
            .map_err(|e| ProxyError::Message(format!("notify nonblocking: {e}")))?;
    }
    if let Some(fd) = seccomp {
        set_nb(fd.as_fd())?;
    }

    let stdin_fd = stdin();
    let stdout_fd = stdout();

    let mut from_terminal = RingBuffer::new(8192);
    let mut to_terminal = RingBuffer::new(8192);
    let mut master_open = true;
    // C channel_fd_pair: when output returns EAGAIN, stop polling IN on the
    // input until the output is writable again (avoids busy-spin).
    let mut from_out_eagain = false;
    let mut to_out_eagain = false;
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };

    if detach && notify.is_none() {
        return Ok(0);
    }

    let mut main = Some(child);
    let mut exit_code = 0i32;

    // C: initial reap before entering the poll loop.
    if reap_subprocesses(&mut main, &mut exit_code)? {
        flush_channel(&mut from_terminal, master.as_fd(), stdout_fd);
        return Ok(exit_code);
    }

    loop {
        // Move whatever is immediately available (C channel_fd_pair_process).
        if master_open {
            from_out_eagain = pump_channel(&mut from_terminal, master.as_fd(), stdout_fd)?;
        }
        if stdin_fwd && master_open {
            match pump_channel(&mut to_terminal, stdin_fd, master.as_fd()) {
                Ok(eagain) => to_out_eagain = eagain,
                Err(_) => stdin_fwd = false,
            }
        }

        let mut fds = Vec::with_capacity(7);
        // Index 0 is always the signalfd so revents checks stay stable.
        fds.push(PollFd::new(&sfd, PollFlags::IN));
        let mut notify_idx = None;
        if let Some(ref sock) = notify {
            notify_idx = Some(fds.len());
            fds.push(PollFd::new(sock, PollFlags::IN));
        }
        let mut seccomp_idx = None;
        if let Some(fd) = seccomp {
            seccomp_idx = Some(fds.len());
            fds.push(PollFd::new(fd, PollFlags::IN));
        }
        let mut master_idx = None;
        if master_open {
            let mut ev = PollFlags::empty();
            if from_terminal.space_available() > 0 && !from_out_eagain {
                ev |= PollFlags::IN;
            }
            if to_terminal.data_available() > 0 {
                ev |= PollFlags::OUT;
            }
            if !ev.is_empty() {
                master_idx = Some(fds.len());
                fds.push(PollFd::new(&master, ev));
            }
        }
        if stdin_fwd && master_open && to_terminal.space_available() > 0 && !to_out_eagain {
            fds.push(PollFd::new(&stdin_fd, PollFlags::IN));
        }
        if from_terminal.data_available() > 0 {
            fds.push(PollFd::new(&stdout_fd, PollFlags::OUT));
        }

        match poll(&mut fds, Some(&timeout)) {
            Ok(_) => {}
            Err(e) if e == Errno::INTR => continue,
            Err(e) => return Err(ProxyError::Message(format!("poll: {e}"))),
        }

        if fds[0].revents().contains(PollFlags::IN) {
            match libcrun_sys::read_signalfd_signo(&sfd) {
                Ok(signo) => {
                    if let Some(sig) = Signal::from_named_raw(signo as i32) {
                        if sig == Signal::CHILD {
                            if reap_subprocesses(&mut main, &mut exit_code)? {
                                flush_channel(&mut from_terminal, master.as_fd(), stdout_fd);
                                return Ok(exit_code);
                            }
                        } else if sig == Signal::WINCH {
                            if let Ok(ws) = tcgetwinsize(stdin_fd) {
                                let _ = tcsetwinsize(master.as_fd(), ws);
                            }
                        } else if let Some(target) = main {
                            let _ = kill_process(target, sig);
                        }
                    }
                }
                Err(e) if e == Errno::AGAIN || e == Errno::INTR => {}
                Err(e) => return Err(ProxyError::Message(format!("read signalfd: {e}"))),
            }
        }

        if let Some(idx) = notify_idx
            && fds[idx].revents().contains(PollFlags::IN)
            && let Some(ref sock) = notify
        {
            match crate::recv_ready(sock) {
                Ok(true) => {
                    crate::send_sd_notify("READY=1");
                    if detach {
                        return Ok(0);
                    }
                }
                Ok(false) => {}
                Err(e) if detach => {
                    return Err(ProxyError::Message(e.to_string()));
                }
                Err(_) => {}
            }
        }

        if let Some(idx) = seccomp_idx
            && fds[idx].revents().contains(PollFlags::IN)
        {
            on_seccomp()?;
        }

        // Re-check hangups on master / stdin via a follow-up pump; EIO/EOF
        // from the ring buffer read marks the channel done.
        if master_open {
            match from_terminal.read_from(master.as_fd()) {
                Ok((0, true)) => {
                    // Could be EAGAIN; try write side then continue.
                }
                Ok(_) => {}
                Err(e) => return Err(ProxyError::Message(format!("read pty: {e}"))),
            }
            let _ = from_terminal.write_to(stdout_fd);
            let _ = to_terminal.write_to(master.as_fd());
        }
        if stdin_fwd && master_open {
            match to_terminal.read_from(stdin_fd) {
                Ok((0, true)) => {
                    // EOF or EAGAIN — detect EOF by a second zero-read after
                    // ensuring the fd is readable is hard; treat HUP via
                    // subsequent poll NVAL / persistent zero with closed peer.
                }
                Ok((0, false)) => {}
                Ok(_) => {}
                Err(_) => stdin_fwd = false,
            }
        }

        if let Some(idx) = master_idx {
            let rev = fds[idx].revents();
            if rev.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
                && !rev.contains(PollFlags::IN)
                && master_open
                && (from_terminal.space_available() > 0 || to_terminal.data_available() > 0)
            {
                master_open = false;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn wait_with_terminal_proxy(_child: i32, _master: OwnedFd) -> Result<i32, ProxyError> {
    Err(ProxyError::Message("terminal proxy requires Linux".into()))
}

#[cfg(not(target_os = "linux"))]
pub fn wait_with_terminal_proxy_notify(
    _child: i32,
    _master: OwnedFd,
    _notify: Option<std::os::unix::net::UnixDatagram>,
    _detach: bool,
) -> Result<i32, ProxyError> {
    Err(ProxyError::Message("terminal proxy requires Linux".into()))
}

#[cfg(not(target_os = "linux"))]
pub fn wait_with_terminal_proxy_full(
    _child: i32,
    _master: OwnedFd,
    _notify: Option<std::os::unix::net::UnixDatagram>,
    _detach: bool,
    _seccomp: Option<&OwnedFd>,
    _on_seccomp: impl FnMut() -> Result<(), ProxyError>,
) -> Result<i32, ProxyError> {
    Err(ProxyError::Message("terminal proxy requires Linux".into()))
}

/// Pump until idle. Returns `true` when the last write hit EAGAIN (output blocked).
#[cfg(target_os = "linux")]
fn pump_channel(
    rb: &mut crun_utils::RingBuffer,
    from: impl std::os::fd::AsFd,
    to: impl std::os::fd::AsFd,
) -> Result<bool, ProxyError> {
    let mut out_eagain = false;
    for _ in 0..64 {
        let mut progressed = false;
        if rb.space_available() > 0 {
            match rb.read_from(&from) {
                Ok((n, _)) if n > 0 => progressed = true,
                Ok(_) => {}
                Err(e) => return Err(ProxyError::Message(format!("channel read: {e}"))),
            }
        }
        if rb.data_available() > 0 {
            match rb.write_to(&to) {
                Ok((n, eagain)) => {
                    out_eagain = eagain;
                    if n > 0 {
                        progressed = true;
                    }
                }
                Err(e) => return Err(ProxyError::Message(format!("channel write: {e}"))),
            }
        } else {
            out_eagain = false;
        }
        if !progressed {
            break;
        }
    }
    Ok(out_eagain)
}

#[cfg(target_os = "linux")]
fn flush_channel(
    rb: &mut crun_utils::RingBuffer,
    from: impl std::os::fd::AsFd,
    to: impl std::os::fd::AsFd,
) {
    for _ in 0..1000 {
        let _ = rb.read_from(&from);
        match rb.write_to(&to) {
            Ok((0, _)) if rb.data_available() == 0 => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
}

/// C `reap_subprocesses`: drain all exited children; record main exit.
///
/// Returns `true` when no children remain (`ECHILD`).
#[cfg(target_os = "linux")]
fn reap_subprocesses(
    main: &mut Option<libcrun_sys::rustix::process::Pid>,
    main_exit: &mut i32,
) -> Result<bool, ProxyError> {
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::process::WaitOptions;
    loop {
        match libcrun_sys::waitpid_ignore_stopped(None, WaitOptions::NOHANG) {
            Ok(None) => return Ok(false),
            Ok(Some((pid, status))) => {
                if main.is_some_and(|m| m == pid) {
                    *main_exit = status_to_code(status);
                    *main = None;
                }
            }
            Err(e) if e == Errno::INTR => continue,
            Err(e) if e == Errno::CHILD => return Ok(true),
            Err(e) => return Err(ProxyError::Message(format!("waitpid: {e}"))),
        }
    }
}

#[cfg(target_os = "linux")]
fn status_to_code(status: libcrun_sys::rustix::process::WaitStatus) -> i32 {
    if let Some(code) = status.exit_status() {
        return code;
    }
    if let Some(sig) = status.terminating_signal() {
        return 128 + sig;
    }
    -1
}
