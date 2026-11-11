//! Bidirectional pty master ↔ host stdio proxy while waiting for a child.
//!
//! Parity target: C `wait_for_process` + `channel_fd_pair` using epoll.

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

    use crate::channel_fd_pair::ChannelFdPair;
    use crun_utils::set_blocking_fd;
    use libcrun_sys::rustix::buffer::spare_capacity;
    use libcrun_sys::rustix::event::epoll::{
        self, CreateFlags, EventData, EventFlags, wait as epoll_wait,
    };
    use libcrun_sys::rustix::io::{Errno, dup};
    use libcrun_sys::rustix::process::{Signal, kill_process};
    use libcrun_sys::rustix::stdio::{stdin, stdout};
    use libcrun_sys::rustix::termios::{tcgetwinsize, tcsetwinsize};

    /// C `BUFSIZ` for terminal channels.
    const TERMINAL_BUF: usize = 8192;
    const EV_SIGNAL: u64 = u64::MAX - 1;
    const EV_NOTIFY: u64 = u64::MAX - 2;
    const EV_SECCOMP: u64 = u64::MAX - 3;

    if detach && notify.is_none() {
        return Ok(0);
    }

    let _ = libcrun_sys::block_all_signals();
    let sfd = libcrun_sys::create_signalfd()
        .map_err(|e| ProxyError::Message(format!("signalfd: {e}")))?;

    // C dups the terminal so it can be registered twice with different masks.
    let terminal_from = dup(&master).map_err(|e| ProxyError::Message(format!("dup pty: {e}")))?;
    let terminal_to = dup(&master).map_err(|e| ProxyError::Message(format!("dup pty: {e}")))?;
    // Dup stdio so ChannelFdPair can own fds without closing the process fds.
    let stdout_owned =
        dup(stdout()).map_err(|e| ProxyError::Message(format!("dup stdout: {e}")))?;
    let stdin_owned = dup(stdin()).ok();

    set_blocking_fd(terminal_from.as_fd(), false)
        .map_err(|e| ProxyError::Message(e.to_string()))?;
    set_blocking_fd(terminal_to.as_fd(), false).map_err(|e| ProxyError::Message(e.to_string()))?;
    let _ = set_blocking_fd(stdout_owned.as_fd(), false);
    if let Some(ref s) = stdin_owned {
        let _ = set_blocking_fd(s.as_fd(), false);
    }
    if let Some(ref sock) = notify {
        set_blocking_fd(sock.as_fd(), false)
            .map_err(|e| ProxyError::Message(format!("notify nonblocking: {e}")))?;
    }
    if let Some(fd) = seccomp {
        set_blocking_fd(fd.as_fd(), false).map_err(|e| ProxyError::Message(e.to_string()))?;
    }

    let stdin_pollable = stdin_owned
        .as_ref()
        .is_some_and(|fd| is_fd_pollable(fd.as_fd()));
    let stdout_pollable = is_fd_pollable(stdout_owned.as_fd());

    let mut from_terminal = ChannelFdPair::new(terminal_from, stdout_owned, TERMINAL_BUF);
    let mut to_terminal = match (stdin_pollable, stdin_owned) {
        (true, Some(stdin_fd)) => Some(ChannelFdPair::new(stdin_fd, terminal_to, TERMINAL_BUF)),
        _ => None,
    };

    let mut main = Some(child);
    let mut exit_code = 0i32;

    match libcrun_sys::reap_subprocesses(&mut main, &mut exit_code) {
        Ok(true) => {
            let _ = from_terminal.flush();
            return Ok(exit_code);
        }
        Ok(false) => {}
        Err(e) if e == Errno::INTR => {}
        Err(e) => return Err(ProxyError::Message(format!("waitpid: {e}"))),
    }

    let epoll_fd = epoll::create(CreateFlags::CLOEXEC)
        .map_err(|e| ProxyError::Message(format!("epoll_create1: {e}")))?;

    epoll::add(
        &epoll_fd,
        &sfd,
        EventData::new_u64(EV_SIGNAL),
        EventFlags::IN,
    )
    .map_err(|e| ProxyError::Message(format!("epoll_ctl signalfd: {e}")))?;

    if let Some(ref sock) = notify {
        epoll::add(
            &epoll_fd,
            sock.as_fd(),
            EventData::new_u64(EV_NOTIFY),
            EventFlags::IN,
        )
        .map_err(|e| ProxyError::Message(format!("epoll_ctl notify: {e}")))?;
    }
    if let Some(fd) = seccomp {
        epoll::add(
            &epoll_fd,
            fd.as_fd(),
            EventData::new_u64(EV_SECCOMP),
            EventFlags::IN,
        )
        .map_err(|e| ProxyError::Message(format!("epoll_ctl seccomp: {e}")))?;
    }

    // Initial registration like C `epoll_helper` (channel_fd_pair then toggles).
    if let Some(ref to) = to_terminal {
        epoll::add(
            &epoll_fd,
            to.in_fd(),
            EventData::new_u64(to.in_raw_fd() as u64),
            EventFlags::IN,
        )
        .map_err(|e| ProxyError::Message(format!("epoll_ctl stdin: {e}")))?;
        epoll::add(
            &epoll_fd,
            to.out_fd(),
            EventData::new_u64(to.out_raw_fd() as u64),
            EventFlags::OUT,
        )
        .map_err(|e| ProxyError::Message(format!("epoll_ctl pty-out: {e}")))?;
    }
    epoll::add(
        &epoll_fd,
        from_terminal.in_fd(),
        EventData::new_u64(from_terminal.in_raw_fd() as u64),
        EventFlags::IN,
    )
    .map_err(|e| ProxyError::Message(format!("epoll_ctl pty-in: {e}")))?;
    if stdout_pollable {
        epoll::add(
            &epoll_fd,
            from_terminal.out_fd(),
            EventData::new_u64(from_terminal.out_raw_fd() as u64),
            EventFlags::OUT,
        )
        .map_err(|e| ProxyError::Message(format!("epoll_ctl stdout: {e}")))?;
    }

    let from_in = from_terminal.in_raw_fd() as u64;
    let from_out = from_terminal.out_raw_fd() as u64;
    let to_in = to_terminal.as_ref().map(|c| c.in_raw_fd() as u64);
    let to_out = to_terminal.as_ref().map(|c| c.out_raw_fd() as u64);

    let mut event_list = Vec::with_capacity(16);
    loop {
        event_list.clear();
        match epoll_wait(&epoll_fd, spare_capacity(&mut event_list), None) {
            Ok(_) => {}
            Err(e) if e == Errno::INTR => continue,
            Err(e) => return Err(ProxyError::Message(format!("epoll_wait: {e}"))),
        }

        for ev in &event_list {
            let id = ev.data.u64();
            if id == EV_SIGNAL {
                match libcrun_sys::read_signalfd_signo(&sfd) {
                    Ok(signo) => {
                        if let Some(sig) = Signal::from_named_raw(signo as i32) {
                            if sig == Signal::CHILD {
                                match libcrun_sys::reap_subprocesses(&mut main, &mut exit_code) {
                                    Ok(true) => {
                                        let _ = from_terminal.flush();
                                        return Ok(exit_code);
                                    }
                                    Ok(false) => {}
                                    Err(e) if e == Errno::INTR => {}
                                    Err(e) => {
                                        return Err(ProxyError::Message(format!("waitpid: {e}")));
                                    }
                                }
                            } else if sig == Signal::WINCH {
                                if let Ok(ws) = tcgetwinsize(stdin()) {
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
            } else if id == EV_NOTIFY {
                if let Some(ref sock) = notify {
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
            } else if id == EV_SECCOMP {
                on_seccomp()?;
            } else if Some(id) == to_in || Some(id) == to_out {
                if let Some(ref mut to) = to_terminal {
                    to.process(Some(&epoll_fd))
                        .map_err(|e| ProxyError::Message(format!("copy to terminal: {e}")))?;
                }
            } else if id == from_in || id == from_out {
                from_terminal
                    .process(Some(&epoll_fd))
                    .map_err(|e| ProxyError::Message(format!("copy from terminal: {e}")))?;
            }
        }
    }
}

/// C `is_fd_pollable` — false for regular files / `/dev/null` (`EPERM` on epoll).
#[cfg(target_os = "linux")]
fn is_fd_pollable(fd: impl std::os::fd::AsFd) -> bool {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::event::epoll::{self, CreateFlags, EventData, EventFlags};
    use libcrun_sys::rustix::io::Errno;

    let Ok(epoll_fd) = epoll::create(CreateFlags::CLOEXEC) else {
        return true;
    };
    match epoll::add(&epoll_fd, fd.as_fd(), EventData::new_u64(0), EventFlags::IN) {
        Ok(()) => true,
        Err(e) if e == Errno::PERM => false,
        Err(_) => true,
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
