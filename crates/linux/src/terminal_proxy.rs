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
#[cfg(target_os = "linux")]
pub fn wait_with_terminal_proxy(
    child: libcrun_sys::rustix::process::Pid,
    master: OwnedFd,
) -> Result<i32, ProxyError> {
    use std::os::fd::AsFd;

    use crun_utils::RingBuffer;
    use libcrun_sys::rustix::event::{PollFd, PollFlags, Timespec, poll};
    use libcrun_sys::rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::process::{WaitOptions, waitpid};
    use libcrun_sys::rustix::stdio::{stdin, stdout};

    fn set_nb(fd: impl AsFd) -> Result<(), ProxyError> {
        let flags =
            fcntl_getfl(&fd).map_err(|e| ProxyError::Message(format!("fcntl_getfl: {e}")))?;
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK)
            .map_err(|e| ProxyError::Message(format!("fcntl_setfl: {e}")))?;
        Ok(())
    }

    set_nb(master.as_fd())?;
    let mut stdin_fwd = set_nb(stdin()).is_ok();
    let _ = set_nb(stdout());

    let stdin_fd = stdin();
    let stdout_fd = stdout();

    let mut from_terminal = RingBuffer::new(8192);
    let mut to_terminal = RingBuffer::new(8192);
    let mut master_open = true;
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };

    loop {
        if let Some(code) = try_reap(child)? {
            flush_channel(&mut from_terminal, master.as_fd(), stdout_fd);
            return Ok(code);
        }

        // Move whatever is immediately available (C channel_fd_pair_process).
        if master_open {
            pump_channel(&mut from_terminal, master.as_fd(), stdout_fd)?;
        }
        if stdin_fwd && master_open {
            match pump_channel(&mut to_terminal, stdin_fd, master.as_fd()) {
                Ok(()) => {}
                Err(_) => stdin_fwd = false,
            }
        }

        let mut fds = Vec::with_capacity(4);
        if master_open {
            let mut ev = PollFlags::empty();
            if from_terminal.space_available() > 0 {
                ev |= PollFlags::IN;
            }
            if to_terminal.data_available() > 0 {
                ev |= PollFlags::OUT;
            }
            if !ev.is_empty() {
                fds.push(PollFd::new(&master, ev));
            }
        }
        if stdin_fwd && master_open && to_terminal.space_available() > 0 {
            fds.push(PollFd::new(&stdin_fd, PollFlags::IN));
        }
        if from_terminal.data_available() > 0 {
            fds.push(PollFd::new(&stdout_fd, PollFlags::OUT));
        }

        if fds.is_empty() {
            match waitpid(Some(child), WaitOptions::empty()) {
                Ok(Some((_pid, status))) => {
                    flush_channel(&mut from_terminal, master.as_fd(), stdout_fd);
                    return Ok(status_to_code(status));
                }
                Ok(None) => continue,
                Err(e) if e == Errno::INTR => continue,
                Err(e) => return Err(ProxyError::Message(format!("waitpid: {e}"))),
            }
        }

        match poll(&mut fds, Some(&timeout)) {
            Ok(_) => {}
            Err(e) if e == Errno::INTR => continue,
            Err(e) => return Err(ProxyError::Message(format!("poll: {e}"))),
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

        // Detect master hangup: if space available but read returns EAGAIN
        // repeatedly after POLLHUP, close. Probe with a non-space read after
        // checking revents on the first fd when it is the master.
        if !fds.is_empty() {
            let rev = fds[0].revents();
            if rev.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
                && !rev.contains(PollFlags::IN)
                && master_open
            {
                // First fd is master when master_open and we registered it.
                if from_terminal.space_available() > 0 || to_terminal.data_available() > 0 {
                    master_open = false;
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn wait_with_terminal_proxy(_child: i32, _master: OwnedFd) -> Result<i32, ProxyError> {
    Err(ProxyError::Message("terminal proxy requires Linux".into()))
}

#[cfg(target_os = "linux")]
fn pump_channel(
    rb: &mut crun_utils::RingBuffer,
    from: impl std::os::fd::AsFd,
    to: impl std::os::fd::AsFd,
) -> Result<(), ProxyError> {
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
                Ok((n, _)) if n > 0 => progressed = true,
                Ok(_) => {}
                Err(e) => return Err(ProxyError::Message(format!("channel write: {e}"))),
            }
        }
        if !progressed {
            break;
        }
    }
    Ok(())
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

#[cfg(target_os = "linux")]
fn try_reap(child: libcrun_sys::rustix::process::Pid) -> Result<Option<i32>, ProxyError> {
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::process::{WaitOptions, waitpid};
    match waitpid(Some(child), WaitOptions::NOHANG) {
        Ok(Some((_pid, status))) => Ok(Some(status_to_code(status))),
        Ok(None) => Ok(None),
        Err(e) if e == Errno::INTR => Ok(None),
        Err(e) => Err(ProxyError::Message(format!("waitpid: {e}"))),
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
    0
}
