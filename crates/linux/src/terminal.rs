//! Pseudoterminal setup (`libcrun_set_terminal` / `libcrun_new_terminal`).

use std::os::fd::OwnedFd;

use crun_oci_spec::Process;

#[derive(Debug)]
pub enum TerminalError {
    Message(String),
}

impl std::fmt::Display for TerminalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TerminalError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for TerminalError {}

/// Open `/dev/ptmx`, unlock, return `(master, slave_path)`.
#[cfg(target_os = "linux")]
pub fn new_terminal() -> Result<(OwnedFd, String), TerminalError> {
    use libcrun_sys::rustix::pty::{OpenptFlags, openpt, ptsname, unlockpt};

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .map_err(|e| TerminalError::Message(format!("open `/dev/ptmx`: {e}")))?;
    unlockpt(&master).map_err(|e| TerminalError::Message(format!("unlockpt: {e}")))?;
    let name = ptsname(&master, Vec::new())
        .map_err(|e| TerminalError::Message(format!("ptsname: {e}")))?;
    let path = name
        .into_string()
        .map_err(|_| TerminalError::Message("ptsname not utf-8".into()))?;
    Ok((master, path))
}

#[cfg(not(target_os = "linux"))]
pub fn new_terminal() -> Result<(OwnedFd, String), TerminalError> {
    Err(TerminalError::Message("terminal requires Linux".into()))
}

/// Apply `consoleSize` to stdin (the slave after set_stdio).
#[cfg(target_os = "linux")]
pub fn setup_size(rows: u16, cols: u16) -> Result<(), TerminalError> {
    if rows == 0 || cols == 0 {
        return Ok(());
    }
    libcrun_sys::ioctl_tiocswinsz(libcrun_sys::rustix::stdio::stdin(), rows, cols)
        .map_err(|e| TerminalError::Message(format!("ioctl TIOCSWINSZ: {e}")))
}

#[cfg(not(target_os = "linux"))]
pub fn setup_size(_rows: u16, _cols: u16) -> Result<(), TerminalError> {
    Ok(())
}

/// Send the pty master on an already-open console client socket (`SCM_RIGHTS`).
///
/// C `setup_console_socket` opens the `--console-socket` path in the parent
/// before clone; the child must use that FD after pivot (host path is gone).
#[cfg(target_os = "linux")]
pub fn send_master_on_console_fd(
    master: &OwnedFd,
    console_fd: &OwnedFd,
) -> Result<(), TerminalError> {
    use std::os::fd::AsRawFd;

    libcrun_sys::send_fd_as(console_fd, master.as_raw_fd(), &[])
        .map_err(|e| TerminalError::Message(format!("send console fd: {e}")))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn send_master_on_console_fd(
    _master: &OwnedFd,
    _console_fd: &OwnedFd,
) -> Result<(), TerminalError> {
    Err(TerminalError::Message("terminal requires Linux".into()))
}

/// Connect to `console_socket` and send the pty master via `SCM_RIGHTS`.
///
/// Prefer `send_master_on_console_fd` for create (parent-opened FD). This
/// path-based helper remains for exec and other host-side callers.
#[cfg(target_os = "linux")]
pub fn send_master_to_console_socket(
    master: &OwnedFd,
    console_socket: &str,
) -> Result<(), TerminalError> {
    // C `open_unix_domain_client_socket` (long paths via `/proc/self/fd`).
    let stream = libcrun_sys::connect_unix_stream(console_socket).map_err(|e| {
        TerminalError::Message(format!("connect console socket `{console_socket}`: {e}"))
    })?;
    send_master_on_console_fd(master, &stream)
}

#[cfg(not(target_os = "linux"))]
pub fn send_master_to_console_socket(
    _master: &OwnedFd,
    _console_socket: &str,
) -> Result<(), TerminalError> {
    Err(TerminalError::Message("terminal requires Linux".into()))
}

/// Full OCI terminal setup in the container process.
///
/// Returns the pty master fd (caller sends it to the console socket / parent,
/// then drops it).
#[cfg(target_os = "linux")]
pub fn set_terminal(process: &Process) -> Result<Option<OwnedFd>, TerminalError> {
    use std::fs;
    use std::os::fd::{AsFd, AsRawFd};
    use std::path::Path;

    if process.terminal != Some(true) {
        return Ok(None);
    }
    let (master, slave_path) = new_terminal()?;

    let slave = match libcrun_sys::ioctl_tiocgptpeer(master.as_fd()) {
        Ok(fd) => fd,
        Err(_) => {
            use libcrun_sys::rustix::fs::{Mode, OFlags, open};
            open(&slave_path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
                .map_err(|e| TerminalError::Message(format!("open `{slave_path}`: {e}")))?
        }
    };
    libcrun_sys::dup_to_stdio(slave.as_raw_fd())
        .map_err(|e| TerminalError::Message(format!("dup terminal: {e}")))?;
    drop(slave);
    libcrun_sys::ioctl_tiocsctty(libcrun_sys::rustix::stdio::stdin())
        .map_err(|e| TerminalError::Message(format!("ioctl TIOCSCTTY: {e}")))?;

    if let Some(ref size) = process.console_size {
        let rows = size.height.unwrap_or(0) as u16;
        let cols = size.width.unwrap_or(0) as u16;
        setup_size(rows, cols)?;
    }
    let uid = process.user.as_ref().and_then(|u| u.uid).unwrap_or(0);
    if uid != 0 {
        use libcrun_sys::rustix::fs::{Uid, fchown};
        use libcrun_sys::rustix::stdio::stdin;
        fchown(stdin(), Some(Uid::from_raw(uid)), None)
            .map_err(|e| TerminalError::Message(format!("chown terminal: {e}")))?;
    }

    let console = Path::new("/dev/console");
    match fs::remove_file(console) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if e.raw_os_error() == Some(30) /* EROFS */ => {
            let opts = crate::ParsedMountOptions {
                flags: crate::ms::BIND,
                ..crate::ParsedMountOptions::default()
            };
            crate::mount_bind(&slave_path, "/dev/console", &opts)
                .map_err(|e| TerminalError::Message(e.to_string()))?;
            return Ok(Some(master));
        }
        Err(e) => {
            return Err(TerminalError::Message(format!(
                "unlink `/dev/console`: {e}"
            )));
        }
    }
    std::os::unix::fs::symlink(&slave_path, console).map_err(|e| {
        TerminalError::Message(format!("symlink `/dev/console` -> `{slave_path}`: {e}"))
    })?;
    Ok(Some(master))
}

#[cfg(not(target_os = "linux"))]
pub fn set_terminal(_process: &Process) -> Result<Option<OwnedFd>, TerminalError> {
    Ok(None)
}
