//! Pseudoterminal setup (`libcrun_set_terminal` / `libcrun_new_terminal`).

use std::os::fd::{AsFd, OwnedFd};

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

/// Saved stdin termios restored on drop (C `cleanup_terminalp` / `orig_terminal`).
#[cfg(target_os = "linux")]
pub struct SavedTerminal {
    termios: libcrun_sys::rustix::termios::Termios,
}

#[cfg(target_os = "linux")]
impl Drop for SavedTerminal {
    fn drop(&mut self) {
        use libcrun_sys::rustix::stdio::stdin;
        use libcrun_sys::rustix::termios::{OptionalActions, tcsetattr};
        let _ = tcsetattr(stdin(), OptionalActions::Now, &self.termios);
    }
}

/// Clear `ONLCR` on `fd` so container `\n` is not rewritten to `\r\n` (C
/// `libcrun_clear_onlcr`).
#[cfg(target_os = "linux")]
pub fn clear_onlcr(fd: impl AsFd) -> Result<(), TerminalError> {
    use libcrun_sys::rustix::termios::{OptionalActions, OutputModes, tcgetattr, tcsetattr};

    let mut termios = tcgetattr(fd.as_fd()).map_err(|e| {
        TerminalError::Message(format!(
            "tcgetattr: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    termios.output_modes.remove(OutputModes::ONLCR);
    tcsetattr(fd.as_fd(), OptionalActions::Now, &termios).map_err(|e| {
        TerminalError::Message(format!(
            "tcsetattr: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn clear_onlcr(_fd: impl AsFd) -> Result<(), TerminalError> {
    Ok(())
}

/// Put stdin into raw mode and return a guard that restores prior attributes
/// (C `libcrun_set_raw` on fd 0). Non-tty stdin is a no-op (`ENOTTY` → Ok).
#[cfg(target_os = "linux")]
pub fn set_raw_stdin() -> Result<Option<SavedTerminal>, TerminalError> {
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::stdio::stdin;
    use libcrun_sys::rustix::termios::{InputModes, OptionalActions, tcgetattr, tcsetattr};

    let mut termios = match tcgetattr(stdin()) {
        Ok(t) => t,
        Err(e) if e == Errno::NOTTY => return Ok(None),
        Err(e) => {
            return Err(TerminalError::Message(format!(
                "tcgetattr: {}",
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    };
    let saved = SavedTerminal {
        termios: termios.clone(),
    };
    termios.make_raw();
    // C clears `c_iflag` after `cfmakeraw`.
    termios.input_modes = InputModes::empty();
    tcsetattr(stdin(), OptionalActions::Now, &termios).map_err(|e| {
        TerminalError::Message(format!(
            "tcsetattr: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(Some(saved))
}

#[cfg(not(target_os = "linux"))]
pub fn set_raw_stdin() -> Result<Option<()>, TerminalError> {
    Ok(None)
}

/// Drain pending pty master output to stderr (C `flush_fd_to_err`).
///
/// Used on create/exec failure so container terminal noise is not lost when
/// the proxy never ran. Non-blocking read; restores prior fd flags.
#[cfg(target_os = "linux")]
pub fn flush_fd_to_err(fd: impl AsFd) {
    use std::io::Write;

    use libcrun_sys::rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl, fsync};
    use libcrun_sys::rustix::io::{self, Errno};
    use libcrun_sys::rustix::stdio::{stderr, stdout};

    let fd = fd.as_fd();
    let Ok(flags) = fcntl_getfl(fd) else {
        return;
    };
    if fcntl_setfl(fd, flags | OFlags::NONBLOCK).is_err() {
        return;
    }
    let mut buf = [0_u8; 256];
    loop {
        match io::read(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let _ = std::io::stderr().write_all(&buf[..n]);
            }
            Err(e) if e == Errno::AGAIN || e == Errno::INTR => break,
            Err(_) => break,
        }
    }
    let _ = fcntl_setfl(fd, flags);
    let _ = std::io::stderr().flush();
    // C `fsync(1)` / `fsync(2)` after drain.
    let _ = fsync(stdout());
    let _ = fsync(stderr());
}

#[cfg(not(target_os = "linux"))]
pub fn flush_fd_to_err(_fd: impl AsFd) {}

/// Open `/dev/ptmx`, unlock, return `(master, slave_path)`.
///
/// Order matches C `libcrun_new_terminal`: open → ptsname → unlockpt.
#[cfg(target_os = "linux")]
pub fn new_terminal() -> Result<(OwnedFd, String), TerminalError> {
    use libcrun_sys::rustix::pty::{OpenptFlags, openpt, ptsname, unlockpt};

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
        .map_err(|e| {
            TerminalError::Message(format!(
                "open `/dev/ptmx`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    let name = ptsname(&master, Vec::new()).map_err(|e| {
        TerminalError::Message(format!(
            "ptsname: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    unlockpt(&master).map_err(|e| {
        TerminalError::Message(format!(
            "unlockpt: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let path = name
        .into_string()
        .map_err(|_| TerminalError::Message("ptsname not utf-8".into()))?;
    Ok((master, path))
}

#[cfg(not(target_os = "linux"))]
pub fn new_terminal() -> Result<(OwnedFd, String), TerminalError> {
    Err(TerminalError::Message("terminal requires Linux".into()))
}

/// Apply window size to `fd` (C `libcrun_terminal_setup_size`).
///
/// When `rows` or `cols` is 0, copy the size from stdin (`TIOCGWINSZ`);
/// `ENOTTY` on stdin is ignored (nothing to inherit).
#[cfg(target_os = "linux")]
pub fn setup_size(fd: impl AsFd, rows: u16, cols: u16) -> Result<(), TerminalError> {
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::stdio::stdin;
    use libcrun_sys::rustix::termios::tcgetwinsize;

    let mut rows = rows;
    let mut cols = cols;
    if rows == 0 || cols == 0 {
        match tcgetwinsize(stdin()) {
            Ok(ws) => {
                rows = ws.ws_row;
                cols = ws.ws_col;
            }
            Err(e) if e == Errno::NOTTY => return Ok(()),
            Err(e) => {
                return Err(TerminalError::Message(format!(
                    "ioctl TIOCGWINSZ: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    }
    libcrun_sys::ioctl_tiocswinsz(fd.as_fd(), rows, cols).map_err(|e| {
        TerminalError::Message(format!(
            "ioctl TIOCSWINSZ: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(target_os = "linux"))]
pub fn setup_size(_fd: impl AsFd, _rows: u16, _cols: u16) -> Result<(), TerminalError> {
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

    // C `send_fd_to_socket` → `sendmsg`.
    libcrun_sys::send_fd_as(console_fd, master.as_raw_fd(), &[]).map_err(|e| {
        TerminalError::Message(format!(
            "sendmsg: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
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
    // C `open_unix_domain_client_socket` → `connect socket to \`path\``.
    let stream = libcrun_sys::connect_unix_stream(console_socket).map_err(|e| {
        TerminalError::Message(format!(
            "connect socket to `{console_socket}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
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

/// C `open_terminal` — allocate pty, attach stdio/TIOCSCTTY, optional fchown.
///
/// Used by exec join (no `/dev/console`, no `console_size` — parent sizes the
/// master). Create uses [`set_terminal`] which wraps this.
#[cfg(target_os = "linux")]
pub fn open_terminal(process: &Process) -> Result<Option<OwnedFd>, TerminalError> {
    Ok(open_terminal_with_slave(process)?.map(|(master, _)| master))
}

#[cfg(target_os = "linux")]
fn open_terminal_with_slave(
    process: &Process,
) -> Result<Option<(OwnedFd, String)>, TerminalError> {
    use std::os::fd::{AsFd, AsRawFd};

    if process.terminal != Some(true) {
        return Ok(None);
    }
    let (master, slave_path) = new_terminal()?;

    let slave = match libcrun_sys::ioctl_tiocgptpeer(master.as_fd()) {
        Ok(fd) => fd,
        Err(_) => {
            use libcrun_sys::rustix::fs::{Mode, OFlags, open};
            open(&slave_path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty()).map_err(|e| {
                TerminalError::Message(format!(
                    "open `{slave_path}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?
        }
    };
    libcrun_sys::dup_to_stdio(slave.as_raw_fd()).map_err(|e| {
        TerminalError::Message(format!(
            "dup terminal: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    drop(slave);
    libcrun_sys::ioctl_tiocsctty(libcrun_sys::rustix::stdio::stdin()).map_err(|e| {
        TerminalError::Message(format!(
            "ioctl TIOCSCTTY: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    let uid = process.user.as_ref().and_then(|u| u.uid).unwrap_or(0);
    if uid != 0 {
        use libcrun_sys::rustix::fs::{Uid, fchown};
        use libcrun_sys::rustix::stdio::stdin;
        // C `libcrun_set_terminal`: `chown \`pty\``.
        fchown(stdin(), Some(Uid::from_raw(uid)), None).map_err(|e| {
            TerminalError::Message(format!(
                "chown `{slave_path}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    Ok(Some((master, slave_path)))
}

#[cfg(not(target_os = "linux"))]
pub fn open_terminal(_process: &Process) -> Result<Option<OwnedFd>, TerminalError> {
    Ok(None)
}

/// Full OCI create-time terminal setup (C `libcrun_set_terminal`).
///
/// Returns the pty master fd (caller sends it to the console socket / parent,
/// then drops it).
///
/// `mount_dev_from_host` matches C `get_private_data()->mount_dev_from_host`:
/// when `/dev` was bind-mounted from the host, install the pty via bind onto
/// `/dev/console` instead of unlink+symlink.
///
/// `mount_label` is C `linux.mountLabel` for `LABEL_MOUNT` on the console bind
/// (best-effort `security.selinux` xattr after bind; classic `context=` data
/// is not available on rustix bind).
#[cfg(target_os = "linux")]
pub fn set_terminal(
    process: &Process,
    mount_dev_from_host: bool,
    mount_label: Option<&str>,
) -> Result<Option<OwnedFd>, TerminalError> {
    use std::fs;
    use std::path::Path;

    let Some((master, slave_path)) = open_terminal_with_slave(process)? else {
        return Ok(None);
    };

    // C `libcrun_set_terminal`: only when `console_size` is present; zero
    // dimensions inherit from the host stdin via `setup_size`.
    if let Some(ref size) = process.console_size {
        let rows = size.height.unwrap_or(0) as u16;
        let cols = size.width.unwrap_or(0) as u16;
        setup_size(libcrun_sys::rustix::stdio::stdin(), rows, cols)?;
    }

    let bind_console = || -> Result<(), TerminalError> {
        let opts = crate::ParsedMountOptions {
            flags: crate::ms::BIND,
            ..crate::ParsedMountOptions::default()
        };
        crate::mount_bind(&slave_path, "/dev/console", &opts)
            .map_err(|e| TerminalError::Message(e.to_string()))?;
        // C `do_mount(..., LABEL_MOUNT)` for `/dev/console`.
        crate::lsm::apply_selinux_xattr("/dev/console", mount_label);
        Ok(())
    };

    if mount_dev_from_host {
        bind_console()?;
        return Ok(Some(master));
    }

    let console = Path::new("/dev/console");
    match fs::remove_file(console) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if e.raw_os_error() == Some(30) /* EROFS */ => {
            // C: read-only `/dev` falls back to bind mount.
            bind_console()?;
            return Ok(Some(master));
        }
        Err(e) => {
            return Err(TerminalError::Message(format!(
                "unlink `/dev/console`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )));
        }
    }
    std::os::unix::fs::symlink(&slave_path, console).map_err(|e| {
        TerminalError::Message(format!(
            "symlink `/dev/console` -> `{slave_path}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    // C symlink path has no LABEL_MOUNT (bind / EROFS fallback does).
    let _ = mount_label;
    Ok(Some(master))
}

#[cfg(not(target_os = "linux"))]
pub fn set_terminal(
    _process: &Process,
    _mount_dev_from_host: bool,
    _mount_label: Option<&str>,
) -> Result<Option<OwnedFd>, TerminalError> {
    Ok(None)
}
