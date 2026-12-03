//! OCI `start` — open `exec.fifo` for writing so the create child can proceed.

use std::fs::OpenOptions;
use std::io::Write;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;
use crate::status::{ContainerState, exec_fifo_path, resolve_state_result};

impl RuntimeContext {
    /// OCI `start`: wake the created container by writing to `exec.fifo`.
    ///
    /// When `--notify-socket` / `$NOTIFY_SOCKET` is set, waits for `READY=1`
    /// before poststart (C `libcrun_container_start`).
    pub fn start(&self, id: &str) -> Result<()> {
        self.start_with_notify_wait(id, true)
    }

    /// Like [`start`], but `wait_notify` controls the READY wait.
    ///
    /// `run` binds its own notify socket and waits in `wait_for_process`, so it
    /// calls this with `wait_notify = false` to avoid stealing the socket.
    pub(crate) fn start_with_notify_wait(&self, id: &str, wait_notify: bool) -> Result<()> {
        let store = self.store();
        let status = store.read_status(id)?;
        let state = resolve_state_result(&store, id, &status)?;
        // C `libcrun_container_start`: `is_container_running` then write fifo.
        // Created = init alive waiting on fifo; Stopped → `not running`.
        if matches!(state, ContainerState::Stopped) {
            return Err(Error::Message(format!("container `{id}` is not running")));
        }
        if !matches!(state, ContainerState::Created) {
            return Err(Error::Message(format!(
                "cannot start a container that is not in `created` state: `{id}` is `{}`",
                state.as_str()
            )));
        }

        // C `get_notify_fd` before writing exec.fifo when notify is configured.
        let notify_sock = if wait_notify && self.notify_socket.is_some() {
            let notify_path = store.state_dir(id)?.join("notify").join("notify");
            bind_notify_socket_for_start(&notify_path)?
        } else {
            None
        };

        let dir = store.state_dir(id)?;
        let fifo = exec_fifo_path(&dir);
        // C `libcrun_status_write_exec_fifo`: open WRONLY, unlink, write.
        // Presence of exec.fifo is what `resolve_state` uses for `created`.
        //
        // The unlink is deferred until the init has released the fifo (its
        // CLOEXEC read end closes inside `execve`), so `state` never reports
        // `running` while `/proc/<pid>/cmdline` is still the runtime's (or
        // empty, mid-exec). C's window is microseconds; ours spans tearing
        // down the forked runtime's much larger address space.
        let path = fifo.display().to_string();
        let mut f = OpenOptions::new().write(true).open(&fifo).map_err(|e| {
            Error::Message(format!(
                "cannot open `{path}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        f.write_all(&[0]).map_err(|e| {
            Error::Message(format!(
                "write to exec.fifo: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        wait_exec_fifo_released(&f, status.pid);
        std::fs::remove_file(&fifo).map_err(|e| {
            Error::Message(format!(
                "unlink `{path}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        drop(f);

        // C: wait for READY=1 before poststart when a notify socket is set.
        if let Some(sock) = notify_sock.as_ref() {
            wait_notify_ready_or_exit(sock, &status)?;
        }

        // C: poststart failures fail start and force-delete the container.
        let config_path = dir.join("config.json");
        let json = std::fs::read_to_string(&config_path).map_err(|e| {
            Error::Message(format!(
                "read from file `{}`: {}",
                config_path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        let spec = crate::oci_spec::Spec::from_json(&json)
            .map_err(|e| Error::Message(format!("parse `{}`: {e}", config_path.display())))?;
        let stdin = crate::hooks::hook_state_json(&spec, id, status.pid, &status.bundle, "running");
        if let Err(e) = crate::hooks::run_named_hooks(
            spec.hooks.as_ref(),
            "poststart",
            false,
            Some(std::path::Path::new(&status.bundle)),
            &stdin,
            spec.annotations.as_ref(),
        ) {
            let _ = self.delete(id, true);
            return Err(e);
        }
        Ok(())
    }
}

fn bind_notify_socket_for_start(
    path: &std::path::Path,
) -> Result<Option<std::os::unix::net::UnixDatagram>> {
    let _ = std::fs::remove_file(path);
    if let Some(parent) = path.parent() {
        let parent_s = parent.to_string_lossy();
        crun_utils::ensure_directory(
            parent_s.as_ref(),
            libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o755),
            false,
        )
        .map_err(|e| Error::Message(e.to_string()))?;
    }
    let sock = std::os::unix::net::UnixDatagram::bind(path).map_err(|e| {
        Error::Message(format!(
            "bind notify socket `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777));
    }
    Ok(Some(sock))
}

/// C start notify loop: poll for READY=1; exit early if the container dies.
fn wait_notify_ready_or_exit(
    sock: &std::os::unix::net::UnixDatagram,
    status: &crate::status::StatusFile,
) -> Result<()> {
    use crun_linux::recv_ready;

    sock.set_nonblocking(true).map_err(|e| {
        Error::Message(format!(
            "fcntl: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    // Like C `handle_notify_socket`, wait for READY=1 (or the container exiting)
    // with no fixed timeout, and forward READY=1 to the host notify socket.
    loop {
        match recv_ready(sock) {
            Ok(true) => {
                let _ = sock.set_nonblocking(false);
                crun_linux::send_sd_notify("READY=1");
                return Ok(());
            }
            Ok(false) => {}
            Err(e) => {
                let _ = sock.set_nonblocking(false);
                return Err(Error::Message(e.to_string()));
            }
        }
        match crate::status::is_container_running(status) {
            Ok(false) => {
                let _ = sock.set_nonblocking(false);
                return Ok(());
            }
            Err(e) => {
                let _ = sock.set_nonblocking(false);
                return Err(Error::Message(e.to_string()));
            }
            Ok(true) => {}
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Wait (bounded) until the container init has dropped its end of `exec.fifo`.
///
/// The init holds the only other descriptor (`O_RDWR | O_CLOEXEC`), closed by
/// `execve`, by an in-process handler's fd sweep, or by its exit. A FIFO write
/// end then reports `POLLERR`. Afterwards, wait briefly for the new image's
/// `cmdline`: its `arg_start` is set slightly after the descriptor table is
/// cleaned up. Neither wait is fatal: a slow `startContainer` hook only delays
/// the deadline, like C returning before the init reaches `execve`.
fn wait_exec_fifo_released(fifo: &std::fs::File, pid: i64) {
    use libcrun_sys::rustix::event::{PollFd, PollFlags, Timespec, poll};
    use libcrun_sys::rustix::io::Errno;
    use std::time::Instant;

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        let timeout = Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        };
        let mut fds = [PollFd::new(fifo, PollFlags::empty())];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) => return,
            Ok(_) => {
                if fds[0]
                    .revents()
                    .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
                {
                    break;
                }
            }
            Err(Errno::INTR) => {}
            Err(_) => return,
        }
    }
    if pid <= 0 {
        return;
    }
    let cmdline_deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < cmdline_deadline {
        match std::fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(c) if c.is_empty() => std::thread::sleep(Duration::from_millis(1)),
            _ => return,
        }
    }
}
