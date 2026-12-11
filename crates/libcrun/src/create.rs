//! Container create: fork, namespaces, mounts, pivot, wait for start, exec.

use std::fs;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use crate::container_api::Container;
use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;
use crate::status::{StatusError, create_exec_fifo};

#[cfg(target_os = "linux")]
use crate::status::{StatusFile, exec_fifo_path, read_pid_stat};

/// Result of validating a create and preparing on-disk state.
#[derive(Debug)]
pub struct PreparedCreate {
    pub id: String,
    pub bundle: PathBuf,
    pub state_dir: PathBuf,
    pub container: Container,
}

/// Artifacts returned from a successful `create` (C create keeps these for wait).
pub struct CreateResult {
    /// Absolute container state directory (for notify socket / follow-up fds).
    pub state_dir: PathBuf,
    /// Process to `waitpid` for container exit (may differ from status.pid when
    /// a pidns intermediate stewards the real init).
    pub wait_pid: i64,
    /// Pty master when a terminal was allocated without `--console-socket`.
    pub terminal_master: Option<OwnedFd>,
    /// Seccomp user-notify listener fd (plugins path); parent drives ioctl loop.
    pub seccomp_notify: Option<OwnedFd>,
    /// `:`-separated plugin list when using the plugins notify path (C
    /// `seccomp_notify_plugins`); loaded at wait time.
    pub seccomp_notify_plugins: Option<String>,
}

impl RuntimeContext {
    /// Load `bundle/config.json`, ensure id is free, create state dir + `exec.fifo`.
    pub fn prepare_create(&self, id: &str, bundle: &str) -> Result<PreparedCreate> {
        let bundle = PathBuf::from(bundle);
        let config_name = if self.config.is_empty() {
            "config.json"
        } else {
            self.config.as_str()
        };
        let config_path = bundle.join(config_name);
        if !config_path.is_file() {
            return Err(Error::Message(format!(
                "bundle config not found: `{}`",
                config_path.display()
            )));
        }
        let container = Container::from_file(&config_path)?;
        self.prepare_create_with_container(id, &bundle, container)
    }

    /// Like [`prepare_create`], using an already-loaded [`Container`] (C ABI /
    /// Python/Lua `libcrun_container_create` with an in-memory config).
    pub fn prepare_create_with_container(
        &self,
        id: &str,
        bundle: &Path,
        container: Container,
    ) -> Result<PreparedCreate> {
        let store = self.store();
        match store.read_status(id) {
            Ok(_) => {
                return Err(Error::Message(format!("container `{id}` already exists")));
            }
            Err(StatusError::NotFound(_)) => {}
            Err(e) => return Err(e.into()),
        }

        // OCI state / hooks must see the bundle path as given on the CLI
        // (absolute, but do not resolve a trailing symlink — C parity and
        // `test_hooks_bundle_path_not_cwd`).
        let bundle_abs = absolute_bundle_path(bundle);
        check_config_file(self, &container, &bundle_abs)?;

        store.ensure_run_dir()?;
        let (reservation, state_dir) = StateDirReservation::reserve(&store, id)?;
        create_exec_fifo(&state_dir)?;
        write_state_file(
            &state_dir.join("config.json"),
            container.config_json().as_bytes(),
        )?;
        write_state_file(
            &state_dir.join("bundle"),
            bundle_abs.to_string_lossy().as_bytes(),
        )?;
        reservation.keep();

        Ok(PreparedCreate {
            id: id.to_string(),
            bundle: bundle_abs,
            state_dir,
            container,
        })
    }

    /// OCI `create`.
    ///
    /// Returns terminal / seccomp-notify fds the caller must hold through wait
    /// (see [`Self::run`]).
    pub fn create(&self, id: &str, bundle: &str) -> Result<CreateResult> {
        self.create_inner(id, bundle, true)
    }

    /// OCI `create` from an in-memory container (C `libcrun_container_create`).
    pub fn create_with_container(
        &self,
        id: &str,
        bundle: &str,
        container: Container,
        oci_create: bool,
    ) -> Result<CreateResult> {
        let prepared = self.prepare_create_with_container(id, Path::new(bundle), container)?;
        self.create_from_prepared(prepared, oci_create)
    }

    /// Shared create path. `oci_create` is true for the OCI `create` command
    /// (requires `--console-socket` when a terminal is used); false for `run`
    /// (socketpair is allowed unless `--detach`).
    fn create_inner(&self, id: &str, bundle: &str, oci_create: bool) -> Result<CreateResult> {
        let prepared = self.prepare_create(id, bundle)?;
        self.create_from_prepared(prepared, oci_create)
    }

    fn create_from_prepared(
        &self,
        mut prepared: PreparedCreate,
        oci_create: bool,
    ) -> Result<CreateResult> {
        // C validates these before reserving the state directory; release the
        // reservation so the id stays free.
        let no_open_tree = match validate_terminal_options(self, &prepared, oci_create)
            .and_then(|()| self.apply_handler_before_create(&mut prepared.container))
        {
            Ok(v) => v,
            Err(e) => {
                let _ = self.store().delete_status(&prepared.id);
                return Err(e);
            }
        };
        // Persist config.json if a handler rewrote the OCI spec.
        let created = write_state_file(
            &prepared.state_dir.join("config.json"),
            prepared.container.config_json().as_bytes(),
        )
        .and_then(|()| create_linux(self, &prepared, no_open_tree));
        match created {
            Ok(result) => Ok(result),
            Err(e) => {
                // C `container_delete_internal` with a live container pointer
                // still runs poststop when status was never written (e.g.
                // createRuntime hook failure).
                let _ = crate::hooks::run_poststop_hooks(
                    prepared.container.spec.hooks.as_ref(),
                    &prepared.id,
                    0,
                    &prepared.bundle.to_string_lossy(),
                    &prepared.container.spec,
                );
                let _ = self.store().delete_status(&prepared.id);
                Err(e)
            }
        }
    }

    /// OCI `run` = create + start; wait for exit unless `detach`.
    ///
    /// Returns the container init exit status when not detached. With `keep`
    /// false (default), deletes the container after it exits.
    ///
    /// When `notify_socket` is set, binds that path before create and waits for
    /// `READY=1` after start (systemd notify parity).
    ///
    /// With `prefork` (and not `detach`), forks a steward that runs the
    /// container and reports the exit status (C `LIBCRUN_RUN_OPTIONS_PREFORK`).
    pub fn run(&self, id: &str, bundle: &str) -> Result<i32> {
        // C `libcrun_container_run`: detach (or PREFORK) forks a steward that
        // calls `detach_process` so the container survives the CLI exiting.
        #[cfg(target_os = "linux")]
        if self.detach || self.prefork {
            return run_with_prefork(self, id, bundle);
        }
        self.run_direct(id, bundle)
    }

    /// OCI `run` from an in-memory container (C `libcrun_container_run`).
    ///
    /// Prefork/detach steward path still loads from the bundle on disk; callers
    /// that need prefork should write `config.json` into the bundle first.
    pub fn run_with_container(&self, id: &str, bundle: &str, container: Container) -> Result<i32> {
        #[cfg(target_os = "linux")]
        if self.detach || self.prefork {
            // Steward re-enters via bundle path; persist the in-memory config.
            let config_name = if self.config.is_empty() {
                "config.json"
            } else {
                self.config.as_str()
            };
            let path = Path::new(bundle).join(config_name);
            fs::write(&path, container.config_json()).map_err(|e| {
                Error::Message(format!(
                    "write `{}`: {}",
                    path.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
            return run_with_prefork(self, id, bundle);
        }
        self.run_direct_with_container(id, bundle, container)
    }

    fn run_direct(&self, id: &str, bundle: &str) -> Result<i32> {
        // C `libcrun_container_run`: socketpair OK without `--console-socket`
        // when not detached (unlike OCI `create`).
        let created = self.create_inner(id, bundle, false)?;
        self.run_after_create(id, bundle, created)
    }

    fn run_direct_with_container(
        &self,
        id: &str,
        bundle: &str,
        container: Container,
    ) -> Result<i32> {
        let created = self.create_with_container(id, bundle, container, false)?;
        self.run_after_create(id, bundle, created)
    }

    fn run_after_create(&self, id: &str, bundle: &str, created: CreateResult) -> Result<i32> {
        // C `get_notify_fd`: socket lives under state_dir/notify/notify (the
        // directory is bind-mounted into the container at `$NOTIFY_SOCKET`).
        let notify_sock = if self.notify_socket.is_some() {
            let notify_path = created.state_dir.join("notify").join("notify");
            bind_notify_socket_at(&notify_path)?
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let pre_exec = if self.detach {
            self.store()
                .read_status(id)
                .ok()
                .and_then(|s| proc_exe(s.pid).map(|exe| (s.pid, exe)))
        } else {
            None
        };
        // `run` already owns the notify socket; do not rebind in start.
        self.start_with_notify_wait(id, false)?;
        #[cfg(target_os = "linux")]
        if let Some((pid, exe)) = pre_exec {
            wait_for_exec(pid, &exe);
        }
        // C `wait_for_process`: with `--detach`, return after READY=1 (or
        // immediately when no notify socket). Without detach, reap init while
        // concurrently draining notify / seccomp / signals.
        #[cfg(target_os = "linux")]
        {
            if self.detach && notify_sock.is_none() {
                return Ok(0);
            }
            let status = self.store().read_status(id)?;
            let notify_conf = notify_load_conf(self, id, bundle);
            // Prefer the steward pid from create (pidns intermediate); fall back
            // to status.pid when they are the same process.
            let wait_pid = if created.wait_pid > 0 {
                created.wait_pid
            } else {
                status.pid
            };
            let code = wait_container_exit_maybe_tty(
                wait_pid,
                self.detach,
                notify_sock,
                created.terminal_master,
                created.seccomp_notify,
                created.seccomp_notify_plugins,
                notify_conf,
            )?;
            if !self.detach && !self.keep {
                let _ = self.delete(id, true);
            }
            Ok(code)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = notify_sock;
            if self.detach {
                return Ok(0);
            }
            let status = self.store().read_status(id)?;
            let code = wait_container_exit(status.pid)?;
            if !self.keep {
                let _ = self.delete(id, true);
            }
            Ok(code)
        }
    }

    /// Write `pid` to `pid_file` when configured.
    ///
    /// C `write_pid_file` writes `"%d"` with no trailing newline — containerd's
    /// runc-v2 shim parses the file with `strconv.Atoi` (rejects `\n`).
    pub fn write_pid_file(&self, pid: i64) -> Result<()> {
        let Some(ref path) = self.pid_file else {
            return Ok(());
        };
        write_pid_file_at(path, pid)
    }

    /// Resolve bundle path for create (`.` if empty).
    pub fn resolve_bundle(bundle: Option<&str>) -> PathBuf {
        match bundle {
            Some(b) if !b.is_empty() => PathBuf::from(b),
            _ => PathBuf::from("."),
        }
    }
}

/// Removes a freshly reserved state directory unless [`Self::keep`] is called.
pub(crate) struct StateDirReservation<'a> {
    store: &'a crate::status::StatusStore,
    id: &'a str,
    armed: bool,
}

impl<'a> StateDirReservation<'a> {
    /// C `libcrun_status_check_directories`.
    pub(crate) fn reserve(
        store: &'a crate::status::StatusStore,
        id: &'a str,
    ) -> Result<(Self, PathBuf)> {
        let dir = store.create_state_dir(id)?;
        Ok((
            Self {
                store,
                id,
                armed: true,
            },
            dir,
        ))
    }

    pub(crate) fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for StateDirReservation<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.store.delete_status(self.id);
        }
    }
}

/// C `write_file`: `O_CREAT|O_TRUNC`, mode `0700`. The runtime runs with
/// `umask(0)` after create starts, so every file needs an explicit mode.
pub(crate) fn write_state_file(path: &Path, data: &[u8]) -> Result<()> {
    crun_utils::write_file(path, data)
        .map(|_| ())
        .map_err(|e| Error::Message(e.to_string()))
}

/// C `write_pid_file`: `"%d"` with no trailing newline, mode `0700`.
pub(crate) fn write_pid_file_at(path: &str, pid: i64) -> Result<()> {
    crun_utils::write_file(path, pid.to_string().as_bytes())
        .map(|_| ())
        .map_err(|e| {
            Error::Message(format!(
                "write pid-file `{path}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })
}

/// Make `bundle` absolute without resolving a final symlink component.
fn absolute_bundle_path(bundle: &Path) -> PathBuf {
    if bundle.is_absolute() {
        return bundle.to_path_buf();
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(bundle),
        Err(_) => bundle.to_path_buf(),
    }
}

/// Chown the container state directory to the host uid/gid mapped as container
/// root so the child can create sync markers after `set_id_init`.
///
/// Required for both NEWUSER create and join-userns: file-based sync (unlike C's
/// sync socket) needs directory write access as the mapped root. Skipping this
/// for join-userns left `init-pid` unpublished; the parent dropped the mount SCM
/// socket and the grandchild reported `recv mount fd count: unexpected EOF`.
///
/// Failures are fatal (same posture as notify-dir chown): a silent miss would
/// reintroduce that EOF path. Call only while the absolute path is still
/// visible (parent / pre-pivot); after pivot use
/// [`chown_state_dirfd_to_mapped_root`].
fn chown_state_dir_to_mapped_root(state_dir: &Path, uid: u32, gid: u32) -> Result<()> {
    // Open the directory and chown via dirfd/`chownat(…, SYMLINK_NOFOLLOW)` so a
    // planted symlink under the state dir cannot redirect ownership onto host
    // paths (path-based `chown` follows links).
    use libcrun_sys::rustix::fs::{AtFlags, Gid, Mode, OFlags, Uid, chownat, fchown, open};
    let dirfd = open(
        state_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        Error::Message(format!(
            "open `{}` for chown: {}",
            state_dir.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    fchown(&dirfd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(|e| {
        Error::Message(format!(
            "fchown `{}` to `{uid}:{gid}`: {}",
            state_dir.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let entries = fs::read_dir(state_dir).map_err(|e| {
        Error::Message(format!(
            "readdir `{}` for chown: {}",
            state_dir.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    for ent in entries {
        let ent = ent.map_err(|e| {
            Error::Message(format!(
                "readdir `{}` for chown: {}",
                state_dir.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        let name = ent.file_name();
        chownat(
            &dirfd,
            name.as_os_str(),
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|e| {
            Error::Message(format!(
                "fchownat `{}` to `{uid}:{gid}`: {}",
                ent.path().display(),
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    Ok(())
}

/// Like [`chown_state_dir_to_mapped_root`], but via an open directory fd so it
/// still works after `pivot_root` when the absolute state path is gone.
///
/// Only the directory itself is chowned: that is enough for the child to
/// create `create-sync`. Existing sync markers stay parent-owned; chowning
/// them from inside a userns hits EPERM on host-root files.
fn chown_state_dirfd_to_mapped_root(state_dir_fd: &OwnedFd, uid: u32, gid: u32) -> Result<()> {
    use libcrun_sys::rustix::fs::{Gid, Uid, fchown};
    fchown(state_dir_fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(|e| {
        Error::Message(format!(
            "fchown state dir to `{uid}:{gid}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

/// Parent sync markers (file stand-in for C sync-socket).
///
/// Mode `0644`: after userns `set_id_init` the child is mapped root (not host
/// root), so a host-root `0600`/`0700` marker is invisible via `openat` and
/// was misread as "not ready" for the full cgroup-done timeout.
fn write_sync_marker(path: &Path, data: impl AsRef<[u8]>) -> Result<()> {
    write_file_atomic(path, data.as_ref()).map_err(|e| {
        Error::Message(format!(
            "write to `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })
}

/// Publish `data` at `path` atomically (write a sibling temp file, then rename).
///
/// Handshake readers poll for `path` and read it as soon as it exists, so it
/// must never be visible after `open(O_CREAT)` but before the content is
/// written (that race surfaced as an empty `init-pid`).
fn write_file_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let tmp = path.with_file_name(format!(".{}.tmp", name.to_string_lossy()));
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o644)
        .open(&tmp)?;
    f.write_all(data)?;
    drop(f);
    fs::rename(&tmp, path)
}

fn read_sync_text(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|e| {
        Error::Message(format!(
            "open `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })
}

#[cfg(target_os = "linux")]
fn wait_for_file(
    path: &std::path::Path,
    child: libcrun_sys::rustix::process::Pid,
    secs: u64,
    state_dir: &std::path::Path,
) -> Result<()> {
    wait_for_file_opts(path, child, secs, false, state_dir)
}

/// Pidfd for a process whose pid was just read from the sync files. `None` if
/// it has already exited (nothing left to signal).
#[cfg(target_os = "linux")]
fn pidfd_for(pid: i64) -> Option<std::os::fd::OwnedFd> {
    libcrun_sys::pidfd_open(pid as i32, 0).ok()
}

/// Read host `own-pid` from the state dir (C sync-socket own_pid).
#[cfg(target_os = "linux")]
fn read_own_pid(state_dir_fd: &OwnedFd) -> Option<i32> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, openat};
    use libcrun_sys::rustix::io::read;
    let fd = openat(
        state_dir_fd,
        "own-pid",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let mut buf = [0_u8; 32];
    let n = read(&fd, &mut buf).ok()?;
    let s = std::str::from_utf8(&buf[..n]).ok()?.trim();
    s.parse().ok()
}

/// Wait for a state-dir marker via the inherited dirfd (post-pivot safe).
///
/// Use `statat` (existence) rather than `O_RDONLY` — parent markers may be
/// host-root-owned until rewritten; existence is enough for the handshake.
#[cfg(target_os = "linux")]
fn wait_state_marker(state_dir_fd: &OwnedFd, name: &str) -> Result<()> {
    use libcrun_sys::rustix::fs::{AtFlags, statat};
    use libcrun_sys::rustix::io::Errno;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        match statat(state_dir_fd, name, AtFlags::empty()) {
            Ok(_) => return Ok(()),
            Err(e) if e == Errno::NOENT => {}
            Err(e) => {
                return Err(Error::Message(format!(
                    "stat `{name}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
        if std::time::Instant::now() > deadline {
            return Err(Error::Message(format!(
                "create timed out waiting for `{name}`"
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Wait for parent `own-pid-ack` after a delayed pidns fork (C sync-socket
/// write-back of the host pid to the grandchild).
#[cfg(target_os = "linux")]
fn wait_own_pid_ack(state_dir_fd: &OwnedFd) -> Result<()> {
    wait_state_marker(state_dir_fd, "own-pid-ack")
}

/// Prefer child `create-error` sync file (C sync-socket ERROR message).
#[cfg(target_os = "linux")]
fn create_init_failed(state_dir: &std::path::Path) -> Error {
    let err_path = state_dir.join("create-error");
    if let Ok(msg) = fs::read_to_string(&err_path) {
        let msg = msg.trim();
        if !msg.is_empty() {
            let _ = fs::remove_file(&err_path);
            return Error::Message(msg.to_string());
        }
    }
    Error::Message("container init exited during create".into())
}

/// Wait for `path` to appear. When `allow_child_exit`, the watched process may
/// exit once the file exists (used for the pidns intermediate).
#[cfg(target_os = "linux")]
fn wait_for_file_opts(
    path: &std::path::Path,
    child: libcrun_sys::rustix::process::Pid,
    secs: u64,
    allow_child_exit: bool,
    state_dir: &std::path::Path,
) -> Result<()> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() + secs)
        .unwrap_or(secs);
    loop {
        if path.exists() {
            return Ok(());
        }
        match libcrun_sys::waitpid_ignore_stopped(
            Some(child),
            libcrun_sys::rustix::process::WaitOptions::NOHANG,
        ) {
            Ok(Some(_)) => {
                // Child may have written create-error in the same window as exit;
                // brief grace before surfacing a bare "exited during create".
                for _ in 0..20 {
                    if path.exists() {
                        return Ok(());
                    }
                    if state_dir.join("create-error").exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                if allow_child_exit && path.exists() {
                    return Ok(());
                }
                return Err(create_init_failed(state_dir));
            }
            Ok(None) => {}
            // Detach without subreaper: after the pidns intermediate exits, init
            // is reparented away so waitpid(init) returns ECHILD while create
            // sync files are still written — keep polling the path.
            Err(e) if e == libcrun_sys::rustix::io::Errno::CHILD => {}
            Err(e) => {
                return Err(Error::Message(format!(
                    "waitpid: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > deadline {
            let _ = libcrun_sys::rustix::process::kill_process(
                child,
                libcrun_sys::rustix::process::Signal::KILL,
            );
            return Err(Error::Message("create timed out waiting for init".into()));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Image the init process `pid` is currently running (`/proc/<pid>/exe`).
#[cfg(target_os = "linux")]
fn proc_exe(pid: i64) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// Block (bounded) until `pid` no longer runs the pre-exec image `before`.
///
/// `run --detach` must not report success while the init is still the forked
/// runtime: callers read `/proc/<pid>/cmdline` or checkpoint right after it
/// returns. Gives up when the process vanishes (`ENOENT`: gone, zombie) or the
/// deadline passes (an init that execs the very same binary).
///
/// While `execve` runs the kernel holds `exec_update_lock`, so reading
/// `/proc/<pid>/exe` can fail transiently (not `ENOENT`): keep waiting. Once the
/// image has changed, `arg_start` of the new mm is set slightly later, so also
/// wait for a non-empty `cmdline` (short bound: an init may legitimately have
/// none).
#[cfg(target_os = "linux")]
fn wait_for_exec(pid: i64, before: &Path) {
    use std::time::{Duration, Instant};

    let step = Duration::from_millis(1);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(now) if now != before => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            _ => {}
        }
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(step);
    }
    let cmdline_deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < cmdline_deadline {
        match fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(c) if c.is_empty() => std::thread::sleep(step),
            _ => return,
        }
    }
}

/// Prefork / detach steward for `run` (C `libcrun_container_run` fork path).
#[cfg(target_os = "linux")]
fn run_with_prefork(ctx: &RuntimeContext, id: &str, bundle: &str) -> Result<i32> {
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;

    use libcrun_sys::{ForkResult, fork};

    // C `libcrun_container_run` sync path: `pipe` then `fork` / `read from sync pipe`.
    let (r, w): (OwnedFd, OwnedFd) =
        libcrun_sys::rustix::pipe::pipe_with(libcrun_sys::rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|e| {
                Error::Message(format!(
                    "pipe: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
    let mut parent_r = std::fs::File::from(r);
    let mut child_w = std::fs::File::from(w);

    match fork().map_err(|e| {
        Error::Message(format!(
            "fork: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })? {
        ForkResult::Parent(child) => {
            drop(child_w);
            // Reap the first child (exits inside `detach_process`); status
            // comes from the grandchild via the pipe.
            let _ = libcrun_sys::waitpid_ignore_stopped(
                Some(child),
                libcrun_sys::rustix::process::WaitOptions::empty(),
            );
            let mut buf = [0_u8; 4];
            parent_r.read_exact(&mut buf).map_err(|e| {
                Error::Message(format!(
                    "read from sync pipe: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
            let code = i32::from_le_bytes(buf);
            // Child already printed the error; never return a negative
            // success code (CLI `clamp(0, 255)` would turn -1 into exit 0).
            if code < 0 {
                Err(Error::Message("container create/run failed".into()))
            } else {
                Ok(code)
            }
        }
        ForkResult::Child => {
            drop(parent_r);
            // C `detach_process`: setsid + fork; intermediate exits so the
            // steward is reparented and not tied to the caller tty/session.
            if let Err(e) = crun_utils::detach_process() {
                eprintln!("crun prefork: detach process: {e}");
                let _ = child_w.write_all(&(-1_i32).to_le_bytes());
                libcrun_sys::exit_immediately(1);
            }
            let code = match ctx.run_direct(id, bundle) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("crun prefork: {e}");
                    // Do not delete an already-running container when the
                    // failure is "id already exists" (C leaves it alone).
                    let msg = e.to_string();
                    if !ctx.keep && !msg.contains("already exists") {
                        let _ = ctx.delete(id, true);
                    }
                    -1
                }
            };
            let _ = child_w.write_all(&code.to_le_bytes());
            drop(child_w);
            libcrun_sys::exit_immediately(if code < 0 { 1 } else { 0 });
        }
    }
}

#[cfg(target_os = "linux")]
fn create_linux(
    ctx: &RuntimeContext,
    prepared: &PreparedCreate,
    no_open_tree: bool,
) -> Result<CreateResult> {
    use std::os::fd::{AsFd, AsRawFd};

    use crun_linux::{
        ApplyMountsOpts, DeferredMounts, ExecProcessOptions, MaskDirState, PivotMode,
        apply_deferred_cgroup_mounts, apply_deferred_proc_mounts,
        apply_masked_and_readonly_paths_with_state, apply_mounts_with_opts, clone_flags,
        close_old_root_fd, do_pivot_root_with_mode, enter_namespace_fds, enter_namespace_paths,
        exec_process_with_options, format_default_id_mapping, get_root_in_the_userns,
        needs_pidns_fork, plan_namespaces, precreate_oci_devices_to_dir, setup_devices,
        should_delay_pidns, unshare_namespaces, write_id_mappings_with_ids,
    };
    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use libcrun_sys::{ForkResult, clone3_or_fork, fork};

    // create_linux phase 1/4 — pre-fork setup (runtime process): become
    // subreaper, plan namespaces and cgroup placement, resolve the rootfs, open
    // the sync-marker paths, and prepare the notify socket and console pty. All
    // of this happens before the clone so the fds can be inherited by the child.
    //
    // Match C: when we will wait (or notify), become subreaper so a pidns
    // intermediate can exit without making init un-waitable.
    if !ctx.detach || ctx.notify_socket.is_some() {
        libcrun_sys::set_child_subreaper().map_err(|e| {
            Error::Message(format!(
                "prctl set child subreaper: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }

    let namespaces = prepared
        .container
        .spec
        .linux
        .as_ref()
        .and_then(|l| l.namespaces.as_deref())
        .unwrap_or(&[]);
    let (mut unshare_flags, specs) =
        plan_namespaces(namespaces).map_err(|e| Error::Message(e.to_string()))?;
    // C `libcrun_configure_container`: non-root without a user namespace gets
    // one forced on (warn + OR into unshare set).
    {
        let host_uid = libcrun_sys::rustix::process::geteuid().as_raw();
        let has_userns = unshare_flags & clone_flags::NEWUSER != 0
            || specs.iter().any(|s| s.type_name == "user");
        if host_uid != 0 && !has_userns {
            crun_utils::log_warning("non root user need to have an 'user' namespace");
            unshare_flags |= clone_flags::NEWUSER;
        }
    }
    let delay_pidns = should_delay_pidns(&specs, prepared.container.spec.hooks.as_ref());
    let pidns_path = specs
        .iter()
        .find(|s| s.type_name == "pid" && s.path.is_some())
        .and_then(|s| s.path.clone());
    let join_ipcns = specs
        .iter()
        .any(|s| s.type_name == "ipc" && s.path.is_some());
    // C joins an existing pidns before mounts; only the *fork* may be delayed
    // (with `open_proc_mounts_in_pidns` + `delayed_pidns_fork`). Never delay
    // setns itself — that left a host `/proc` after a late join
    // (`pid-join-namespace`). When creating NEWUSER, join pid before unshare
    // (C `idx_pidns_to_join_immediately`). Keep `delay_pidns_join` false: the
    // delayed *fork* is gated by `delayed_pidns_fork` after open_proc.
    let delay_pidns_join = false;
    let do_pidns_fork = needs_pidns_fork(&specs, unshare_flags) || delay_pidns;

    // Match C `run_create.c`: chdir into the bundle before clone.
    std::env::set_current_dir(&prepared.bundle).map_err(|e| {
        Error::Message(format!(
            "chdir to bundle `{}`: {}",
            prepared.bundle.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;

    let rootfs = prepared
        .container
        .spec
        .root
        .as_ref()
        .and_then(|r| r.path.as_deref())
        .unwrap_or("rootfs");
    // Prefer a cwd-relative path (C resolve_rootfs_path). Absolute opens still
    // use the bundle join below so we can take an O_PATH fd before clone.
    let rootfs_rel = if std::path::Path::new(rootfs).is_absolute() {
        let bundle_can = prepared
            .bundle
            .canonicalize()
            .unwrap_or_else(|_| prepared.bundle.clone());
        let abs = PathBuf::from(rootfs);
        abs.strip_prefix(&bundle_can)
            .or_else(|_| abs.strip_prefix(&prepared.bundle))
            .map(|rel| {
                if rel.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    rel.to_path_buf()
                }
            })
            .unwrap_or(abs)
    } else {
        PathBuf::from(rootfs)
    };
    let rootfs_abs = if rootfs_rel.is_absolute() {
        rootfs_rel.clone()
    } else {
        prepared.bundle.join(&rootfs_rel)
    };
    if !rootfs_abs.is_dir() {
        // C `find_root`: `the rootfs path \`…\` does not exist`.
        return Err(Error::Message(format!(
            "the rootfs path `{}` does not exist",
            rootfs_abs.display()
        )));
    }

    let state_dir_abs = prepared
        .state_dir
        .canonicalize()
        .unwrap_or_else(|_| prepared.state_dir.clone());
    let _fifo = exec_fifo_path(&state_dir_abs);
    let sync_userns = state_dir_abs.join("userns-wait");
    let sync_maps = state_dir_abs.join("userns-done");
    let sync_ok = state_dir_abs.join("create-sync");
    // Child signals ready for cgroup move before unshare(NEWCGROUP); parent
    // enters/applies resources then writes cgroup-done so the ns roots on the
    // container cgroup (nested Docker without CLONE_INTO_CGROUP).
    let sync_cgroup_ready = state_dir_abs.join("cgroup-ready");
    let sync_cgroup_done = state_dir_abs.join("cgroup-done");
    let sync_init_pid = state_dir_abs.join("init-pid");
    let need_userns = unshare_flags & clone_flags::NEWUSER != 0;
    // Joining an existing userns (path) still cannot mknod inside the container
    // — prefer bind from host `/dev/*` like NEWUSER create (issue #1948).
    let join_userns = specs
        .iter()
        .any(|s| s.type_name == "user" && s.path.is_some());
    let in_userns = need_userns || join_userns;
    // Join-userns: mappings are already in the OCI config. Chown the state dir
    // before clone so the child can publish `init-pid` / create-error after
    // `set_id_init` (NEWUSER path chowns after writing id maps instead).
    if join_userns
        && let Some((uid, gid)) =
            get_root_in_the_userns(prepared.container.spec.linux.as_ref(), 0, 0)
    {
        chown_state_dir_to_mapped_root(&state_dir_abs, uid, gid)?;
    }
    let created_netns = unshare_flags & clone_flags::NEWNET != 0
        || specs
            .iter()
            .any(|s| s.type_name == "network" && s.path.is_none());
    let no_pivot = ctx.no_pivot;
    let no_new_keyring = ctx.no_new_keyring;
    let systemd_cgroup = ctx.systemd_cgroup && !ctx.force_no_cgroup;
    let force_no_cgroup = ctx.force_no_cgroup;
    // C `libcrun_container_create`: warn when host is not cgroup v2 unified.
    if !force_no_cgroup
        && !matches!(
            crun_cgroup::cgroup_mode().ok(),
            Some(crun_cgroup::CgroupMode::Unified)
        )
    {
        crun_utils::log_warning(
            "cgroup v1 is deprecated and will be removed in a future release.  Use cgroup v2",
        );
    }
    let detached = ctx.detach;
    let preserve_fds = ctx.preserve_fds;
    let listen_fds = ctx.listen_fds;
    // C `do_notify_socket`: host dir is `state_dir/notify`; container sees
    // `$NOTIFY_SOCKET/notify` after the bind mount of that dir.
    let notify_host_dir = ctx
        .notify_socket
        .as_ref()
        .map(|_| state_dir_abs.join("notify"));
    // C `do_notify_socket`: prefer an early `open_tree` of the host notify dir
    // so finalize can `move_mount` after OPEN_TREE_NAMESPACE `setns` (host path
    // unreachable). Soft-fail like C on EPERM/ENOSYS.
    let mut notify_tree_fd: Option<OwnedFd> = None;
    if let Some(ref dir) = notify_host_dir {
        fs::create_dir_all(dir).map_err(|e| {
            Error::Message(format!(
                "mkdir `{}`: {}",
                dir.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        // C `do_notify_socket`: chown notify dir to mapped root for NEWUSER or
        // join-userns (child is mapped root after `set_id_init` either way).
        if in_userns
            && let Some((uid, gid)) =
                get_root_in_the_userns(prepared.container.spec.linux.as_ref(), 0, 0)
        {
            use std::os::unix::fs::chown;
            chown(dir, Some(uid), Some(gid)).map_err(|e| {
                Error::Message(format!(
                    "chown `{}` to `{uid}:{gid}`: {}",
                    dir.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        }
        #[cfg(target_os = "linux")]
        {
            notify_tree_fd =
                crun_linux::get_bind_mount(None, &dir.to_string_lossy(), true, false, false, 0)
                    .ok();
        }
    }
    let notify_mount_dest = ctx.notify_socket.clone();
    let notify_env = notify_mount_dest.as_ref().map(|p| {
        let p = p.trim_end_matches('/');
        format!("{p}/notify")
    });
    let console_socket = ctx.console_socket.clone();
    let wants_tty = prepared
        .container
        .spec
        .process
        .as_ref()
        .and_then(|p| p.terminal)
        == Some(true);
    let use_console_pair = wants_tty && console_socket.is_none() && !detached;
    let console_pair = if use_console_pair {
        // C `create_socket_pair`: AF_UNIX + SOCK_SEQPACKET (+ CLOEXEC here).
        Some(
            socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .map_err(|e| {
                Error::Message(format!(
                    "socketpair: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?,
        )
    } else {
        None
    };
    // C `setup_console_socket`: open `--console-socket` in the parent before
    // clone. After pivot the host path is unreachable; the child sends the
    // pty master on this inherited FD.
    let console_client = if wants_tty {
        match console_socket {
            Some(path) => Some(
                libcrun_sys::connect_unix_stream(path.as_str()).map_err(|e| {
                    Error::Message(format!(
                        "connect socket to `{path}`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?,
            ),
            None => None,
        }
    } else {
        None
    };
    // C `prepare_and_send_mounts`: parent open_tree host binds after uid maps,
    // then SCM_RIGHTS to the child (mapped root cannot traverse mode-000 dirs).
    // Always runs (plain binds + idmapped), including with no userns and when
    // handlers set `no_open_tree_namespace` — that flag only gates
    // OPEN_TREE_NAMESPACE (wired below), not prepare.
    let mount_fd_pair = Some(
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| {
            Error::Message(format!(
                "socketpair: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?,
    );

    // Open state dir + rootfs before clone so the child can reach them via
    // dirfd after CLONE_INTO_CGROUP (nested runtimes may replace the child's
    // mount view and reset cwd to `/`, hiding path-based lookups).
    use libcrun_sys::rustix::fs::{Mode, OFlags, open, openat};
    use libcrun_sys::rustix::io::write as rwrite;
    let state_dir_fd = open(
        &state_dir_abs,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        Error::Message(format!(
            "open `{}`: {}",
            state_dir_abs.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let rootfs_fd = open(
        &rootfs_abs,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        Error::Message(format!(
            "open `{}`: {}",
            rootfs_abs.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // Precreate cgroup for CLONE_INTO_CGROUP when not using systemd (C path).
    // Inside a nested cgroup (Docker/Podman/…), skip the clone3 join: moving
    // into a sibling of the current cgroup leaves the runtime's cgroup and
    // some hosts revoke the mount view before rootfs setup. C often ends up
    // on the same path when precreate cannot supply a dirfd; enter() moves
    // the pid after the child is ready.
    let linux_for_cg = prepared.container.spec.linux.as_ref();
    let cgroups_path_opt = linux_for_cg.and_then(|l| l.cgroups_path.as_deref());
    let nested_cgroup = crun_cgroup::is_nested_cgroup();
    let (pre_path, cgroup_file, precreated_cgroup_abs) = if force_no_cgroup || systemd_cgroup {
        (None, None, None)
    } else {
        match crun_cgroup::precreate_cgroup(&prepared.id, cgroups_path_opt)
            .map_err(|e| Error::Message(e.to_string()))?
        {
            Some((path, abs, newly_created)) => {
                // C `args->precreated_path`: only remove on failure when we
                // created the leaf (leave a pre-existing cgroup alone).
                let remove_precreated = || {
                    if newly_created {
                        let _ = std::fs::remove_dir(&abs);
                    }
                };
                // C opens O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW.
                let f = if nested_cgroup {
                    None
                } else {
                    match open(
                        &abs,
                        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                        Mode::empty(),
                    ) {
                        Ok(fd) => Some(fd),
                        Err(e) => {
                            remove_precreated();
                            return Err(Error::Message(format!(
                                "open `{}`: {}",
                                abs.display(),
                                crun_utils::errno_message(e.raw_os_error())
                            )));
                        }
                    }
                };
                let to_cleanup = newly_created.then_some(abs);
                (Some(path), f, to_cleanup)
            }
            None => (None, None, None),
        }
    };
    let cgroup_fd = cgroup_file.as_ref().map(|f| f.as_raw_fd());

    // C `precreate_device`: mknod OCI devices on the host before the child
    // enters the userns (mknod inside the userns is EPERM).
    let precreated_devs = state_dir_abs.join("precreated-devs");
    if need_userns
        && let Some(linux) = prepared.container.spec.linux.as_ref()
        && let Some(devs) = linux.devices.as_deref()
    {
        precreate_oci_devices_to_dir(
            &precreated_devs,
            devs,
            linux.uid_mappings.as_deref(),
            linux.gid_mappings.as_deref(),
        )
        .map_err(|e| Error::Message(e.to_string()))?;
    }

    let (mount_fd_parent, mount_fd_child) = match mount_fd_pair {
        Some((p, c)) => (Some(p), Some(c)),
        None => (None, None),
    };

    // C generate + write `seccomp.bpf` in the state dir before clone so exec
    // can reload the same filter (and fail if the file is missing).
    let seccomp_cfg = prepared
        .container
        .spec
        .linux
        .as_ref()
        .and_then(|l| l.seccomp.as_ref());
    if let Some(seccomp) = seccomp_cfg {
        let fail_unknown = crate::annotations::seccomp_fail_unknown_syscall(
            prepared.container.spec.annotations.as_ref(),
        );
        let bpf = crun_seccomp::export_seccomp_bpf(seccomp, fail_unknown)
            .map_err(|e| Error::Message(e.to_string()))?;
        // C `safe_write (…, "seccomp.bpf", …)` → `write to `seccomp.bpf``.
        crun_utils::write_file(state_dir_abs.join("seccomp.bpf"), &bpf).map_err(|e| {
            Error::Message(format!(
                "write to `seccomp.bpf`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }

    // C `get_seccomp_receiver_fd` / `setup_seccomp` notify wiring.
    let (seccomp_receiver, own_seccomp_receiver, plugins_for_wait) = open_seccomp_notify_fds(
        prepared.container.spec.annotations.as_ref(),
        seccomp_cfg.and_then(|s| s.listener_path.as_deref()),
    )?;

    // C `initialize_security`: detect the LSMs on the host, before the child
    // mounts the rootfs and pivots (the clone inherits the result).
    crun_linux::initialize_security(prepared.container.spec.process.as_ref())
        .map_err(|e| Error::Message(e.to_string()))?;

    // C `setup_container_keyring` before block_signals/clone — init inherits
    // the session keyring (exec already creates it in the parent).
    if !no_new_keyring {
        let label = prepared
            .container
            .spec
            .process
            .as_ref()
            .and_then(|p| p.selinux_label.as_deref());
        crun_linux::create_keyring(Some(prepared.id.as_str()), label)
            .map_err(|e| Error::Message(e.to_string()))?;
    }
    // C `libcrun_set_rlimits` before clone/userns so the child inherits limits
    // that cannot be raised after entering a user namespace.
    if let Some(rl) = prepared
        .container
        .spec
        .process
        .as_ref()
        .and_then(|p| p.rlimits.as_ref())
    {
        crun_linux::set_rlimits(rl).map_err(|e| Error::Message(e.to_string()))?;
    }
    // C `libcrun_set_oom` on the parent before clone so the child inherits
    // `oomScoreAdj` under host privileges (negative scores need CAP_SYS_RESOURCE).
    if let Some(score) = prepared
        .container
        .spec
        .process
        .as_ref()
        .and_then(|p| p.oom_score_adj)
    {
        crun_linux::set_oom_score_adj(score).map_err(|e| Error::Message(e.to_string()))?;
    }

    // C `block_signals` before clone/fork so the child inherits a blocked mask
    // until the init entrypoint unblocks.
    libcrun_sys::block_all_signals().map_err(|e| {
        Error::Message(format!(
            "sigprocmask: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    // C `umask(0)` then `libcrun_set_mempolicy` before clone (child inherits;
    // device/mkdir modes use the full mode bits during setup).
    libcrun_sys::rustix::process::umask(libcrun_sys::rustix::fs::Mode::empty());
    crun_linux::set_mempolicy(
        prepared
            .container
            .spec
            .linux
            .as_ref()
            .and_then(|l| l.memory_policy.as_ref()),
    )
    .map_err(|e| Error::Message(e.to_string()))?;

    // create_linux phase 2/4 — the clone: split into the runtime (parent) and
    // the container init (child). Everything after this point runs in exactly
    // one of the two `match` arms below.
    let (fork_result, joined_cgroup) =
        // C `libcrun_run_linux_container`: clone3 / clone failures report as `clone`.
        clone3_or_fork(cgroup_fd).map_err(|e| {
            Error::Message(format!(
                "clone: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    drop(cgroup_file);

    match fork_result {
        ForkResult::Parent(child) => {
            // create_linux phase 3/4 — parent (runtime process): drive the
            // userns/cgroup sync handshake with the child over the marker files,
            // apply cgroup resources, record state, and wait for (or detach
            // from) the container init.
            //
            // Keep signals blocked; `wait_container_exit*` drains via signalfd
            // (C `wait_for_process`).
            drop(state_dir_fd);
            drop(rootfs_fd);
            drop(mount_fd_child);
            drop(seccomp_receiver);
            // Child inherited a duplicate; parent no longer needs the client.
            drop(console_client);
            let intermediate_pid = child.as_raw_nonzero().get() as i64;
            // Pidfd names this exact child for failure cleanup, even after it
            // has been reaped and its pid reused. Open it while the child is
            // still unreaped, so the pid cannot refer to anything else.
            let intermediate_pidfd = match libcrun_sys::pidfd_open(intermediate_pid as i32, 0) {
                Ok(fd) => fd,
                Err(e) => {
                    let _ = libcrun_sys::rustix::process::kill_process(
                        child,
                        libcrun_sys::rustix::process::Signal::KILL,
                    );
                    let _ = libcrun_sys::waitpid_ignore_stopped(
                        Some(child),
                        libcrun_sys::rustix::process::WaitOptions::empty(),
                    );
                    return Err(Error::Message(format!(
                        "pidfd_open: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            };
            // C `libcrun_save_external_descriptors` immediately after clone —
            // std streams have not been remapped yet (CRIU / status JSON).
            let external_descriptors = crun_linux::save_external_descriptors().ok();
            // C sync-socket `own_pid`: host view of the container process for
            // seccomp notify JSON (not the in-pidns getpid()). Seed with the
            // clone pid; rewrite when the real init is known.
            let own_pid_path = state_dir_abs.join("own-pid");
            let own_pid_ack_path = state_dir_abs.join("own-pid-ack");
            write_sync_marker(&own_pid_path, format!("{intermediate_pid}"))?;
            // On any failure after fork, kill the container init so it cannot
            // keep the caller's stdout pipe open (hangs `run` / test harnesses
            // after a failed prestart hook). The init is tracked by pidfd, set
            // once its pid is known — `sync_init_pid` is unlinked before hooks run.
            let init_pidfd = std::cell::RefCell::new(None::<std::os::fd::OwnedFd>);
            // Captured for C `cleanup_watch` OOM detection after a failed create.
            let cgroup_path_slot = std::cell::Cell::new(pre_path.clone().unwrap_or_default());
            // Pty master for `flush_fd_to_err` on create failure (C cleanup_watch).
            let terminal_slot = std::cell::RefCell::new(None::<OwnedFd>);
            let parent_result = (|| -> Result<CreateResult> {
                let parent_console = console_pair.map(|(a, b)| {
                    drop(b);
                    a
                });
                if need_userns {
                    wait_for_file(&sync_userns, child, 30, &state_dir_abs)?;
                    let linux = prepared.container.spec.linux.as_ref();
                    let uids = linux.and_then(|l| l.uid_mappings.as_deref()).unwrap_or(&[]);
                    let gids = linux.and_then(|l| l.gid_mappings.as_deref()).unwrap_or(&[]);
                    let process_user = prepared
                        .container
                        .spec
                        .process
                        .as_ref()
                        .and_then(|p| p.user.as_ref());
                    let container_uid = process_user.and_then(|u| u.uid).unwrap_or(0);
                    let container_gid = process_user.and_then(|u| u.gid).unwrap_or(0);
                    write_id_mappings_with_ids(
                        intermediate_pid as i32,
                        uids,
                        gids,
                        Some(prepared.container.host_uid),
                        Some(prepared.container.host_gid),
                        container_uid,
                        container_gid,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    // After set_id_init the child is mapped root (host uid from the
                    // containerID 0 entry). Own the state dir so sync files remain writable.
                    let default_uids = if uids.is_empty() {
                        format_default_id_mapping(
                            container_uid,
                            prepared.container.host_uid,
                            prepared.container.host_uid,
                            true,
                        )
                    } else {
                        None
                    };
                    let default_gids = if gids.is_empty() {
                        format_default_id_mapping(
                            container_gid,
                            prepared.container.host_uid,
                            prepared.container.host_gid,
                            false,
                        )
                    } else {
                        None
                    };
                    let effective_uids = if uids.is_empty() {
                        default_uids.as_deref().unwrap_or(&[])
                    } else {
                        uids
                    };
                    let effective_gids = if gids.is_empty() {
                        default_gids.as_deref().unwrap_or(&[])
                    } else {
                        gids
                    };
                    let host_uid = effective_uids
                        .iter()
                        .find(|m| m.container_id.unwrap_or(u32::MAX) == 0)
                        .and_then(|m| m.host_id)
                        .or(Some(prepared.container.host_uid));
                    let host_gid = effective_gids
                        .iter()
                        .find(|m| m.container_id.unwrap_or(u32::MAX) == 0)
                        .and_then(|m| m.host_id)
                        .or(Some(prepared.container.host_gid))
                        .or(host_uid);
                    if let (Some(u), Some(g)) = (host_uid, host_gid) {
                        chown_state_dir_to_mapped_root(&state_dir_abs, u, g)?;
                    }
                    fs::write(&sync_maps, b"ok")?;
                    let _ = fs::remove_file(&sync_userns);
                }

                // C `delayed_pidns_fork` vs early `must_fork`: child publishes
                // either `delayed-pidns-fork` (before mounts) or `init-pid`
                // (early fork). Without userns there is no maps wait, so poll
                // both — racing a one-shot `.exists()` missed the marker and
                // deadlocked (parent waited init-pid, child waited mount SCM).
                let sync_delayed_pidns = state_dir_abs.join("delayed-pidns-fork");
                let mut early_init_pid: Option<i64> = None;
                // After early pidns `fork`, the intermediate writes `init-pid`
                // then `_exit`. Parent `waitpid` can observe the exit before a
                // single `exists()` sees the marker (file stand-in for C's
                // ordered sync-socket pid write) — grace-poll before failing.
                let poll_pidns_marker = |grace_ms: u64| -> Option<bool> {
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(grace_ms);
                    loop {
                        if sync_delayed_pidns.exists() {
                            return Some(true);
                        }
                        if sync_init_pid.exists() {
                            return Some(false);
                        }
                        if std::time::Instant::now() > deadline {
                            return None;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                };
                let parent_delayed_pidns = if do_pidns_fork {
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                    loop {
                        if let Some(delayed) = poll_pidns_marker(0) {
                            break delayed;
                        }
                        match libcrun_sys::waitpid_ignore_stopped(
                            Some(child),
                            libcrun_sys::rustix::process::WaitOptions::NOHANG,
                        ) {
                            Ok(Some(_)) => {
                                // Intermediate `_exit` can race the init-pid
                                // rename; allow longer than a single sched slice.
                                if let Some(delayed) = poll_pidns_marker(500) {
                                    break delayed;
                                }
                                return Err(create_init_failed(&state_dir_abs));
                            }
                            Ok(None) => {}
                            Err(e) if e == libcrun_sys::rustix::io::Errno::CHILD => {
                                if let Some(delayed) = poll_pidns_marker(500) {
                                    break delayed;
                                }
                            }
                            Err(e) => {
                                return Err(Error::Message(format!(
                                    "waitpid: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                )));
                            }
                        }
                        if std::time::Instant::now() > deadline {
                            let _ = libcrun_sys::rustix::process::kill_process(
                                child,
                                libcrun_sys::rustix::process::Signal::KILL,
                            );
                            return Err(Error::Message("create timed out waiting for init".into()));
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                } else {
                    false
                };

                if do_pidns_fork && !parent_delayed_pidns {
                    let raw = read_sync_text(&sync_init_pid)?;
                    let init = raw
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| Error::Message(format!("invalid init-pid `{raw}`")))?;
                    // Reap intermediate so the grandchild is adopted (C after
                    // reading grandchild before prepare_and_send_mounts).
                    let _ = libcrun_sys::waitpid_ignore_stopped(
                        Some(child),
                        libcrun_sys::rustix::process::WaitOptions::empty(),
                    );
                    let _ = fs::remove_file(&sync_init_pid);
                    early_init_pid = Some(init);
                    *init_pidfd.borrow_mut() = pidfd_for(init);
                    write_sync_marker(&own_pid_path, format!("{init}"))?;
                }

                let mount_prepare_pid = early_init_pid.unwrap_or(intermediate_pid) as i32;
                if let Some(parent_sock) = mount_fd_parent {
                    let mounts = prepared.container.spec.mounts.as_deref().unwrap_or(&[]);
                    let prop = prepared
                        .container
                        .spec
                        .linux
                        .as_ref()
                        .and_then(|l| l.rootfs_propagation.as_deref());
                    let linux = prepared.container.spec.linux.as_ref();
                    let fds = crun_linux::prepare_userns_bind_mount_fds(
                        &rootfs_abs,
                        mounts,
                        prop,
                        linux.and_then(|l| l.uid_mappings.as_deref()),
                        linux.and_then(|l| l.gid_mappings.as_deref()),
                        // C `maybe_get_idmapped_mount` opens `/proc/<init>/ns/user`
                        // on the process that will apply mounts (grandchild when
                        // early pidns fork; intermediate when delayed).
                        Some(mount_prepare_pid),
                        in_userns,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    let how_many = fds.iter().filter(|f| f.is_some()).count() as u32;
                    // C: `write to sync socket` then `sendmsg` per fd.
                    libcrun_sys::rustix::io::write(parent_sock.as_fd(), &how_many.to_le_bytes())
                        .map_err(|e| {
                            Error::Message(format!(
                                "write to sync socket: {}",
                                crun_utils::errno_message(e.raw_os_error())
                            ))
                        })?;
                    for (i, fd) in fds.into_iter().enumerate() {
                        if let Some(fd) = fd {
                            libcrun_sys::send_fd(
                                parent_sock.as_fd(),
                                fd.as_raw_fd(),
                                &(i as u32).to_le_bytes(),
                            )
                            .map_err(|e| {
                                Error::Message(format!(
                                    "sendmsg: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            })?;
                        }
                    }
                    // C `prepare_and_send_dev_mounts` (middle round; skip when
                    // devices_len == 0, matching C receive nfds==0 no-op).
                    let linux_dev = prepared.container.spec.linux.as_ref();
                    let oci_devs = linux_dev.and_then(|l| l.devices.as_deref()).unwrap_or(&[]);
                    if !oci_devs.is_empty() {
                        let staging = state_dir_abs.join("devs");
                        let ann = prepared.container.spec.annotations.as_ref();
                        let oci = crun_linux::prepare_oci_dev_fds(
                            need_userns,
                            Some(staging.as_path()),
                            oci_devs,
                            linux_dev.and_then(|l| l.uid_mappings.as_deref()),
                            linux_dev.and_then(|l| l.gid_mappings.as_deref()),
                            linux_dev.and_then(|l| l.mount_label.as_deref()),
                            crate::annotations::mount_context_type(ann),
                        );
                        let how_many = oci.iter().filter(|f| f.is_some()).count() as u32;
                        libcrun_sys::rustix::io::write(
                            parent_sock.as_fd(),
                            &how_many.to_le_bytes(),
                        )
                        .map_err(|e| {
                            Error::Message(format!(
                                "write to sync socket: {}",
                                crun_utils::errno_message(e.raw_os_error())
                            ))
                        })?;
                        for (i, fd) in oci.into_iter().enumerate() {
                            if let Some(fd) = fd {
                                libcrun_sys::send_fd(
                                    parent_sock.as_fd(),
                                    fd.as_raw_fd(),
                                    &(i as u32).to_le_bytes(),
                                )
                                .map_err(|e| {
                                    Error::Message(format!(
                                        "sendmsg: {}",
                                        crun_utils::errno_message(e.raw_os_error())
                                    ))
                                })?;
                            }
                        }
                    }
                    // C `prepare_and_send_needed_dev_mounts`.
                    let needed = crun_linux::prepare_needed_dev_fds(need_userns);
                    let how_many = needed.iter().filter(|f| f.is_some()).count() as u32;
                    libcrun_sys::rustix::io::write(parent_sock.as_fd(), &how_many.to_le_bytes())
                        .map_err(|e| {
                            Error::Message(format!(
                                "write to sync socket: {}",
                                crun_utils::errno_message(e.raw_os_error())
                            ))
                        })?;
                    for (i, fd) in needed.into_iter().enumerate() {
                        if let Some(fd) = fd {
                            libcrun_sys::send_fd(
                                parent_sock.as_fd(),
                                fd.as_raw_fd(),
                                &(i as u32).to_le_bytes(),
                            )
                            .map_err(|e| {
                                Error::Message(format!(
                                    "sendmsg: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            })?;
                        }
                    }
                }

                let linux = prepared.container.spec.linux.as_ref();
                let resources = linux.and_then(|l| l.resources.as_ref());
                let cgroups_path = linux.and_then(|l| l.cgroups_path.as_deref());
                // Mapped root for C `chown_cgroups` (enter + finalize).
                let (root_uid, root_gid) = match get_root_in_the_userns(
                    linux,
                    prepared.container.host_uid,
                    prepared.container.host_gid,
                ) {
                    Some((uid, gid)) => (Some(uid), Some(gid)),
                    None => (None, None),
                };
                let chown_unified = |path: &str| -> Result<()> {
                    if let (Some(uid), Some(gid)) = (root_uid, root_gid)
                        && !path.is_empty()
                        && crun_cgroup::cgroup_mode().map_err(|e| Error::Message(e.to_string()))?
                            == crun_cgroup::CgroupMode::Unified
                    {
                        crun_cgroup::chown_cgroups(path, uid, gid)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    Ok(())
                };
                let rootless = prepared.container.host_uid != 0
                    || crun_linux::check_running_in_user_namespace()
                        .map_err(|e| Error::Message(e.to_string()))?;

                let enter_cgroup_for = |enter_pid: i64| -> Result<(String, String)> {
                    if force_no_cgroup {
                        return Ok((String::new(), String::new()));
                    }
                    if systemd_cgroup {
                        let subgroup = crate::annotations::systemd_subgroup(
                            prepared.container.spec.annotations.as_ref(),
                        );
                        let st = crun_cgroup::enter_systemd(
                            &prepared.id,
                            cgroups_path,
                            enter_pid as i32,
                            resources,
                            false,
                            subgroup,
                            prepared.container.spec.annotations.as_ref(),
                            Some(ctx.store().run_dir.as_path()),
                        )
                        .map_err(|e| Error::Message(e.to_string()))?;
                        chown_unified(&st.path)?;
                        return Ok((st.path, st.scope));
                    }
                    let path = if let Some(ref p) = pre_path {
                        if joined_cgroup && !do_pidns_fork {
                            if let Some(res) = resources {
                                crun_cgroup::update_cgroup_resources(p, res)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            }
                            p.clone()
                        } else {
                            crun_cgroup::enter_cgroup_optional_ex(
                                &prepared.id,
                                cgroups_path,
                                enter_pid as i32,
                                resources,
                                false,
                                rootless,
                            )
                            .map_err(|e| Error::Message(e.to_string()))?
                        }
                    } else {
                        crun_cgroup::enter_cgroup_optional_ex(
                            &prepared.id,
                            cgroups_path,
                            enter_pid as i32,
                            resources,
                            joined_cgroup && !do_pidns_fork,
                            rootless,
                        )
                        .map_err(|e| Error::Message(e.to_string()))?
                    };
                    if path.is_empty() {
                        let new_pidns =
                            linux
                                .and_then(|l| l.namespaces.as_deref())
                                .is_some_and(|nss| {
                                    nss.iter().any(|n| {
                                        n.r#type.as_deref() == Some("pid") && n.path.is_none()
                                    })
                                });
                        if !new_pidns {
                            eprintln!(
                                "creating a rootless container with no cgroup and no private PID namespace.  \
                                 Such configuration is strongly discouraged, as it is impossible to properly \
                                 kill all the container processes"
                            );
                        }
                    }
                    chown_unified(&path)?;
                    Ok((path, String::new()))
                };

                let apply_post_cgroup = |enter_pid: i64, cgroup_path: &mut String| -> Result<()> {
                    crun_linux::apply_intelrdt(
                        &prepared.id,
                        linux.and_then(|l| l.intel_rdt.as_ref()),
                        enter_pid as i32,
                        crun_linux::IntelRdtActions::CREATE_UPDATE_MOVE,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    if let Some(devices) = linux.and_then(|l| l.net_devices.as_ref()) {
                        crun_linux::move_network_devices(devices, enter_pid as i32)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    if let Some(delegated) = crun_cgroup::apply_delegate_cgroup(
                        enter_pid as i32,
                        cgroup_path,
                        crate::annotations::delegate_cgroup(
                            prepared.container.spec.annotations.as_ref(),
                        ),
                    )
                    .map_err(|e| Error::Message(e.to_string()))?
                    {
                        *cgroup_path = delegated;
                        chown_unified(cgroup_path)?;
                    }
                    Ok(())
                };

                let sync_mounts_ready = state_dir_abs.join("mounts-ready");
                let sync_prestart_done = state_dir_abs.join("prestart-done");

                // C delayed path: cgroup/intelrdt/net + prestart on the
                // intermediate after mounts, then delayed fork + set_scheduler
                // on the real init. Non-delayed keeps enter-after-cgroup-ready.
                let (pid, cgroup_path, scope, hooks_already_run) = if parent_delayed_pidns {
                    wait_for_file(&sync_mounts_ready, child, 60, &state_dir_abs)?;
                    let (mut cgroup_path, scope) = enter_cgroup_for(intermediate_pid)?;
                    apply_post_cgroup(intermediate_pid, &mut cgroup_path)?;
                    cgroup_path_slot.set(cgroup_path.clone());
                    write_sync_marker(&sync_cgroup_done, b"ok")?;

                    let hook_stdin = crate::hooks::hook_state_json(
                        &prepared.container.spec,
                        &prepared.id,
                        intermediate_pid,
                        &prepared.bundle.to_string_lossy(),
                        "created",
                    );
                    crate::hooks::run_named_hooks(
                        prepared.container.spec.hooks.as_ref(),
                        "prestart",
                        false,
                        Some(prepared.bundle.as_path()),
                        &hook_stdin,
                        prepared.container.spec.annotations.as_ref(),
                    )?;
                    crate::hooks::run_named_hooks(
                        prepared.container.spec.hooks.as_ref(),
                        "createRuntime",
                        false,
                        Some(prepared.bundle.as_path()),
                        &hook_stdin,
                        prepared.container.spec.annotations.as_ref(),
                    )?;
                    write_sync_marker(&sync_prestart_done, b"ok")?;

                    wait_for_file_opts(&sync_init_pid, child, 60, true, &state_dir_abs)?;
                    let raw = read_sync_text(&sync_init_pid)?;
                    let init = raw
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| Error::Message(format!("invalid init-pid `{raw}`")))?;
                    let _ = libcrun_sys::waitpid_ignore_stopped(
                        Some(child),
                        libcrun_sys::rustix::process::WaitOptions::empty(),
                    );
                    write_sync_marker(&own_pid_path, format!("{init}"))?;
                    write_sync_marker(&own_pid_ack_path, b"ok")?;
                    let _ = crun_linux::handle_pidfd_receiver(
                        init as i32,
                        prepared.container.spec.annotations.as_ref(),
                    );
                    let _ = fs::remove_file(&sync_init_pid);
                    let _ = fs::remove_file(state_dir_abs.join("delayed-pidns-fork"));
                    let _ = fs::remove_file(&sync_mounts_ready);
                    let _ = fs::remove_file(&sync_prestart_done);
                    *init_pidfd.borrow_mut() = pidfd_for(init);

                    // C: set_scheduler only after the delayed init exists.
                    let init_pid = libcrun_sys::rustix::process::Pid::from_raw(init as i32)
                        .ok_or_else(|| Error::Message("invalid init pid".into()))?;
                    if let Some(ref process) = prepared.container.spec.process {
                        crun_linux::set_scheduler(init as i32, process)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        crun_linux::reset_cpu_affinity(Some(init_pid))
                            .map_err(|e| Error::Message(e.to_string()))?;
                        crun_linux::set_io_priority(init as i32, process)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    (init, cgroup_path, scope, true)
                } else {
                    let pid = if let Some(init) = early_init_pid {
                        let init_pid = libcrun_sys::rustix::process::Pid::from_raw(init as i32)
                            .ok_or_else(|| Error::Message("invalid init pid".into()))?;
                        wait_for_file(&sync_cgroup_ready, init_pid, 60, &state_dir_abs)?;
                        init
                    } else if do_pidns_fork {
                        // Non-delayed late fork (should be rare with b51 early fork).
                        wait_for_file_opts(&sync_init_pid, child, 60, true, &state_dir_abs)?;
                        let raw = read_sync_text(&sync_init_pid)?;
                        let init = raw
                            .trim()
                            .parse::<i64>()
                            .map_err(|_| Error::Message(format!("invalid init-pid `{raw}`")))?;
                        let init_pid = libcrun_sys::rustix::process::Pid::from_raw(init as i32)
                            .ok_or_else(|| Error::Message("invalid init pid".into()))?;
                        let _ = libcrun_sys::waitpid_ignore_stopped(
                            Some(child),
                            libcrun_sys::rustix::process::WaitOptions::empty(),
                        );
                        write_sync_marker(&own_pid_path, format!("{init}"))?;
                        wait_for_file(&sync_cgroup_ready, init_pid, 60, &state_dir_abs)?;
                        let _ = fs::remove_file(&sync_init_pid);
                        *init_pidfd.borrow_mut() = pidfd_for(init);
                        init
                    } else {
                        wait_for_file(&sync_cgroup_ready, child, 60, &state_dir_abs)?;
                        intermediate_pid
                    };

                    let (mut cgroup_path, scope) = enter_cgroup_for(pid)?;
                    let _ = fs::remove_file(&sync_cgroup_ready);
                    // The child may proceed only once intelRDT, net devices and
                    // delegated cgroups are in place, so the marker comes last.
                    apply_post_cgroup(pid, &mut cgroup_path)?;
                    let sync_wait_pid = libcrun_sys::rustix::process::Pid::from_raw(pid as i32)
                        .ok_or_else(|| Error::Message("invalid wait pid".into()))?;
                    if let Some(ref process) = prepared.container.spec.process {
                        crun_linux::set_scheduler(pid as i32, process)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        crun_linux::reset_cpu_affinity(Some(sync_wait_pid))
                            .map_err(|e| Error::Message(e.to_string()))?;
                        crun_linux::set_io_priority(pid as i32, process)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    write_sync_marker(&sync_cgroup_done, b"ok")?;
                    cgroup_path_slot.set(cgroup_path.clone());
                    (pid, cgroup_path, scope, false)
                };

                let wait_pid = pid;
                let sync_wait_pid = libcrun_sys::rustix::process::Pid::from_raw(pid as i32)
                    .ok_or_else(|| Error::Message("invalid wait pid".into()))?;

                let terminal_master = if let Some(ref sock) = parent_console {
                    Some(libcrun_sys::recv_fd(sock.as_fd()).map_err(|e| {
                        Error::Message(format!(
                            "recvmsg: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?)
                } else {
                    None
                };
                if let Some(ref master) = terminal_master {
                    *terminal_slot.borrow_mut() = master.try_clone().ok();
                }

                wait_for_file(&sync_ok, sync_wait_pid, 60, &state_dir_abs)?;
                let _ = fs::remove_file(&own_pid_ack_path);

                if !hooks_already_run {
                    let hook_stdin = crate::hooks::hook_state_json(
                        &prepared.container.spec,
                        &prepared.id,
                        pid,
                        &prepared.bundle.to_string_lossy(),
                        "created",
                    );
                    crate::hooks::run_named_hooks(
                        prepared.container.spec.hooks.as_ref(),
                        "prestart",
                        false,
                        Some(prepared.bundle.as_path()),
                        &hook_stdin,
                        prepared.container.spec.annotations.as_ref(),
                    )?;
                    crate::hooks::run_named_hooks(
                        prepared.container.spec.hooks.as_ref(),
                        "createRuntime",
                        false,
                        Some(prepared.bundle.as_path()),
                        &hook_stdin,
                        prepared.container.spec.annotations.as_ref(),
                    )?;
                }

                let starttime = read_pid_stat(pid)
                    .map(|s| {
                        if s.starttime == 0 {
                            u64::MAX
                        } else {
                            s.starttime
                        }
                    })
                    .unwrap_or(u64::MAX);
                // Without CLONE_NEWNS the child bind-mounted rootfs in the host
                // mntns; record the mount id so delete can detach it safely.
                // C records this after mount sync / before cgroup finalize;
                // mounts are already done by `cgroup-ready` here.
                let rootfs_mount_id = if unshare_flags & clone_flags::NEWNS == 0 {
                    crun_linux::mount_id_of(&rootfs_abs)
                } else {
                    0
                };
                let status = StatusFile {
                    pid,
                    process_start_time: starttime,
                    cgroup_path,
                    scope,
                    rootfs: rootfs_rel.to_string_lossy().into_owned(),
                    systemd_cgroup,
                    bundle: prepared.bundle.to_string_lossy().into_owned(),
                    created: humantime_now(),
                    owner: Some(crun_utils::get_user_name(
                        libcrun_sys::rustix::process::geteuid().as_raw(),
                    )),
                    detached,
                    no_new_keyring,
                    external_descriptors,
                    rootfs_mount_id,
                };
                ctx.store().write_status(&prepared.id, &status)?;
                ctx.write_pid_file(pid)?;
                // Non-delayed path: pidfd after create status (C sends once the
                // init pid is known). Delayed path already sent after init-pid.
                if !parent_delayed_pidns {
                    let _ = crun_linux::handle_pidfd_receiver(
                        pid as i32,
                        prepared.container.spec.annotations.as_ref(),
                    );
                }
                let _ = fs::remove_file(&sync_ok);
                let _ = fs::remove_file(&sync_maps);

                // C: receive NEW_LISTENER fd over the plugin socketpair.
                let seccomp_notify = if let Some(own) = own_seccomp_receiver {
                    match libcrun_sys::recv_fd(own.as_fd()) {
                        Ok(fd) => Some(fd),
                        Err(e) => {
                            return Err(Error::Message(format!(
                                "recvmsg: {}",
                                crun_utils::errno_message(e.raw_os_error())
                            )));
                        }
                    }
                } else {
                    None
                };
                Ok(CreateResult {
                    state_dir: state_dir_abs.clone(),
                    wait_pid,
                    terminal_master,
                    seccomp_notify,
                    seccomp_notify_plugins: plugins_for_wait,
                })
            })();
            match parent_result {
                Ok(ok) => Ok(ok),
                Err(e) => {
                    // C `cleanup_watch`: detect OOM before killing init.
                    let resources = prepared
                        .container
                        .spec
                        .linux
                        .as_ref()
                        .and_then(|l| l.resources.as_ref());
                    let cgroup_hint = cgroup_path_slot.into_inner();
                    let oom_msg = crun_cgroup::oom_cleanup_message(&cgroup_hint, resources);
                    // Signal and reap through pidfds only. A pid that was already
                    // reaped may have been reused, so a raw-pid kill could hit an
                    // unrelated process; after a reap the pidfd gives ESRCH/ECHILD.
                    let sigkill = libcrun_sys::rustix::process::Signal::KILL.as_raw();
                    for pidfd in init_pidfd
                        .into_inner()
                        .into_iter()
                        .chain(std::iter::once(intermediate_pidfd))
                    {
                        let _ = libcrun_sys::pidfd_send_signal(&pidfd, sigkill);
                        let _ = libcrun_sys::pidfd_wait_exit(&pidfd);
                    }
                    if let Some(master) = terminal_slot.into_inner() {
                        crun_linux::flush_fd_to_err(&master);
                    }
                    // C: remove a cgroup we created in precreate when create fails
                    // before status exists (leave a pre-existing cgroup alone).
                    if let Some(ref abs) = precreated_cgroup_abs {
                        let _ = fs::remove_dir(abs);
                    }
                    if let Some(hint) = oom_msg {
                        Err(Error::Message(format!("{hint}: {e}")))
                    } else {
                        Err(e)
                    }
                }
            }
        }
        ForkResult::Child => {
            // create_linux phase 4/4 — child (container init): join/unshare the
            // remaining namespaces, apply mounts, devices and masked paths,
            // pivot into the rootfs, and finally exec the entrypoint. The inner
            // `child_result` closure may fork once more for the pidns
            // intermediate before exec.
            let child_console = console_pair.map(|(a, b)| {
                drop(a);
                b
            });
            // Dup for create-error after the main closure forgets `state_dir_fd`.
            // Never dropped: `close_range` before exec may already have closed
            // it, and the child exits right after reporting the error.
            let state_dir_fd_err = state_dir_fd
                .try_clone()
                .ok()
                .map(std::mem::ManuallyDrop::new);
            let state_dir_abs_err = state_dir_abs.clone();
            let child_result = (|| -> Result<()> {
                // C entrypoint `unblock_signals` once the init process is running.
                libcrun_sys::unblock_all_signals().map_err(|e| {
                    Error::Message(format!(
                        "sigprocmask: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                // C `set_init_non_dumpable` before joining any namespace.
                crun_linux::set_init_non_dumpable().map_err(|e| Error::Message(e.to_string()))?;
                drop(mount_fd_parent);
                // Prefer a stable absolute path for bind/propagation. Using
                // `.` after fchdir makes `mount(MS_PRIVATE)` return EINVAL on
                // some kernels (cwd still names the pre-mount dentry). When
                // CLONE_INTO_CGROUP hides the host path, address the O_PATH
                // inode via `/proc/self/fd/N` instead.
                let mut rootfs_path = if rootfs_abs.exists() {
                    rootfs_abs.clone()
                } else if rootfs_rel.exists() {
                    std::env::current_dir()
                        .map(|cwd| cwd.join(&rootfs_rel))
                        .unwrap_or_else(|_| rootfs_rel.clone())
                } else {
                    libcrun_sys::rustix::process::fchdir(&rootfs_fd).map_err(|e| {
                        Error::Message(format!(
                            "fchdir: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?;
                    use std::os::fd::AsRawFd;
                    PathBuf::from(format!("/proc/self/fd/{}", rootfs_fd.as_raw_fd()))
                };
                let _rootfs_fd = rootfs_fd;
                // state_dir_fd was opened in the parent and inherited across
                // clone — keep using it so sync files and exec.fifo stay
                // reachable after pivot_root (and after CLONE_INTO_CGROUP).
                // Do not open exec.fifo for blocking read yet — O_RDONLY on a
                // fifo waits for a writer, which would deadlock before we can
                // publish create-sync. Open after signaling ready.
                let write_state = |name: &str, data: &[u8]| -> Result<()> {
                    // Prefer dirfd (post-pivot safe). Fall back to the absolute
                    // state path while the host mount ns is still visible —
                    // some join-pidns paths leave the inherited dirfd unusable
                    // for create/openat while path writes still work.
                    //
                    // Publish via a temp name + rename: the host parent polls
                    // for `name` and must never see it created but empty.
                    let tmp_name = format!(".{name}.tmp");
                    match openat(
                        &state_dir_fd,
                        tmp_name.as_str(),
                        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o644),
                    ) {
                        Ok(fd) => {
                            rwrite(&fd, data).map_err(|e| {
                                Error::Message(format!(
                                    "write to `{name}`: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            })?;
                            drop(fd);
                            libcrun_sys::rustix::fs::renameat(
                                &state_dir_fd,
                                tmp_name.as_str(),
                                &state_dir_fd,
                                name,
                            )
                            .map_err(|e| {
                                Error::Message(format!(
                                    "rename `{name}`: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            })?;
                            Ok(())
                        }
                        Err(_) => {
                            write_file_atomic(&state_dir_abs.join(name), data).map_err(|e| {
                                Error::Message(format!(
                                    "open `{name}`: {}",
                                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                                ))
                            })?;
                            Ok(())
                        }
                    }
                };

                // C opens hooks stdout/stderr in the parent before fork. Open
                // here before pivot/chroot so host annotation paths stay
                // reachable for createContainer and startContainer.
                let (hooks_out, hooks_err) =
                    crate::hooks::open_hooks_output(prepared.container.spec.annotations.as_ref())?;

                // Re-configure in the child (do not carry HandlerInstance across fork).
                let custom_handler = {
                    let args = prepared
                        .container
                        .spec
                        .process
                        .as_ref()
                        .and_then(|p| p.args.as_deref());
                    ctx.configure_handler(prepared.container.spec.annotations.as_ref(), args)?
                };
                let state_config_path = state_dir_abs.join("config.json");
                let notify_handler = |phase: crate::ConfigurePhase, root: &Path| -> Result<()> {
                    if let Some(ref h) = custom_handler {
                        let root_s = root.to_string_lossy();
                        let ctx = crate::ConfigureCtx {
                            rootfs: root_s.as_ref(),
                            state_config_path: Some(state_config_path.as_path()),
                        };
                        h.configure_with(phase, &ctx)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    Ok(())
                };

                // When delaying the pidns *join*, skip pid in the early setns
                // pass and apply it after pivot via a kept fd. When creating a
                // userns, pid is joined here (before NEWUSER).
                let early_specs: Vec<_> = if delay_pidns_join {
                    specs
                        .iter()
                        .filter(|s| s.type_name != "pid")
                        .cloned()
                        .collect()
                } else {
                    specs.clone()
                };
                enter_namespace_paths(&early_specs).map_err(|e| Error::Message(e.to_string()))?;

                // Keep the delayed pidns fd across pivot/chroot — `/proc/<pid>/ns/pid`
                // is not reachable once the host proc is no longer visible.
                let delayed_pidns_fd = if delay_pidns_join {
                    match pidns_path.as_ref() {
                        Some(path) => Some(fs::File::open(path).map_err(|e| {
                            Error::Message(format!(
                                "open `{path}`: {}",
                                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                            ))
                        })?),
                        None => None,
                    }
                } else {
                    None
                };

                // C `open_proc_mounts_in_pidns`: chroot into rootfs, short-lived
                // child in the joined pidns fsopens proc mounts (indexed SCM).
                // Fds merge into `preopened_mounts` and apply under rootfs before
                // pivot (C `mount_fds`). Call whenever we joined an existing
                // pidns and may delay the fork (`can_delay_pidns_fork`), not
                // only when also creating a userns.
                let mut pidns_proc_fds: Vec<(usize, std::os::fd::OwnedFd)> = Vec::new();
                let mut pidns_proc_all_opened = false;
                if pidns_path.is_some() && (need_userns || delay_pidns) && !delay_pidns_join {
                    let mounts = prepared.container.spec.mounts.as_deref().unwrap_or(&[]);
                    let linux = prepared.container.spec.linux.as_ref();
                    let opened = crun_linux::open_proc_mounts_in_pidns(
                        &rootfs_path,
                        mounts,
                        need_userns,
                        linux.and_then(|l| l.mount_label.as_deref()),
                        crate::annotations::mount_context_type(
                            prepared.container.spec.annotations.as_ref(),
                        ),
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    pidns_proc_fds = opened.fds;
                    pidns_proc_all_opened = opened.all_opened;
                }
                // Track for the delayed-fork gate (C `delayed_pidns_fork`); skip
                // early fork when proc was fully pre-opened and `should_delay_pidns`.
                // Parent discovers this via the `delayed-pidns-fork` state marker
                // (file handshake stands in for C sync-socket pid=0).
                let delayed_pidns_fork = delay_pidns && pidns_proc_all_opened;
                if delayed_pidns_fork {
                    write_state("delayed-pidns-fork", b"1")?;
                }

                // C: before NEWUSER, fsopen join-pidns proc (!delayed) and
                // join-ipcns mqueue so the mounts remain reachable after
                // set_id_init (host-root owns /proc when undumpable).
                let mut join_ns_premount_fds: Vec<(usize, OwnedFd)> = Vec::new();
                if need_userns && (pidns_path.is_some() || join_ipcns) {
                    let mounts = prepared.container.spec.mounts.as_deref().unwrap_or(&[]);
                    join_ns_premount_fds = crun_linux::premount_join_ns_fds(
                        mounts,
                        pidns_path.is_some(),
                        join_ipcns,
                        delayed_pidns_fork,
                    );
                }

                let mut flags = unshare_flags;
                // Delay cgroup ns until after mounts/pivot (C enter_cgroup_ns).
                let want_cgroupns = flags & clone_flags::NEWCGROUP != 0;
                flags &= !clone_flags::NEWCGROUP;
                // Delay mount ns until setup_mount_namespace (C): unshare NEWNS
                // alone, then make `/` private, then bind the rootfs. Combining
                // NEWNS with other flags after CLONE_INTO_CGROUP breaks path
                // lookup under nested runtimes (Docker/OrbStack).
                let want_newns = flags & clone_flags::NEWNS != 0;
                flags &= !clone_flags::NEWNS;
                // NEWPID only takes effect for children — unshare now, fork later.
                let unshared_pidns = flags & clone_flags::NEWPID != 0;
                // C child `libcrun_set_oom` before joining remaining namespaces /
                // creating userns (parent already set it before clone; re-apply
                // matches C and covers join-userns paths).
                if let Some(score) = prepared
                    .container
                    .spec
                    .process
                    .as_ref()
                    .and_then(|p| p.oom_score_adj)
                {
                    crun_linux::set_oom_score_adj(score)
                        .map_err(|e| Error::Message(e.to_string()))?;
                }
                // C: open `timens_offsets` before userns credentials — dumpable
                // drop makes a later open fail (host-root owns /proc/self).
                let timens_offsets_fd = if prepared
                    .container
                    .spec
                    .linux
                    .as_ref()
                    .and_then(|l| l.time_offsets.as_ref())
                    .is_some()
                {
                    Some(
                        crun_linux::open_timens_offsets()
                            .map_err(|e| Error::Message(e.to_string()))?,
                    )
                } else {
                    None
                };

                // C caches the shared empty dir before OPEN_TREE setns; open_tree
                // of the host `<run_dir>/.empty-directory` also fails after
                // NEWUSER (EPERM). Prewarm while still in the initial userns so
                // the fd survives unshare (silent bind_failed on failure — b134).
                let mut mask_state = MaskDirState::default();
                mask_state.set_mount_label(
                    prepared
                        .container
                        .spec
                        .linux
                        .as_ref()
                        .and_then(|l| l.mount_label.as_deref()),
                    crate::annotations::mount_context_type(
                        prepared.container.spec.annotations.as_ref(),
                    ),
                );
                if let Ok(empty) = ctx.store().ensure_shared_empty_directory() {
                    let _ = mask_state.prewarm_shared_empty_dir(&empty);
                }

                notify_handler(crate::ConfigurePhase::BeforeUserns, &rootfs_path)?;
                if need_userns {
                    unshare_namespaces(clone_flags::NEWUSER)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    // Through the pre-opened state dirfd: after unshare(NEWUSER) the
                    // caps in the new userns do not cover files owned by unmapped
                    // ids, so a path walk through e.g. a 0750 home directory fails.
                    write_state("userns-wait", b"ok")?;
                    // Wait for parent to write id maps.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    while libcrun_sys::rustix::fs::statat(
                        &state_dir_fd,
                        "userns-done",
                        libcrun_sys::rustix::fs::AtFlags::empty(),
                    )
                    .is_err()
                    {
                        if std::time::Instant::now() > deadline {
                            return Err(Error::Message(
                                "timed out waiting for uid/gid maps".into(),
                            ));
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    flags &= !clone_flags::NEWUSER;
                }
                // C `set_id_init`: become container root before mkdir/mount on a
                // rootfs owned by the mapped host uid (else EOVERFLOW).
                if in_userns {
                    crun_linux::set_id_init(
                        prepared.container.spec.linux.as_ref(),
                        prepared.container.spec.process.as_ref(),
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    // C: setresuid resets dumpable to fs.suid_dumpable — set again.
                    crun_linux::set_init_non_dumpable()
                        .map_err(|e| Error::Message(e.to_string()))?;
                }
                // Unshare remaining namespaces before early pidns fork / receive
                // mounts (C: unshare then `must_fork` then `receive_mounts`).
                if flags != 0 {
                    unshare_namespaces(flags).map_err(|e| Error::Message(e.to_string()))?;
                }
                debug_assert!(
                    unshared_pidns || !do_pidns_fork || delay_pidns || pidns_path.is_some()
                );

                if let Some(fd) = timens_offsets_fd
                    && let Some(ref linux) = prepared.container.spec.linux
                    && let Some(ref offsets) = linux.time_offsets
                {
                    crun_linux::write_time_offsets(fd, offsets)
                        .map_err(|e| Error::Message(e.to_string()))?;
                }

                // Early pidns fork (C `must_fork`) BEFORE `receive_mounts` so the
                // parent can prepare idmapped binds against `/proc/<grandchild>/ns/user`.
                // Delayed path skips here — late fork after pivot.
                let mut did_early_pidns_fork = false;
                let want_early_pidns_fork =
                    do_pidns_fork && !delay_pidns_join && !delayed_pidns_fork;
                if want_early_pidns_fork {
                    match fork().map_err(|e| {
                        Error::Message(format!(
                            "fork: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })? {
                        ForkResult::Parent(init) => {
                            let init_i = i64::from(init.as_raw_nonzero().get());
                            let pid_bytes = format!("{init_i}").into_bytes();
                            // Host parent polls `state_dir_abs/init-pid`. Prefer
                            // dirfd (works after NEWNS); fall back to the absolute
                            // path. Must not `_exit(0)` without a durable publish —
                            // otherwise the parent aborts create, drops the mount
                            // SCM socket, and the grandchild reports
                            // `recv mount fd count: unexpected EOF` (podman
                            // `--userns=auto`).
                            let published = write_state("init-pid", &pid_bytes)
                                .or_else(|_| {
                                    write_file_atomic(&state_dir_abs.join("init-pid"), &pid_bytes)
                                })
                                .is_ok();
                            let _ = libcrun_sys::rustix::fs::fsync(&state_dir_fd);
                            if !published {
                                let _ = write_state(
                                    "create-error",
                                    b"failed to publish init-pid after early pidns fork",
                                );
                                libcrun_sys::exit_immediately(1);
                            }
                            // C `_safe_exit` — must not run atexit/Drop after fork.
                            libcrun_sys::exit_immediately(0);
                        }
                        ForkResult::Child => {
                            did_early_pidns_fork = true;
                        }
                    }
                }

                // Receive parent-prepared bind mount fds (C `receive_mounts`).
                // Runs in the grandchild after early pidns fork (or the only
                // child when delayed / no pidns fork). Then OCI devices map
                // (C `get_devices_fd_map`, skip when devices_len==0) and
                // needed_devs (C `get_needed_devs_fd_map`).
                let mut preopened_mounts: Vec<Option<OwnedFd>> = Vec::new();
                let n_oci_devs = prepared
                    .container
                    .spec
                    .linux
                    .as_ref()
                    .and_then(|l| l.devices.as_ref())
                    .map(|d| d.len())
                    .unwrap_or(0);
                let mut oci_dev_fds: Vec<Option<OwnedFd>> = {
                    let mut v = Vec::with_capacity(n_oci_devs);
                    v.resize_with(n_oci_devs, || None);
                    v
                };
                let mut needed_dev_fds: Vec<Option<OwnedFd>> = {
                    let mut v = Vec::with_capacity(crun_linux::NEEDED_DEVS_LEN);
                    v.resize_with(crun_linux::NEEDED_DEVS_LEN, || None);
                    v
                };
                if let Some(child_sock) = mount_fd_child {
                    use libcrun_sys::rustix::io::read as rread;
                    let recv_indexed =
                        |sock: &OwnedFd, into: &mut [Option<OwnedFd>], what: &str| -> Result<()> {
                            let mut count_buf = [0u8; 4];
                            let mut got = 0usize;
                            while got < 4 {
                                let n =
                                    rread(sock.as_fd(), &mut count_buf[got..]).map_err(|e| {
                                        Error::Message(format!(
                                            "read from sync socket: {}",
                                            crun_utils::errno_message(e.raw_os_error())
                                        ))
                                    })?;
                                if n == 0 {
                                    return Err(Error::Message(format!(
                                        "recv {what} fd count: unexpected EOF"
                                    )));
                                }
                                got += n;
                            }
                            let how_many = u32::from_le_bytes(count_buf) as usize;
                            for _ in 0..how_many {
                                let mut idx_buf = [0u8; 4];
                                let (fd, nbytes) =
                                    libcrun_sys::recv_fd_payload(sock.as_fd(), &mut idx_buf)
                                        .map_err(|e| {
                                            Error::Message(format!(
                                                "recvmsg: {}",
                                                crun_utils::errno_message(e.raw_os_error())
                                            ))
                                        })?;
                                if nbytes < 4 {
                                    return Err(Error::Message(format!(
                                        "recv {what} fd: short index payload"
                                    )));
                                }
                                let idx = u32::from_le_bytes(idx_buf) as usize;
                                let fd = fd.ok_or_else(|| {
                                    Error::Message(format!("recv {what} fd: missing SCM_RIGHTS"))
                                })?;
                                if idx < into.len() {
                                    into[idx] = Some(fd);
                                }
                            }
                            Ok(())
                        };
                    let n_mounts = prepared
                        .container
                        .spec
                        .mounts
                        .as_ref()
                        .map(|m| m.len())
                        .unwrap_or(0);
                    preopened_mounts.resize_with(n_mounts, || None);
                    recv_indexed(&child_sock, &mut preopened_mounts, "mount")?;
                    if n_oci_devs > 0 {
                        recv_indexed(&child_sock, &mut oci_dev_fds, "oci-dev")?;
                    }
                    recv_indexed(&child_sock, &mut needed_dev_fds, "needed-dev")?;
                }

                crun_linux::configure_network(created_netns)
                    .map_err(|e| Error::Message(e.to_string()))?;

                // C `libcrun_set_sysctl` runs in `container_init_setup` before
                // mounts/pivot so `/proc/sys` is still the live (writable) proc;
                // maskedPaths later bind-mounts `/proc/sys` read-only.
                if let Some(ref linux) = prepared.container.spec.linux
                    && let Some(ref sysctl) = linux.sysctl
                {
                    let namespaces_for_sysctl = specs.iter().fold(0_u64, |acc, s| acc | s.flags);
                    crun_linux::set_sysctl(
                        sysctl,
                        namespaces_for_sysctl,
                        prepared.container.spec.hostname.as_deref(),
                        prepared.container.spec.domainname.as_deref(),
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                }

                let has_oci_mounts = prepared
                    .container
                    .spec
                    .mounts
                    .as_ref()
                    .is_some_and(|m| !m.is_empty());
                // C still prepares the rootfs when there is no mount namespace
                // (`host_mntns`): bind rootfs in the host mntns, apply mounts,
                // chroot, then unmount on delete via `rootfs_mount_id`.
                // C `joined_mount_ns`: mount ns via path (setns already done) —
                // not host_mntns and not OPEN_TREE; classic bind without unshare.
                let joined_mount_ns = specs
                    .iter()
                    .any(|s| s.type_name == "mount" && s.path.is_some());
                let has_mnt = want_newns || joined_mount_ns || has_oci_mounts;
                let host_mntns = has_mnt && !want_newns && !joined_mount_ns;
                // C `do_mounts` + `open_proc_mounts_in_pidns`: indexed fds merge
                // into `preopened_mounts` and apply under rootfs (config dest).
                // Other proc mounts without fds still defer until after pidns fork.
                let defer_proc = !pidns_proc_fds.is_empty();
                // C mounts cgroup after enter_cgroup_ns so the hierarchy root is
                // the container's cgroup, not the host tree.
                let defer_cgroup = want_cgroupns;
                let mut deferred = DeferredMounts::default();
                let cgroup_legacy = matches!(
                    crun_cgroup::cgroup_mode().ok(),
                    Some(crun_cgroup::CgroupMode::Legacy | crun_cgroup::CgroupMode::Hybrid)
                );
                let mounts_slice = prepared.container.spec.mounts.as_deref().unwrap_or(&[]);
                let cgroup_subsystem_mounts: Vec<&str> = mounts_slice
                    .iter()
                    .filter_map(|m| {
                        let d = m.destination.as_deref()?;
                        if d.starts_with("/sys/fs/cgroup/") && d != "/sys/fs/cgroup" {
                            Some(d)
                        } else {
                            None
                        }
                    })
                    .collect();
                let sys_cgroup = mounts_slice.iter().find(|m| {
                    m.destination.as_deref().is_some_and(|d| {
                        d == "/sys/fs/cgroup" || d.trim_end_matches('/') == "/sys/fs/cgroup"
                    })
                });
                let has_sys_fs_cgroup_mount = sys_cgroup.is_some();
                let sys_fs_cgroup_readonly = sys_cgroup.is_some_and(|m| {
                    m.options
                        .as_deref()
                        .is_some_and(|opts| opts.iter().any(|o| o == "ro" || o == "rro"))
                });
                // C `private_data->remounts`: RDONLY remounts run after pivot.
                let remount_queue = std::cell::RefCell::new(crun_linux::RemountQueue::new());
                let mut host_root_switched = false;
                // C `copy_symlink_targets`: read while host fs is reachable.
                let copy_symlink_targets = prepared
                    .container
                    .spec
                    .mounts
                    .as_deref()
                    .map(crun_linux::cache_copy_symlink_targets)
                    .unwrap_or_default();
                // C `get_old_root_fd`: cache host `/` before OPEN_TREE setns.
                // Closed before pivot (C `close_and_reset` in finalize_mounts).
                #[cfg(target_os = "linux")]
                let old_root_fd = std::cell::RefCell::new(crun_linux::get_old_root_fd().ok());
                #[cfg(not(target_os = "linux"))]
                let old_root_fd: std::cell::RefCell<Option<std::os::fd::OwnedFd>> =
                    std::cell::RefCell::new(None);
                // C `get_procfd`: detached proc via fsopen, else `/proc`, then
                // verify procfs magic (C `check_proc_super_magic` / open_proc_file).
                #[cfg(target_os = "linux")]
                let proc_fd = libcrun_sys::open_proc().ok().and_then(|fd| {
                    libcrun_sys::check_proc_super_magic(&fd).ok()?;
                    Some(fd)
                });
                #[cfg(not(target_os = "linux"))]
                let proc_fd: Option<std::os::fd::OwnedFd> = None;
                let mut mount_opts = {
                    let ann = prepared.container.spec.annotations.as_ref();
                    let linux = prepared.container.spec.linux.as_ref();
                    ApplyMountsOpts {
                        // C `do_mount` tries fsopen first, then mount(2). Prefer
                        // fsopen so proc keeps mountinfo order under userns.
                        prefer_fsopen: true,
                        defer_proc,
                        defer_cgroup,
                        context_type: crate::annotations::mount_context_type(ann),
                        mount_label: linux.and_then(|l| l.mount_label.as_deref()),
                        force_cgroup_v1_dest: crate::annotations::force_cgroup_v1_dest(ann),
                        // Filled after `enter_cgroup_ns` for deferred cgroup mounts.
                        unified_cgroup_path: None,
                        has_cgroup_ns: false,
                        cgroup_legacy,
                        cgroup_v1_path: if cgroup_legacy {
                            pre_path.as_deref()
                        } else {
                            None
                        },
                        cgroup_subsystem_mounts: &cgroup_subsystem_mounts,
                        has_sys_fs_cgroup_mount,
                        sys_fs_cgroup_readonly,
                        remounts: Some(&remount_queue),
                        host_uid: libcrun_sys::rustix::process::geteuid().as_raw(),
                        host_root_switched: false,
                        delayed_pidns_fork,
                        old_root_fd: Some(&old_root_fd),
                        proc_fd: proc_fd.as_ref(),
                        copy_symlink_targets: Some(copy_symlink_targets.as_slice()),
                        mount_index: 0,
                    }
                };
                // mask_state prewarmed before NEWUSER (host open_tree).
                if has_mnt {
                    notify_handler(crate::ConfigurePhase::BeforeMounts, &rootfs_path)?;
                    let mounts_slice = prepared.container.spec.mounts.as_deref().unwrap_or(&[]);
                    if !mounts_slice.is_empty() {
                        if preopened_mounts.len() < mounts_slice.len() {
                            preopened_mounts.resize_with(mounts_slice.len(), || None);
                        }
                        for (i, fd) in pidns_proc_fds.drain(..) {
                            if i < preopened_mounts.len() {
                                preopened_mounts[i] = Some(fd);
                            }
                        }
                        for (i, fd) in join_ns_premount_fds.drain(..) {
                            if i < preopened_mounts.len() && preopened_mounts[i].is_none() {
                                preopened_mounts[i] = Some(fd);
                            }
                        }
                        // C `setup_mount_namespace` premount: bind + open_mount_of_type
                        // in config order so detached mount IDs stay ordered
                        // (OCI mounts.t). Do not batch binds before tmpfs.
                        let ann = prepared.container.spec.annotations.as_ref();
                        let linux = prepared.container.spec.linux.as_ref();
                        crun_linux::premount_setup_mount_fds(
                            &rootfs_path,
                            mounts_slice,
                            &mut preopened_mounts,
                            linux.and_then(|l| l.mount_label.as_deref()),
                            crate::annotations::mount_context_type(ann),
                        );
                    }
                    let notify_ok_for_open_tree =
                        notify_host_dir.is_none() || notify_tree_fd.is_some();
                    let open_tree_ns = if want_newns
                        && notify_ok_for_open_tree
                        && crun_linux::can_use_open_tree_namespace(
                            no_open_tree,
                            crun_linux::has_early_open_tree_hooks(
                                prepared.container.spec.hooks.as_ref(),
                            ),
                            need_userns,
                            mounts_slice,
                            &preopened_mounts,
                            &copy_symlink_targets,
                        ) {
                        crun_linux::maybe_open_tree_namespace(rootfs_path.as_path())
                            .map_err(|e| Error::Message(e.to_string()))?
                    } else {
                        None
                    };

                    let rootfs_prop = prepared
                        .container
                        .spec
                        .linux
                        .as_ref()
                        .and_then(|l| l.rootfs_propagation.as_deref())
                        .map(|s| {
                            let o = crun_linux::parse_mount_options(&[s.to_string()]);
                            if o.propagation != 0 {
                                o.propagation
                            } else {
                                crun_linux::ms::PRIVATE | crun_linux::ms::REC
                            }
                        })
                        .unwrap_or(crun_linux::ms::PRIVATE | crun_linux::ms::REC);

                    // C `preopen_needed_devs_and_notify`: fill holes while host
                    // `/dev` is reachable — before OPEN_TREE setns, else after mounts.
                    if open_tree_ns.is_some() {
                        crun_linux::fill_needed_dev_holes(&mut needed_dev_fds);
                    }

                    if let Some(tree) = open_tree_ns {
                        // C OPEN_TREE_NAMESPACE path: setns, remount `/`, rootfs="/".
                        use std::os::fd::AsFd;
                        libcrun_sys::setns_flags(tree.as_fd(), clone_flags::NEWNS).map_err(
                            |e| {
                                Error::Message(format!(
                                    "setns `CLONE_NEWNS`: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            },
                        )?;
                        crun_linux::mount_set_propagation(
                            "/",
                            crun_linux::ms::REC | crun_linux::ms::PRIVATE,
                        )
                        .map_err(|e| Error::Message(e.to_string()))?;
                        crun_linux::mount_set_propagation("/", rootfs_prop)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        rootfs_path = PathBuf::from("/");
                        host_root_switched = true;
                        mount_opts.host_root_switched = true;
                    } else {
                        // C classic / joined_mount_ns / host_mntns paths.
                        let root = rootfs_path.to_string_lossy().into_owned();
                        if host_mntns {
                            // C host_mntns: slave the rootfs so the bind does not
                            // tuck under a shared parent (EINVAL if not a mount).
                            let _ = crun_linux::mount_set_propagation(&root, crun_linux::ms::SLAVE);
                        } else {
                            // C: unshare unless already joined the mount ns.
                            if want_newns {
                                unshare_namespaces(clone_flags::NEWNS)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            }
                            crun_linux::mount_set_propagation("/", rootfs_prop)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            crun_linux::make_parent_mount_private(rootfs_path.as_path())
                                .map_err(|e| Error::Message(e.to_string()))?;
                        }
                        // C: `MS_BIND | MS_REC | MS_PRIVATE` (rprivate) on the
                        // rootfs self-bind so the mount is detached from host peers.
                        // host_mntns omits PRIVATE on the bind (slave after).
                        let bind = crun_linux::ParsedMountOptions {
                            flags: crun_linux::ms::BIND | crun_linux::ms::REC,
                            propagation: if host_mntns {
                                0
                            } else {
                                crun_linux::ms::PRIVATE | crun_linux::ms::REC
                            },
                            ..crun_linux::ParsedMountOptions::default()
                        };
                        crun_linux::mount_bind(&root, &root, &bind)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        if host_mntns {
                            crun_linux::mount_set_propagation(
                                &root,
                                crun_linux::ms::SLAVE | crun_linux::ms::REC,
                            )
                            .map_err(|e| Error::Message(e.to_string()))?;
                        }
                        // Overlay staging only after unshare/join (must not land on host).
                        if let Some(ref mounts) = prepared.container.spec.mounts {
                            crun_linux::premount_fill_fds(
                                &rootfs_path,
                                mounts,
                                &mut preopened_mounts,
                            );
                        }
                    }
                    if let Some(ref mounts) = prepared.container.spec.mounts {
                        let linux = prepared.container.spec.linux.as_ref();
                        deferred = apply_mounts_with_opts(
                            &rootfs_path,
                            mounts,
                            linux.and_then(|l| l.uid_mappings.as_deref()),
                            linux.and_then(|l| l.gid_mappings.as_deref()),
                            &mount_opts,
                            &preopened_mounts,
                        )
                        .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    let linux = prepared.container.spec.linux.as_ref();
                    let pre_dir = need_userns.then_some(precreated_devs.as_path());
                    let mount_dev_from_host = prepared
                        .container
                        .spec
                        .mounts
                        .as_ref()
                        .map(|ms| {
                            ms.iter().any(|m| {
                                let dest = m.destination.as_deref().unwrap_or("");
                                if !crun_linux::path_is_slash_dev(dest) {
                                    return false;
                                }
                                let (is_bind, _, _) =
                                    crun_linux::is_bind_mount(m.options.as_deref());
                                is_bind
                                    || m.r#type.as_deref() == Some("bind")
                                    || m.options.as_ref().is_some_and(|o| {
                                        o.iter().any(|x| x == "bind" || x == "rbind")
                                    })
                            })
                        })
                        .unwrap_or(false);
                    // Classic path: C retries hole-fill after mounts (CAP_SYS_ADMIN
                    // in the userns that owns the mntns). OPEN_TREE already filled.
                    if !host_root_switched {
                        crun_linux::fill_needed_dev_holes(&mut needed_dev_fds);
                    }
                    setup_devices(
                        &rootfs_path,
                        linux.and_then(|l| l.devices.as_deref()),
                        in_userns,
                        pre_dir,
                        mount_dev_from_host,
                        wants_tty,
                        &mut needed_dev_fds,
                        &mut oci_dev_fds,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    // C `crun_safe_ensure_directory_at` for process.cwd (ignore errors).
                    if let Some(cwd) = prepared
                        .container
                        .spec
                        .process
                        .as_ref()
                        .and_then(|p| p.cwd.as_deref())
                    {
                        let rel = cwd.trim_start_matches('/');
                        if !rel.is_empty() {
                            let _ = crun_utils::safe_ensure_directory_under(
                                &rootfs_path,
                                rel,
                                libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o755),
                            );
                        }
                    }
                    // Masked/readonly for non-proc paths before pivot; /proc/*
                    // reapplied after deferred proc mounts below. Reuse the
                    // pre-setns shared-empty open_tree (C maskdir_* state).
                    apply_masked_and_readonly_paths_with_state(
                        &rootfs_path,
                        linux.and_then(|l| l.masked_paths.as_deref()),
                        linux.and_then(|l| l.readonly_paths.as_deref()),
                        &mut mask_state,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    // C `do_finalize_notify_socket`: open_tree host notify dir,
                    // move_mount onto rootfs/$NOTIFY_SOCKET, then MS_REC|PRIVATE
                    // so the clone is not still a shared peer of the host.
                    if let (Some(host), Some(dest)) =
                        (notify_host_dir.as_ref(), notify_mount_dest.as_ref())
                    {
                        finalize_notify_socket_mount(
                            &rootfs_path,
                            host,
                            dest,
                            notify_tree_fd.take(),
                        )?;
                    }
                    notify_handler(crate::ConfigurePhase::Mounts, &rootfs_path)?;
                    // C queues a readonly remount of the rootfs path. On
                    // host_mntns apply it here (ignore EPERM: nosuid/nodev
                    // parents can lock mount_setattr, C falls back later).
                    // Private mntns remounts `/` after pivot below.
                    let root_readonly = prepared
                        .container
                        .spec
                        .root
                        .as_ref()
                        .and_then(|r| r.readonly)
                        == Some(true);
                    if root_readonly {
                        // C queues readonly root remount (fstatfs flags) until
                        // finalize_mounts after pivot.
                        let path = rootfs_path.to_string_lossy();
                        let mut flags =
                            crun_linux::ms::BIND | crun_linux::ms::REMOUNT | crun_linux::ms::RDONLY;
                        #[cfg(target_os = "linux")]
                        if let Ok(sfs) = libcrun_sys::rustix::fs::statfs(path.as_ref()) {
                            flags |= crun_linux::mount_flags_from_statfs(sfs.f_flags as u64);
                            flags |= crun_linux::ms::RDONLY;
                        }
                        remount_queue
                            .borrow_mut()
                            .schedule_or_do(path.as_ref(), flags, true)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    // createContainer hooks run after mounts, before pivot (OCI /
                    // C libcrun_finalize_mounts deferred-pivot path).
                    {
                        let self_pid = libcrun_sys::rustix::process::getpid()
                            .as_raw_nonzero()
                            .get() as i64;
                        let hook_stdin = crate::hooks::hook_state_json(
                            &prepared.container.spec,
                            &prepared.id,
                            self_pid,
                            &prepared.bundle.to_string_lossy(),
                            "created",
                        );
                        // C `do_hooks` createContainer: cwd is NULL (bundle is
                        // only for the state JSON); chdir is not attempted.
                        crate::hooks::run_named_hooks_with_output(
                            prepared.container.spec.hooks.as_ref(),
                            "createContainer",
                            false,
                            None,
                            &hook_stdin,
                            hooks_out.as_ref(),
                            hooks_err.as_ref(),
                        )?;
                    }
                    // C `libcrun_finalize_mounts`: drop host `/` O_PATH before
                    // the container root takes over so `/proc/self/fd` cannot
                    // reach the old tree after pivot/chroot/move_root.
                    close_old_root_fd(mount_opts.old_root_fd);
                    // C `libcrun_finalize_mounts`: OPEN_TREE setns already
                    // made rootfs `/`; without a mount namespace chroot;
                    // `--no-pivot` uses move_root; otherwise pivot_root, whose
                    // failure is fatal.
                    let mode = if host_root_switched {
                        PivotMode::None
                    } else if host_mntns {
                        PivotMode::Chroot
                    } else if no_pivot {
                        PivotMode::MoveRoot
                    } else {
                        PivotMode::Pivot
                    };
                    do_pivot_root_with_mode(&rootfs_path, mode)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    // C `libcrun_finalize_mounts`: after pivot, apply
                    // `linux.rootfsPropagation` on `/`. For the (default or
                    // explicit) `rprivate` only `/` itself is made private:
                    // every mount was already private from the namespace
                    // setup, and a recursive reset here would strip the peer
                    // group an explicit `shared` / `rshared` / `slave` bind
                    // mount asked for (crun issue 2392). Other recursive
                    // values (`rshared`, `rslave`, `runbindable`) still apply
                    // to the whole tree.
                    if want_newns {
                        let rootfs_prop = prepared
                            .container
                            .spec
                            .linux
                            .as_ref()
                            .and_then(|l| l.rootfs_propagation.as_deref())
                            .map(|s| {
                                let o = crun_linux::parse_mount_options(&[s.to_string()]);
                                if o.propagation == crun_linux::ms::PRIVATE | crun_linux::ms::REC {
                                    crun_linux::ms::PRIVATE
                                } else if o.propagation != 0 {
                                    o.propagation
                                } else {
                                    crun_linux::ms::PRIVATE
                                }
                            })
                            .unwrap_or(crun_linux::ms::PRIVATE);
                        crun_linux::mount_set_propagation("/", rootfs_prop)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    notify_handler(crate::ConfigurePhase::AfterMounts, Path::new("/"))?;
                } else {
                    // No mount ns: chroot only — never umount host `/proc`.
                    if let Some(cwd) = prepared
                        .container
                        .spec
                        .process
                        .as_ref()
                        .and_then(|p| p.cwd.as_deref())
                    {
                        let rel = cwd.trim_start_matches('/');
                        if !rel.is_empty() {
                            let _ = crun_utils::safe_ensure_directory_under(
                                &rootfs_path,
                                rel,
                                libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o755),
                            );
                        }
                    }
                    // createContainer still runs before chroot when there are no
                    // OCI mounts (host paths must remain reachable).
                    {
                        let self_pid = libcrun_sys::rustix::process::getpid()
                            .as_raw_nonzero()
                            .get() as i64;
                        let hook_stdin = crate::hooks::hook_state_json(
                            &prepared.container.spec,
                            &prepared.id,
                            self_pid,
                            &prepared.bundle.to_string_lossy(),
                            "created",
                        );
                        // C `do_hooks` createContainer: cwd is NULL.
                        crate::hooks::run_named_hooks_with_output(
                            prepared.container.spec.hooks.as_ref(),
                            "createContainer",
                            false,
                            None,
                            &hook_stdin,
                            hooks_out.as_ref(),
                            hooks_err.as_ref(),
                        )?;
                    }
                    // C finalize_mounts: close old_root_fd before chroot.
                    close_old_root_fd(mount_opts.old_root_fd);
                    do_pivot_root_with_mode(&rootfs_path, PivotMode::Chroot)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    notify_handler(crate::ConfigurePhase::AfterMounts, Path::new("/"))?;
                }

                // Delayed join of an existing pidns after mounts/pivot, via the
                // fd opened before pivot.
                if let Some(fd) = delayed_pidns_fd {
                    enter_namespace_fds(&[("pid".into(), fd)])
                        .map_err(|e| Error::Message(e.to_string()))?;
                }

                // C delayed path: after mounts/pivot, pause for parent prestart
                // (on the intermediate) before `do_delayed_pidns_fork`.
                if delayed_pidns_fork {
                    write_state("mounts-ready", b"1")?;
                    wait_state_marker(&state_dir_fd, "prestart-done")?;
                }

                // setns/unshare(NEWPID) only affects children — fork so init is in the pidns
                // (skipped when we already forked before mounts for userns+join).
                // C `do_delayed_pidns_fork` when `delayed_pidns_fork`: same post-pivot
                // placement; file `init-pid` stands in for the sync-socket pid exchange.
                if delayed_pidns_fork || (do_pidns_fork && !did_early_pidns_fork) {
                    match fork().map_err(|e| {
                        Error::Message(format!(
                            "fork: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })? {
                        ForkResult::Parent(init) => {
                            let init_i = i64::from(init.as_raw_nonzero().get());
                            write_state("init-pid", format!("{init_i}").as_bytes())?;
                            let _ = libcrun_sys::rustix::fs::fsync(&state_dir_fd);
                            // C `_safe_exit` — must not run atexit/Drop after fork.
                            libcrun_sys::exit_immediately(0);
                        }
                        ForkResult::Child => {
                            // C `do_delayed_pidns_fork`: block until the parent
                            // publishes the host own_pid (file ack stands in for
                            // the sync-socket pid write-back).
                            if delayed_pidns_fork {
                                wait_own_pid_ack(&state_dir_fd)?;
                            }
                        }
                    }
                }

                // Proc mounts deferred without a preopened fd (no pidns helper).
                // Must run before the root is remounted read-only so ensure_dest can
                // mkdir `/proc` when the bundle rootfs omitted it (null-config test).
                // When `pidns_proc_fds` were merged into `preopened_mounts`, they
                // already applied under rootfs before pivot (C `mount_fds`).
                if !deferred.proc.is_empty() {
                    let mut proc_opts = mount_opts.clone();
                    proc_opts.defer_proc = false;
                    proc_opts.prefer_fsopen = true;
                    apply_deferred_proc_mounts(
                        std::path::Path::new("/"),
                        &deferred.proc,
                        &proc_opts,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    // Re-apply masked/readonly now that /proc is visible (C order:
                    // mounts including proc, then maskedPaths). Same mask_state
                    // so OPEN_TREE still has the shared-empty fd.
                    let linux = prepared.container.spec.linux.as_ref();
                    apply_masked_and_readonly_paths_with_state(
                        std::path::Path::new("/"),
                        linux.and_then(|l| l.masked_paths.as_deref()),
                        linux.and_then(|l| l.readonly_paths.as_deref()),
                        &mut mask_state,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                }

                // C `finalize_mounts` after pivot — apply queued RDONLY remounts
                // via kept O_PATH fds (mount_setattr) with mount(2) fallback.
                if has_mnt {
                    let queue = remount_queue.replace(crun_linux::RemountQueue::new());
                    queue
                        .finalize()
                        .map_err(|e| Error::Message(e.to_string()))?;
                }

                // C `libcrun_set_hostname` / `libcrun_set_domainname`: require
                // UTS (created or path-joined — C `unshare_flags` = all_namespaces).
                let has_uts = unshare_flags & clone_flags::NEWUTS != 0
                    || specs.iter().any(|s| s.type_name == "uts");
                if let Some(ref hostname) = prepared.container.spec.hostname {
                    if hostname.is_empty() {
                        // C: empty hostname is a no-op.
                    } else if !has_uts {
                        return Err(Error::Message("hostname requires the UTS namespace".into()));
                    } else {
                        libcrun_sys::rustix::system::sethostname(hostname.as_bytes()).map_err(
                            |e| {
                                Error::Message(format!(
                                    "sethostname: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            },
                        )?;
                    }
                }
                if let Some(ref domainname) = prepared.container.spec.domainname {
                    if domainname.is_empty() {
                        // C `is_empty_string`: no-op.
                    } else if !has_uts {
                        return Err(Error::Message(
                            "domainname requires the UTS namespace".into(),
                        ));
                    } else {
                        libcrun_sys::rustix::system::setdomainname(domainname.as_bytes()).map_err(
                            |e| {
                                Error::Message(format!(
                                    "setdomainname: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            },
                        )?;
                    }
                }
                if let Some(ref linux) = prepared.container.spec.linux {
                    if let Some(ref persona) = linux.personality {
                        crun_linux::set_personality(persona)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    crun_linux::set_mempolicy(linux.memory_policy.as_ref())
                        .map_err(|e| Error::Message(e.to_string()))?;
                }

                // createContainer hooks already ran before pivot/chroot.

                // setsid before claiming a controlling tty (C does the same).
                libcrun_sys::rustix::process::setsid().map_err(|e| {
                    Error::Message(format!(
                        "setsid: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;

                let mut process = prepared
                    .container
                    .spec
                    .process
                    .clone()
                    .ok_or_else(|| Error::Message("block `process` not found".into()))?;

                // C `setup_terminal`: fflush(stderr), then only open a pty when a
                // console socket (or socketpair) is available.
                if process.terminal == Some(true) {
                    let _ = std::io::Write::flush(&mut std::io::stderr());
                }
                let have_console_sink = console_client.is_some() || child_console.is_some();
                if have_console_sink {
                    let mount_dev_from_host = prepared
                        .container
                        .spec
                        .mounts
                        .as_ref()
                        .map(|ms| {
                            ms.iter().any(|m| {
                                let dest = m.destination.as_deref().unwrap_or("");
                                if !crun_linux::path_is_slash_dev(dest) {
                                    return false;
                                }
                                let (is_bind, _, _) =
                                    crun_linux::is_bind_mount(m.options.as_deref());
                                is_bind
                                    || m.r#type.as_deref() == Some("bind")
                                    || m.options.as_ref().is_some_and(|o| {
                                        o.iter().any(|x| x == "bind" || x == "rbind")
                                    })
                            })
                        })
                        .unwrap_or(false);
                    let mount_label = prepared
                        .container
                        .spec
                        .linux
                        .as_ref()
                        .and_then(|l| l.mount_label.as_deref());
                    if let Some(master) =
                        crun_linux::set_terminal(&process, mount_dev_from_host, mount_label)
                            .map_err(|e| Error::Message(e.to_string()))?
                    {
                        if let Some(ref sock) = console_client {
                            // Parent opened this FD before clone (C setup_console_socket).
                            crun_linux::send_master_on_console_fd(&master, sock)
                                .map_err(|e| Error::Message(e.to_string()))?;
                        } else if let Some(ref sock) = child_console {
                            libcrun_sys::send_fd(sock.as_fd(), master.as_raw_fd(), &[]).map_err(
                                |e| {
                                    Error::Message(format!(
                                        "sendmsg: {}",
                                        crun_utils::errno_message(e.raw_os_error())
                                    ))
                                },
                            )?;
                        }
                    }
                }

                // Ask the parent to move us into the container cgroup (and apply
                // resources) before unshare(NEWCGROUP), so the cgroup ns roots
                // on the limited cgroup — required when CLONE_INTO_CGROUP was
                // skipped (nested Docker).
                write_state("cgroup-ready", b"ok")?;
                // Post-pivot: only state_dir_fd can see the sync files.
                // Existence via `statat` — parent `cgroup-done` is host-written
                // and must not require read permission for mapped-root init.
                {
                    use libcrun_sys::rustix::fs::{AtFlags, statat};
                    use libcrun_sys::rustix::io::Errno;
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
                    loop {
                        match statat(&state_dir_fd, "cgroup-done", AtFlags::empty()) {
                            Ok(_) => {
                                let _ = libcrun_sys::rustix::fs::unlinkat(
                                    &state_dir_fd,
                                    "cgroup-done",
                                    AtFlags::empty(),
                                );
                                break;
                            }
                            Err(e) if e == Errno::NOENT => {
                                if std::time::Instant::now() > deadline {
                                    return Err(Error::Message(
                                        "timed out waiting for cgroup-done".into(),
                                    ));
                                }
                                std::thread::sleep(std::time::Duration::from_millis(5));
                            }
                            Err(e) => {
                                return Err(Error::Message(format!(
                                    "stat `cgroup-done`: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                )));
                            }
                        }
                    }
                }

                // C `setup_mount_namespace`: enter_cgroup_ns + cgroup mounts
                // before the container is marked created. OutsideValidate
                // (e.g. linux_ns_nopath) reads `/proc/<pid>/ns` while still
                // waiting on the exec fifo.
                crun_linux::enter_cgroup_ns(want_cgroupns)
                    .map_err(|e| Error::Message(e.to_string()))?;
                if !deferred.cgroup.is_empty() {
                    let unified = crun_cgroup::get_cgroup_process(None, true).ok();
                    let mut cg_opts = mount_opts.clone();
                    cg_opts.defer_cgroup = false;
                    cg_opts.has_cgroup_ns = want_cgroupns;
                    cg_opts.unified_cgroup_path = unified.as_deref();
                    apply_deferred_cgroup_mounts(
                        std::path::Path::new("/"),
                        &deferred.cgroup,
                        &cg_opts,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                }

                // C `container_init_setup`: soft chdir before setuid (retry hard
                // after); find_executable before create-ready so missing argv0
                // fails create with ENOENT (podman → 127), not post-create exit 1.
                // Keep the resolved path (C `exec_path`) so we do not re-lookup
                // under seccomp — podman's default filter returns ENOSYS for
                // some access/stat paths after the filter is loaded.
                let mut resolved_exec_path: Option<String> = None;
                // C: soft chdir only when `process.cwd` is set (omit → leave cwd).
                let chdir_done = {
                    let process = prepared
                        .container
                        .spec
                        .process
                        .as_ref()
                        .ok_or_else(|| Error::Message("block `process` not found".into()))?;
                    let cwd_opt = process.cwd.as_deref().filter(|c| !c.is_empty());
                    let chdir_done = if let Some(cwd) = cwd_opt {
                        // Soft: cwd may only be reachable after UID/GID switch (C).
                        crun_linux::safe_chdir(cwd).is_ok()
                    } else {
                        true
                    };
                    let args = process
                        .args
                        .as_ref()
                        .filter(|a| !a.is_empty())
                        .ok_or_else(|| Error::Message("executable path not specified".into()))?;
                    if custom_handler.is_none() {
                        let path_env = process
                            .env
                            .as_ref()
                            .and_then(|env| env.iter().find_map(|kv| kv.strip_prefix("PATH=")));
                        // C `setup_executable_path`: hard-fail only ENOENT without
                        // a handler; other errors soft-fail and retry after setuid
                        // (e.g. NFS without CAP_DAC_OVERRIDE).
                        match crun_utils::find_executable(&args[0], cwd_opt, path_env) {
                            Ok(p) => resolved_exec_path = Some(p),
                            Err(e)
                                if e.raw_os_error()
                                    == Some(
                                        libcrun_sys::rustix::io::Errno::NOENT.raw_os_error(),
                                    ) =>
                            {
                                return Err(Error::Message(e.to_string()));
                            }
                            Err(_) => {}
                        }
                    } else {
                        // Handlers may run argv0 without +x (e.g. wasm).
                        resolved_exec_path = Some(args[0].clone());
                    }
                    chdir_done
                };

                // C `container_init_setup` order after mounts: LSM → CLOEXEC →
                // reopen_dev_null → chown → env → … → umask → apply_security.
                // Scheduler / io_priority were set by the parent (b38).
                //
                // C sync 4 (create-ready) is sent only *after* container_init_setup
                // returns — including the hard chdir retry. Publishing create-sync
                // earlier let the parent finish create while init still failed on
                // cwd, so podman saw attach-socket ENOENT (→ 127) instead of
                // `chdir to …`. Write create-sync via the inherited state dirfd
                // after hard chdir (fd remains usable post-setuid).
                crun_linux::apply_process_lsm(&process, false)
                    .map_err(|e| Error::Message(e.to_string()))?;
                // C soft-reports CLOEXEC failure via `libcrun_error_report_and_release`.
                if let Err(e) = crun_linux::close_preserved_fds(preserve_fds, false) {
                    eprintln!("{e}");
                }
                crun_linux::reopen_dev_null().map_err(|e| Error::Message(e.to_string()))?;

                crun_linux::set_container_groups(
                    &process,
                    prepared.container.spec.annotations.as_ref(),
                )
                .map_err(|e| Error::Message(e.to_string()))?;
                let uid = process.user.as_ref().and_then(|u| u.uid).unwrap_or(0);
                let gid = process.user.as_ref().and_then(|u| u.gid).unwrap_or(0);
                if uid == u32::MAX || gid == u32::MAX {
                    return Err(Error::Message(format!("invalid user `{uid}:{gid}`")));
                }
                crun_linux::maybe_chown_std_streams(uid, gid)
                    .map_err(|e| Error::Message(e.to_string()))?;

                // C `setup_environment` (+ LISTEN_PID) before umask/seccomp/caps.
                // NOTIFY_SOCKET is putenv'd after setuid (below), matching C
                // `container_init_setup` end — not here.
                crun_linux::setup_environment(&mut process, uid, listen_fds, None)
                    .map_err(|e| Error::Message(e.to_string()))?;

                // C: umask only when `process.user` is set (default 0022 when
                // `umask` omitted); leave inherited umask when user is absent.
                if let Some(ref user) = process.user {
                    let umask_bits = user.umask.unwrap_or(0o022);
                    libcrun_sys::rustix::process::umask(
                        libcrun_sys::rustix::fs::Mode::from_raw_mode(umask_bits),
                    );
                }

                let seccomp = prepared
                    .container
                    .spec
                    .linux
                    .as_ref()
                    .and_then(|l| l.seccomp.as_ref());
                let fail_unknown = crate::annotations::seccomp_fail_unknown_syscall(
                    prepared.container.spec.annotations.as_ref(),
                );
                // C `own_pid` from the parent (host pid); fall back to getpid
                // when the sync file is missing (no pidns / races).
                let own_pid = read_own_pid(&state_dir_fd).unwrap_or_else(|| {
                    libcrun_sys::rustix::process::getpid()
                        .as_raw_nonzero()
                        .get()
                });
                let bundle_s = prepared.bundle.to_string_lossy();
                let no_new_privs = process.no_new_privileges.unwrap_or(false);
                let mut seccomp_receiver = seccomp_receiver;
                let seccomp_listener = |receiver: Option<&std::os::fd::OwnedFd>| -> Result<
                    Option<crun_seccomp::SeccompListenerInfo<'_>>,
                > {
                    match (
                        seccomp
                            .and_then(|s| s.listener_path.as_deref())
                            .filter(|p| !p.is_empty()),
                        receiver,
                    ) {
                        (Some(_), Some(fd)) => Ok(Some(crun_seccomp::SeccompListenerInfo {
                            container_id: &prepared.id,
                            bundle: &bundle_s,
                            pid: own_pid,
                            status: "creating",
                            annotations: prepared.container.spec.annotations.as_ref(),
                            receiver_fd: fd.as_raw_fd(),
                        })),
                        (Some(path), None) => Err(Error::Message(format!(
                            "seccomp listenerPath `{path}` set but receiver fd missing"
                        ))),
                        _ => Ok(None),
                    }
                };
                // Pre-open exec.fifo while still privileged. After
                // `apply_process_security` the container uid cannot open the
                // host-owned state dir. Open RDWR so the open does not block
                // on `start`, and so a later read waits for a writer (Linux
                // returns EOF on an O_RDONLY|O_NONBLOCK fifo that never had a
                // writer). Do not publish create-sync yet — C sync 4 is after
                // hard chdir (below).
                let fifo_rd = openat(
                    &state_dir_fd,
                    "exec.fifo",
                    OFlags::RDWR | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    // C `libcrun_status_create_exec_fifo` open: `cannot open pipe`.
                    let path = state_dir_abs.join("exec.fifo");
                    Error::Message(format!(
                        "cannot open pipe `{}`: {}",
                        path.display(),
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;

                // C `apply_security_settings`: seccomp before fifo wait when
                // `!noNewPrivileges`, then set_caps. Fifo fd is already open.
                if !no_new_privs {
                    let listener = seccomp_listener(seccomp_receiver.as_ref())?;
                    crun_seccomp::apply_seccomp(seccomp, fail_unknown, listener)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    if let Some(fd) = seccomp_receiver.take() {
                        std::mem::forget(fd);
                    }
                }

                // File-based create-sync (stand-in for C's sync socket) must
                // still be writable after setuid. After pivot the absolute
                // state path is gone — fchown the inherited dirfd to the
                // *namespace-local* process uid/gid (never host ids: we may
                // already be inside the userns, where fchown interprets the
                // arguments in that namespace).
                {
                    let euid = libcrun_sys::rustix::process::geteuid().as_raw();
                    let egid = libcrun_sys::rustix::process::getegid().as_raw();
                    if uid != euid || gid != egid {
                        chown_state_dirfd_to_mapped_root(&state_dir_fd, uid, gid)?;
                    }
                }

                // C `libcrun_set_caps(..., custom_handler != NULL)`.
                crun_linux::apply_process_security(&process, custom_handler.is_some())
                    .map_err(|e| Error::Message(e.to_string()))?;

                // C: hard chdir retry after UID/GID switch when cwd is set and
                // the early attempt failed.
                if !chdir_done && let Some(cwd) = process.cwd.as_deref().filter(|c| !c.is_empty()) {
                    crun_linux::safe_chdir(cwd).map_err(|e| Error::Message(e.to_string()))?;
                }

                // C post-setuid `find_executable` when early lookup soft-failed
                // (e.g. NFS without CAP_DAC_OVERRIDE). Fail before the fifo wait.
                // Must complete before seccomp when `noNewPrivileges` (applied
                // after the fifo); when seccomp was already applied above,
                // prefer not to re-enter find under the filter.
                if resolved_exec_path.is_none() {
                    let cwd_opt = process.cwd.as_deref().filter(|c| !c.is_empty());
                    let args = process
                        .args
                        .as_ref()
                        .filter(|a| !a.is_empty())
                        .ok_or_else(|| Error::Message("executable path not specified".into()))?;
                    let path_env = process
                        .env
                        .as_ref()
                        .and_then(|env| env.iter().find_map(|kv| kv.strip_prefix("PATH=")));
                    resolved_exec_path = Some(
                        crun_utils::find_executable(&args[0], cwd_opt, path_env)
                            .map_err(|e| Error::Message(e.to_string()))?,
                    );
                }

                // C: `putenv(NOTIFY_SOCKET=…/notify)` after setuid/chdir, before
                // returning from `container_init_setup` (fifo wait follows).
                if let Some(ref path) = notify_env {
                    // C `putenv(NOTIFY_SOCKET=…)` — error text uses the full
                    // `KEY=VAL` string.
                    let kv = format!("NOTIFY_SOCKET={path}");
                    libcrun_sys::setenv("NOTIFY_SOCKET", path).map_err(|e| {
                        Error::Message(format!(
                            "putenv `{kv}`: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?;
                    let mut env = process.env.take().unwrap_or_default();
                    env.retain(|e| !e.starts_with("NOTIFY_SOCKET="));
                    env.push(kv);
                    process.env = Some(env);
                }

                // C sync 4: create-ready only after container_init_setup succeeds
                // (hard chdir + post-setuid find_executable included). Parent
                // polls this file; use the inherited dirfd so setuid does not
                // block the publish.
                write_state("create-sync", b"ok")?;

                // Built before blocking on the fifo so the time between
                // `start` waking us and the final exec stays as short as
                // possible (callers read `/proc/<pid>/cmdline` right after
                // `run --detach` returns).
                // C startContainer hooks use getpid() (in-ns), not host own_pid.
                let hook_pid = i64::from(
                    libcrun_sys::rustix::process::getpid()
                        .as_raw_nonzero()
                        .get(),
                );
                let hook_stdin = crate::hooks::hook_state_json(
                    &prepared.container.spec,
                    &prepared.id,
                    hook_pid,
                    &prepared.bundle.to_string_lossy(),
                    "created",
                );

                // C: `select` then `read` on the exec fifo; fail on read errors
                // (`read from the exec fifo`). Retry EOF (0) like C's do/while.
                {
                    let mut buf = [0_u8; 1];
                    loop {
                        match libcrun_sys::rustix::io::read(&fifo_rd, &mut buf) {
                            Ok(0) => continue,
                            Ok(_) => break,
                            // C `TEMP_FAILURE_RETRY`.
                            Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => continue,
                            Err(e) => {
                                return Err(Error::Message(format!(
                                    "read from the exec fifo: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                )));
                            }
                        }
                    }
                }

                // C after fifo: seccomp when `noNewPrivileges`, then startContainer.
                if no_new_privs {
                    let listener = seccomp_listener(seccomp_receiver.as_ref())?;
                    crun_seccomp::apply_seccomp(seccomp, fail_unknown, listener)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    if let Some(fd) = seccomp_receiver.take() {
                        std::mem::forget(fd);
                    }
                }

                {
                    crate::hooks::run_named_hooks_with_output(
                        prepared.container.spec.hooks.as_ref(),
                        "startContainer",
                        false,
                        None,
                        &hook_stdin,
                        hooks_out.as_ref(),
                        hooks_err.as_ref(),
                    )?;
                    // C: seek stdout/stderr to end so the container process
                    // does not overwrite hook output on shared files.
                    let _ = libcrun_sys::rustix::fs::seek(
                        libcrun_sys::rustix::stdio::stdout(),
                        libcrun_sys::rustix::fs::SeekFrom::End(0),
                    );
                    let _ = libcrun_sys::rustix::fs::seek(
                        libcrun_sys::rustix::stdio::stderr(),
                        libcrun_sys::rustix::fs::SeekFrom::End(0),
                    );
                }

                crun_linux::apply_exec_cpu_affinity_initial(&process)
                    .map_err(|e| Error::Message(e.to_string()))?;

                // Rlimits were applied in the parent before clone (C
                // `libcrun_set_rlimits`); clear so exec_process does not re-apply.
                let _ = process.rlimits.take();
                // Mark CLOEXEC then close leftovers just before exec (C order).
                // Drop Rust ownership first — close_range closes the numbers and
                // OwnedFd::drop would otherwise abort with an I/O safety panic.
                // Mount fds were only borrowed during apply; close them here so
                // close_range does not race their Drop on a later Err path.
                drop(preopened_mounts);
                drop(oci_dev_fds);
                drop(needed_dev_fds);
                drop(proc_fd);
                std::mem::forget(fifo_rd);
                std::mem::forget(state_dir_fd);
                std::mem::forget(_rootfs_fd);
                if let Some(sock) = child_console {
                    std::mem::forget(sock);
                }
                if let Some(sock) = console_client {
                    std::mem::forget(sock);
                }
                if let Some(fd) = seccomp_receiver {
                    std::mem::forget(fd);
                }
                if let Some(ref handler) = custom_handler {
                    // C handler path: close_fds → erase/rewrite argv → PR_SET_NAME
                    // → LSM now=true → run.
                    let closed = handler
                        .close_fds(preserve_fds)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    if !closed {
                        // Best-effort under seccomp (C `crun_error_release`).
                        let _ = crun_linux::close_preserved_fds(preserve_fds, true);
                    }
                    let args = process.args.clone().unwrap_or_default();
                    let _ = libcrun_sys::set_process_name(handler.name());
                    // C: erase + rewrite after PR_SET_NAME, before LSM now=true.
                    libcrun_sys::erase_initial_environment();
                    libcrun_sys::rewrite_argv(handler.name(), &args);
                    crun_linux::apply_process_lsm(&process, true)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    let pathname = args.first().cloned().unwrap_or_default();
                    handler.run(&pathname, &args).map_err(|_| {
                        // C: errno 0, no trailing handler error text.
                        Error::Message(format!(
                            "exec container process failed with handler as `{}`",
                            handler.name()
                        ))
                    })
                } else {
                    // C: final `mark_or_close(..., true)` after seccomp is
                    // best-effort (filter may block close_range /proc walks).
                    // Only mark CLOEXEC: execve closes them, and a failed exec
                    // unwinds locals that still own descriptors — closing the
                    // numbers here would make those drops abort (I/O safety).
                    let _ = crun_linux::close_preserved_fds(preserve_fds, false);
                    exec_process_with_options(
                        &process,
                        prepared.container.spec.annotations.as_ref(),
                        ExecProcessOptions {
                            security_already_applied: true,
                            create_exec_error: true,
                            resolved_exec_path,
                        },
                    )
                    .map_err(|e| Error::Message(e.to_string()))
                }
            })();
            if let Err(e) = child_result {
                // C sync_socket_write_error → parent; also stderr so podman can
                // classify ENOENT (`no such file or directory`) → exit 127.
                let msg = e.to_string();
                let mut wrote = false;
                if let Some(ref dirfd) = state_dir_fd_err {
                    wrote = openat(
                        &**dirfd,
                        "create-error",
                        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o644),
                    )
                    .and_then(|fd| rwrite(&fd, msg.as_bytes()).map(|_| ()))
                    .is_ok();
                }
                if !wrote {
                    let _ =
                        write_file_atomic(&state_dir_abs_err.join("create-error"), msg.as_bytes());
                }
                eprintln!("{e}");
                libcrun_sys::exit_immediately(1);
            }
            libcrun_sys::exit_immediately(0);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn create_linux(
    _ctx: &RuntimeContext,
    _prepared: &PreparedCreate,
    _no_open_tree: bool,
) -> Result<CreateResult> {
    Err(Error::Message(
        "create: linux namespace/mount/cgroup setup requires a Linux host".into(),
    ))
}

#[cfg(target_os = "linux")]
fn humantime_now() -> String {
    // C `get_current_timestamp`: `YYYY-MM-DDTHH:MM:SS.uuuuuuZ`.
    crun_utils::get_current_timestamp()
}

/// C `wait_for_process`: epoll over signalfd (+ optional notify / seccomp).
#[cfg(target_os = "linux")]
pub(crate) fn wait_for_process(
    pid: i64,
    detach: bool,
    notify_sock: Option<std::os::unix::net::UnixDatagram>,
    seccomp_notify: Option<OwnedFd>,
    plugins: Option<String>,
    conf: crun_seccomp::NotifyLoadConf,
) -> Result<i32> {
    use std::os::fd::AsRawFd;

    use libcrun_sys::rustix::buffer::spare_capacity;
    use libcrun_sys::rustix::event::epoll::{
        self, CreateFlags, EventData, EventFlags, wait as epoll_wait,
    };
    use libcrun_sys::rustix::process::Pid;

    const EV_SIGNAL: u64 = 1;
    const EV_NOTIFY: u64 = 2;
    const EV_SECCOMP: u64 = 3;

    if detach && notify_sock.is_none() {
        return Ok(0);
    }

    let Some(child) = Pid::from_raw(pid as i32) else {
        return Err(Error::Message(format!("invalid container pid {pid}")));
    };
    let mut main = Some(child);
    let mut exit_code = 0i32;

    libcrun_sys::block_all_signals().map_err(|e| {
        Error::Message(format!(
            "sigprocmask: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let sfd = libcrun_sys::create_signalfd().map_err(|e| {
        Error::Message(format!(
            "signalfd: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    // Forward async signals via handlers (unblocks USR1/INT/…); SIGCHLD stays
    // on the signalfd for the wait loop. Dropped once `main` is reaped.
    let mut signal_forwarder = Some(libcrun_sys::install_signal_forwarder(pid as i32).map_err(
        |e| {
            Error::Message(format!(
                "signal forwarder: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        },
    )?);

    let mut seccomp_ctx = match plugins.as_deref() {
        Some(spec) if !spec.is_empty() && seccomp_notify.is_some() => Some(
            crun_seccomp::load_notify_plugins(spec, &conf)
                .map_err(|e| Error::Message(format!("load seccomp notify plugins: {e}")))?,
        ),
        _ => None,
    };

    if let Some(ref sock) = notify_sock {
        sock.set_nonblocking(true).map_err(|e| {
            Error::Message(format!(
                "notify socket nonblocking: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }

    let epoll_fd = epoll::create(CreateFlags::CLOEXEC).map_err(|e| {
        Error::Message(format!(
            "epoll_create1: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    epoll::add(
        &epoll_fd,
        &sfd,
        EventData::new_u64(EV_SIGNAL),
        EventFlags::IN,
    )
    .map_err(|e| {
        Error::Message(format!(
            "epoll_ctl signalfd: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    if let Some(ref sock) = notify_sock {
        epoll::add(
            &epoll_fd,
            sock,
            EventData::new_u64(EV_NOTIFY),
            EventFlags::IN,
        )
        .map_err(|e| {
            Error::Message(format!(
                "epoll_ctl `add`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    if let Some(ref fd) = seccomp_notify {
        epoll::add(
            &epoll_fd,
            fd,
            EventData::new_u64(EV_SECCOMP),
            EventFlags::IN,
        )
        .map_err(|e| {
            Error::Message(format!(
                "epoll_ctl `add`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }

    // C: initial reap before entering the epoll loop.
    match libcrun_sys::reap_subprocesses(&mut main, &mut exit_code) {
        Ok(true) => {
            // ECHILD: either we already reaped `main`, or it is not our child.
            if main.is_none() {
                return Ok(exit_code);
            }
            // Direct waitpid — recovers when `-1` returned ECHILD but the
            // steward is still our child (or a zombie we can collect).
            match libcrun_sys::waitpid_ignore_stopped(
                Some(child),
                libcrun_sys::rustix::process::WaitOptions::empty(),
            ) {
                Ok(Some((_, status))) => {
                    return Ok(libcrun_sys::get_process_exit_status(status));
                }
                Ok(None) => {
                    return Err(Error::Message(format!(
                        "waitpid: container pid {pid} is not a child of this process"
                    )));
                }
                Err(e) if e == libcrun_sys::rustix::io::Errno::CHILD => {
                    return Err(Error::Message(format!(
                        "waitpid: container pid {pid} is not a child of this process"
                    )));
                }
                Err(e) => {
                    return Err(Error::Message(format!(
                        "waitpid: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            }
        }
        Ok(false) => {}
        Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => {}
        Err(e) => {
            return Err(Error::Message(format!(
                "waitpid: {}",
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    }
    if main.is_none() {
        drop(signal_forwarder.take());
    }

    let mut event_list = Vec::with_capacity(4);
    loop {
        epoll_wait(&epoll_fd, spare_capacity(&mut event_list), None).map_err(|e| {
            Error::Message(format!(
                "epoll_wait: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        for event in event_list.drain(..) {
            match event.data.u64() {
                EV_SIGNAL => {
                    let signo = libcrun_sys::read_signalfd_signo(&sfd).map_err(|e| {
                        Error::Message(format!(
                            "read from signalfd: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?;
                    // Match C: act on raw `ssi_signo` (not only rustix-named signals).
                    if signo == libcrun_sys::signal_number::CHLD {
                        match libcrun_sys::reap_subprocesses(&mut main, &mut exit_code) {
                            Ok(true) => return Ok(exit_code),
                            Ok(false) => {}
                            Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => {}
                            Err(e) => {
                                return Err(Error::Message(format!(
                                    "waitpid: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                )));
                            }
                        }
                        if main.is_none() {
                            drop(signal_forwarder.take());
                        }
                    } else if signo == libcrun_sys::signal_number::WINCH {
                        // Terminal resize handled when a pty is present.
                    } else if let Some(target) = main
                        && let Err(e) = libcrun_sys::kill_raw(target, signo as i32)
                    {
                        eprintln!(
                            "crun: forward signal {signo} to {}: {e}",
                            target.as_raw_nonzero()
                        );
                    }
                }
                EV_NOTIFY => {
                    if let Some(ref sock) = notify_sock {
                        match crun_linux::recv_ready(sock) {
                            Ok(true) => {
                                crun_linux::send_sd_notify("READY=1");
                                if detach {
                                    return Ok(0);
                                }
                            }
                            Ok(false) => {}
                            Err(e) if detach => {
                                return Err(Error::Message(e.to_string()));
                            }
                            Err(_) => {}
                        }
                    }
                }
                EV_SECCOMP => {
                    if let Some(ref fd) = seccomp_notify {
                        let raw = fd.as_raw_fd();
                        if let Err(e) = crun_seccomp::handle_notify(seccomp_ctx.as_mut(), raw) {
                            return Err(Error::Message(format!("seccomp notify: {e}")));
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn wait_container_exit(_pid: i64) -> Result<i32> {
    Err(Error::Message("wait requires Linux".into()))
}

#[cfg(target_os = "linux")]
pub(crate) fn wait_container_exit_maybe_tty(
    pid: i64,
    detach: bool,
    notify_sock: Option<std::os::unix::net::UnixDatagram>,
    master: Option<OwnedFd>,
    seccomp_notify: Option<OwnedFd>,
    plugins: Option<String>,
    conf: crun_seccomp::NotifyLoadConf,
) -> Result<i32> {
    use libcrun_sys::rustix::process::Pid;
    let Some(master) = master else {
        return wait_for_process(pid, detach, notify_sock, seccomp_notify, plugins, conf);
    };
    // C `terminal_setup`: clear ONLCR on the pty master, put stdin raw, then
    // proxy (restore via SavedTerminal Drop / cleanup_terminalp).
    if let Err(e) = crun_linux::clear_onlcr(&master) {
        crun_linux::flush_fd_to_err(&master);
        return Err(Error::Message(e.to_string()));
    }
    let _orig_terminal = match crun_linux::set_raw_stdin() {
        Ok(saved) => saved,
        Err(e) => {
            crun_linux::flush_fd_to_err(&master);
            return Err(Error::Message(e.to_string()));
        }
    };
    // Terminal path: notify READY + seccomp notify in the same poll loop as
    // pty I/O + signalfd (C `wait_for_process`).
    use std::os::fd::AsRawFd;

    let Some(child) = Pid::from_raw(pid as i32) else {
        return Err(Error::Message(format!("invalid container pid {pid}")));
    };
    let mut seccomp_ctx = match plugins.as_deref() {
        Some(spec) if !spec.is_empty() && seccomp_notify.is_some() => Some(
            crun_seccomp::load_notify_plugins(spec, &conf)
                .map_err(|e| Error::Message(format!("load seccomp notify plugins: {e}")))?,
        ),
        _ => None,
    };
    let seccomp_ref = seccomp_notify.as_ref();
    crun_linux::wait_with_terminal_proxy_full(
        child,
        master,
        notify_sock,
        detach,
        seccomp_ref,
        || {
            let Some(ref fd) = seccomp_notify else {
                return Ok(());
            };
            let raw = fd.as_raw_fd();
            crun_seccomp::handle_notify(seccomp_ctx.as_mut(), raw)
                .map(|_| ())
                .map_err(|e| crun_linux::ProxyError::Message(format!("seccomp notify: {e}")))
        },
    )
    .map_err(|e| Error::Message(e.to_string()))
}

#[cfg(target_os = "linux")]
pub(crate) fn notify_load_conf(
    ctx: &RuntimeContext,
    id: &str,
    bundle: &str,
) -> crun_seccomp::NotifyLoadConf {
    let state_dir = ctx.store().state_dir(id).ok();
    let oci_config_path = state_dir
        .as_ref()
        .map(|d| d.join("config.json").to_string_lossy().into_owned());
    let bundle_path = if bundle.is_empty() {
        ctx.bundle.clone()
    } else {
        Some(bundle.to_string())
    };
    crun_seccomp::NotifyLoadConf {
        runtime_root_path: state_dir.map(|d| d.to_string_lossy().into_owned()),
        name: Some(id.to_string()),
        bundle_path,
        oci_config_path,
    }
}

/// Resolve seccomp notify fds (C `get_seccomp_receiver_fd` + plugins conflict check).
///
/// Returns `(receiver_fd_for_child, own_receiver_fd_for_parent, plugins_spec)`.
#[cfg(target_os = "linux")]
pub(crate) fn open_seccomp_notify_fds(
    annotations: Option<&std::collections::HashMap<String, Option<String>>>,
    listener_path: Option<&str>,
) -> Result<(Option<OwnedFd>, Option<OwnedFd>, Option<String>)> {
    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

    let plugins_ann = crate::annotations::seccomp_plugins(annotations);
    let env_plugins = std::env::var("RUN_OCI_SECCOMP_PLUGINS").ok();
    let plugins_spec = crun_seccomp::resolve_plugins_spec(plugins_ann, env_plugins.as_deref());

    let receiver_path = listener_path
        .filter(|p| !p.is_empty())
        .or_else(|| crate::annotations::seccomp_receiver(annotations))
        .map(str::to_string)
        .or_else(|| {
            std::env::var("RUN_OCI_SECCOMP_RECEIVER")
                .ok()
                .filter(|s| !s.is_empty())
        });

    if plugins_spec.is_some() && receiver_path.is_some() {
        return Err(Error::Message(
            "seccomp plugins and seccomp receivers cannot be declared at the same time".into(),
        ));
    }

    if let Some(ref plugins) = plugins_spec {
        // Validate the list early (C refuses relative-with-slash at load);
        // `dlopen` happens at wait time with the full conf (C wait_for_process).
        let _ =
            crun_seccomp::parse_plugin_list(plugins).map_err(|e| Error::Message(e.to_string()))?;
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| {
            // C `crun_error_wrap (err, "create socket pair")`.
            Error::Message(format!(
                "create socket pair: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        return Ok((Some(a), Some(b), Some(plugins.clone())));
    }

    let Some(path) = receiver_path else {
        return Ok((None, None, None));
    };
    if !path.starts_with('/') {
        return Err(Error::Message(format!(
            "the seccomp receiver `{path}` is not an absolute path"
        )));
    }
    // C `crun_error_wrap (…, "open seccomp receiver")` on connect failure.
    let fd = libcrun_sys::connect_unix_stream(&path).map_err(|e| {
        Error::Message(format!(
            "open seccomp receiver: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok((Some(fd), None, None))
}

/// C `do_finalize_notify_socket` — move a cloned notify dir into the rootfs and
/// detach it from the host peer group (`MS_REC|MS_PRIVATE`).
#[cfg(target_os = "linux")]
fn finalize_notify_socket_mount(
    rootfs: &Path,
    host_notify_dir: &Path,
    container_notify_socket: &str,
    preopened_tree: Option<OwnedFd>,
) -> Result<()> {
    let rel = container_notify_socket.trim_start_matches('/');
    if !rel.is_empty() {
        crun_utils::safe_ensure_directory_under(
            rootfs,
            rel,
            libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o755),
        )
        .map_err(|e| Error::Message(e.to_string()))?;
    }
    let target = rootfs.join(rel);
    let target_s = target.to_string_lossy();
    let host_s = host_notify_dir.to_string_lossy();

    use std::os::fd::{AsFd, AsRawFd};
    // Prefer early `do_notify_socket` tree fd, else open_tree now (C).
    let tree = match preopened_tree {
        Some(fd) => Some(fd),
        None => crun_linux::get_bind_mount(None, host_s.as_ref(), true, false, false, 0).ok(),
    };
    if let Some(tree) = tree {
        use libcrun_sys::rustix::fs::{Mode, OFlags, open};
        use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};
        let tree_raw = tree.as_raw_fd();
        let target_fd = open(
            &target,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            Error::Message(format!(
                "open `{}`: {}",
                target.display(),
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        move_mount(
            tree.as_fd(),
            "",
            target_fd.as_fd(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .map_err(|e| {
            // C `move_mount `%d` to `%s``.
            Error::Message(format!(
                "move_mount `{tree_raw}` to `{rel}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        crun_linux::apply_propagation_flags(
            target_s.as_ref(),
            Some(target_fd.as_fd()),
            crun_linux::ms::REC | crun_linux::ms::PRIVATE,
        )
        .map_err(|e| Error::Message(e.to_string()))?;
        return Ok(());
    }

    let bind = crun_linux::ParsedMountOptions {
        flags: crun_linux::ms::BIND | crun_linux::ms::REC,
        propagation: crun_linux::ms::REC | crun_linux::ms::PRIVATE,
        ..crun_linux::ParsedMountOptions::default()
    };
    crun_linux::mount_bind(host_s.as_ref(), target_s.as_ref(), &bind)
        .map_err(|e| Error::Message(e.to_string()))?;
    Ok(())
}

fn bind_notify_socket_at(path: &Path) -> Result<Option<std::os::unix::net::UnixDatagram>> {
    let _ = fs::remove_file(path);
    if let Some(parent) = path.parent() {
        // C `crun_ensure_directory` for the notify parent.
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
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o777));
    }
    Ok(Some(sock))
}

/// C `check_config_file` — reject incomplete / host-mutating configs early.
pub(crate) fn check_config_file(
    ctx: &RuntimeContext,
    container: &Container,
    bundle: &Path,
) -> Result<()> {
    let def = &container.spec;
    let linux = def
        .linux
        .as_ref()
        .ok_or_else(|| Error::Message("invalid config file, no `linux` block specified".into()))?;

    // The cgroup path and systemd subgroup are joined under /sys/fs/cgroup;
    // never let them climb out of it.
    let cgroup_parts = [
        ("cgroup path", linux.cgroups_path.as_deref()),
        (
            "systemd subgroup",
            crate::annotations::systemd_subgroup(def.annotations.as_ref()),
        ),
    ];
    for (what, value) in cgroup_parts {
        if let Some(v) = value
            && (v.contains('\0') || crun_cgroup::path_has_dot_dot_component(v))
        {
            return Err(Error::Message(format!("invalid {what} `{v}`")));
        }
    }

    // C: only `context->handler` (CLI/global), not annotation handlers.
    if ctx.handler.is_none() {
        if def.root.is_none() {
            return Err(Error::Message(
                "invalid config file, no `root` block specified".into(),
            ));
        }
        if def.mounts.is_none() {
            return Err(Error::Message(
                "invalid config file, no `mounts` block specified".into(),
            ));
        }
    }

    let has_mnt = linux
        .namespaces
        .as_ref()
        .is_some_and(|ns| ns.iter().any(|n| n.r#type.as_deref() == Some("mount")));
    if !has_mnt {
        if linux
            .rootfs_propagation
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        {
            return Err(Error::Message(
                "unable to set rootfs propagation without a private MNT namespace".into(),
            ));
        }
        if ctx.no_pivot {
            return Err(Error::Message(
                "unable to use no-pivot without a private MNT namespace".into(),
            ));
        }
    }

    if let Some(path) = def.root.as_ref().and_then(|r| r.path.as_deref()) {
        // C `realpath(def->root->path)` — cwd-relative when not absolute.
        // Also try under the bundle so relative `root.path` resolves when the
        // CLI did not chdir into the bundle.
        let as_given = Path::new(path);
        let candidates = if as_given.is_absolute() {
            vec![as_given.to_path_buf()]
        } else {
            vec![as_given.to_path_buf(), bundle.join(as_given)]
        };
        for cand in candidates {
            if let Ok(canon) = fs::canonicalize(&cand) {
                if canon == Path::new("/") {
                    return Err(Error::Message("invalid rootfs: / is not allowed".into()));
                }
                break;
            }
        }
    }
    Ok(())
}

fn validate_terminal_options(
    ctx: &RuntimeContext,
    prepared: &PreparedCreate,
    oci_create: bool,
) -> Result<()> {
    let wants_tty = prepared
        .container
        .spec
        .process
        .as_ref()
        .and_then(|p| p.terminal)
        == Some(true);
    if !wants_tty || ctx.console_socket.is_some() {
        return Ok(());
    }
    // C `libcrun_container_create`: always requires `--console-socket`.
    if oci_create {
        return Err(Error::Message(
            "use --console-socket with create when a terminal is used".into(),
        ));
    }
    // C `libcrun_container_run`: non-detach may use an internal socketpair.
    if ctx.detach {
        return Err(Error::Message(
            "use --console-socket with --detach when a terminal is used".into(),
        ));
    }
    Ok(())
}
