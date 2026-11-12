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
        let store = self.store();
        match store.read_status(id) {
            Ok(_) => {
                return Err(Error::Message(format!("container `{id}` already exists")));
            }
            Err(StatusError::NotFound(_)) => {}
            Err(e) => return Err(e.into()),
        }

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

        store.ensure_run_dir()?;
        let state_dir = store.state_dir(id)?;
        fs::create_dir_all(&state_dir)?;
        create_exec_fifo(&state_dir)?;
        fs::write(state_dir.join("config.json"), container.config_json())?;

        // OCI state / hooks must see the bundle path as given on the CLI
        // (absolute, but do not resolve a trailing symlink — C parity and
        // `test_hooks_bundle_path_not_cwd`).
        let bundle_abs = absolute_bundle_path(&bundle);
        fs::write(
            state_dir.join("bundle"),
            bundle_abs.to_string_lossy().as_bytes(),
        )?;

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
        let mut prepared = self.prepare_create(id, bundle)?;
        validate_terminal_options(self, &prepared)?;
        let no_open_tree = self.apply_handler_before_create(&mut prepared.container)?;
        // Persist config.json if a handler rewrote the OCI spec.
        let _ = fs::write(
            prepared.state_dir.join("config.json"),
            prepared.container.config_json(),
        );
        match create_linux(self, &prepared, no_open_tree) {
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

    fn run_direct(&self, id: &str, bundle: &str) -> Result<i32> {
        let created = self.create(id, bundle)?;
        // C `get_notify_fd`: socket lives under state_dir/notify/notify (the
        // directory is bind-mounted into the container at `$NOTIFY_SOCKET`).
        let notify_sock = if self.notify_socket.is_some() {
            let notify_path = created.state_dir.join("notify").join("notify");
            bind_notify_socket_at(&notify_path)?
        } else {
            None
        };
        // `run` already owns the notify socket; do not rebind in start.
        self.start_with_notify_wait(id, false)?;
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
            return Ok(code);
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
        fs::write(path, format!("{pid}"))
            .map_err(|e| Error::Message(format!("write pid-file `{path}`: {e}")))?;
        Ok(())
    }

    /// Resolve bundle path for create (`.` if empty).
    pub fn resolve_bundle(bundle: Option<&str>) -> PathBuf {
        match bundle {
            Some(b) if !b.is_empty() => PathBuf::from(b),
            _ => PathBuf::from("."),
        }
    }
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

#[cfg(target_os = "linux")]
fn wait_for_file(
    path: &std::path::Path,
    child: libcrun_sys::rustix::process::Pid,
    secs: u64,
) -> Result<()> {
    wait_for_file_opts(path, child, secs, false)
}

/// Wait for `path` to appear. When `allow_child_exit`, the watched process may
/// exit once the file exists (used for the pidns intermediate).
#[cfg(target_os = "linux")]
fn wait_for_file_opts(
    path: &std::path::Path,
    child: libcrun_sys::rustix::process::Pid,
    secs: u64,
    allow_child_exit: bool,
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
                if allow_child_exit && path.exists() {
                    return Ok(());
                }
                return Err(Error::Message("container init exited during create".into()));
            }
            Ok(None) => {}
            // Detach without subreaper: after the pidns intermediate exits, init
            // is reparented away so waitpid(init) returns ECHILD while create
            // sync files are still written — keep polling the path.
            Err(e) if e == libcrun_sys::rustix::io::Errno::CHILD => {}
            Err(e) => return Err(Error::Message(format!("waitpid: {e}"))),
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

/// Prefork / detach steward for `run` (C `libcrun_container_run` fork path).
#[cfg(target_os = "linux")]
fn run_with_prefork(ctx: &RuntimeContext, id: &str, bundle: &str) -> Result<i32> {
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;

    use libcrun_sys::{ForkResult, fork};

    let (r, w): (OwnedFd, OwnedFd) =
        libcrun_sys::rustix::pipe::pipe_with(libcrun_sys::rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|e| Error::Message(format!("prefork pipe: {e}")))?;
    let mut parent_r = std::fs::File::from(r);
    let mut child_w = std::fs::File::from(w);

    match fork().map_err(|e| Error::Message(format!("prefork: {e}")))? {
        ForkResult::Parent(child) => {
            drop(child_w);
            // Reap the first child (exits inside `detach_process`); status
            // comes from the grandchild via the pipe.
            let _ = libcrun_sys::waitpid_ignore_stopped(
                Some(child),
                libcrun_sys::rustix::process::WaitOptions::empty(),
            );
            let mut buf = [0_u8; 4];
            parent_r
                .read_exact(&mut buf)
                .map_err(|e| Error::Message(format!("prefork read status: {e}")))?;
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
        ApplyMountsOpts, DeferredMounts, PivotMode, apply_deferred_cgroup_mounts,
        apply_deferred_proc_mounts, apply_masked_and_readonly_paths, apply_mounts_with_opts,
        clone_flags, do_pivot_root_with_mode, enter_namespace_fds, enter_namespace_paths,
        ExecProcessOptions, exec_process_with_options, format_default_id_mapping,
        needs_pidns_fork, plan_namespaces, precreate_oci_devices_to_dir, setup_devices,
        should_delay_pidns, unshare_namespaces, write_id_mappings_with_ids,
    };
    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use libcrun_sys::{ForkResult, clone3_or_fork, fork};

    // Match C: when we will wait (or notify), become subreaper so a pidns
    // intermediate can exit without making init un-waitable.
    if !ctx.detach || ctx.notify_socket.is_some() {
        libcrun_sys::set_child_subreaper()
            .map_err(|e| Error::Message(format!("set child subreaper: {e}")))?;
    }

    let namespaces = prepared
        .container
        .spec
        .linux
        .as_ref()
        .and_then(|l| l.namespaces.as_deref())
        .unwrap_or(&[]);
    let (unshare_flags, specs) =
        plan_namespaces(namespaces).map_err(|e| Error::Message(e.to_string()))?;
    let delay_pidns = should_delay_pidns(&specs, prepared.container.spec.hooks.as_ref());
    let pidns_path = specs
        .iter()
        .find(|s| s.type_name == "pid" && s.path.is_some())
        .and_then(|s| s.path.clone());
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
            "chdir to bundle `{}`: {e}",
            prepared.bundle.display()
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
        return Err(Error::Message(format!(
            "rootfs not found: `{}`",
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
    let created_netns = unshare_flags & clone_flags::NEWNET != 0
        || specs
            .iter()
            .any(|s| s.type_name == "network" && s.path.is_none());
    let no_pivot = ctx.no_pivot;
    let no_new_keyring = ctx.no_new_keyring;
    let systemd_cgroup = ctx.systemd_cgroup && !ctx.force_no_cgroup;
    let force_no_cgroup = ctx.force_no_cgroup;
    let detached = ctx.detach;
    let preserve_fds = ctx.preserve_fds;
    // C `do_notify_socket`: host dir is `state_dir/notify`; container sees
    // `$NOTIFY_SOCKET/notify` after the bind mount of that dir.
    let notify_host_dir = ctx
        .notify_socket
        .as_ref()
        .map(|_| state_dir_abs.join("notify"));
    if let Some(ref dir) = notify_host_dir {
        fs::create_dir_all(dir)
            .map_err(|e| Error::Message(format!("mkdir notify dir `{}`: {e}", dir.display())))?;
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
            .map_err(|e| Error::Message(format!("socketpair: {e}")))?,
        )
    } else {
        None
    };
    // C `setup_console_socket`: open `--console-socket` in the parent before
    // clone. After pivot the host path is unreachable; the child sends the
    // pty master on this inherited FD.
    let console_client = if wants_tty {
        match console_socket {
            Some(path) => Some(libcrun_sys::connect_unix_stream(path.as_str()).map_err(|e| {
                Error::Message(format!("open console socket `{path}`: {e}"))
            })?),
            None => None,
        }
    } else {
        None
    };
    // C `prepare_and_send_mounts`: parent open_tree host binds after uid maps,
    // then SCM_RIGHTS to the child (mapped root cannot traverse mode-000 dirs).
    // Handlers that set `supports_open_tree_namespace = false` skip this path
    // (C `no_open_tree_namespace`).
    // C always runs `prepare_and_send_mount_mounts` (plain binds + idmapped),
    // including when the container has no user namespace.
    let mount_fd_pair = if !no_open_tree {
        Some(
            socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .map_err(|e| Error::Message(format!("mount fd socketpair: {e}")))?,
        )
    } else {
        None
    };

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
    .map_err(|e| Error::Message(format!("open state dir `{}`: {e}", state_dir_abs.display())))?;
    let rootfs_fd = open(
        &rootfs_abs,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| Error::Message(format!("open rootfs `{}`: {e}", rootfs_abs.display())))?;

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
        match crun_cgroup::precreate_cgroup(&prepared.id, cgroups_path_opt) {
            Ok((path, abs, newly_created)) => {
                // C opens O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW.
                let f = if nested_cgroup {
                    None
                } else {
                    open(
                        &abs,
                        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                        Mode::empty(),
                    )
                    .ok()
                };
                // C `args->precreated_path`: only remove on failure when we
                // created the leaf (leave a pre-existing cgroup alone).
                let to_cleanup = newly_created.then_some(abs);
                (Some(path), f, to_cleanup)
            }
            Err(_) => (None, None, None),
        }
    };
    let cgroup_fd = cgroup_file.as_ref().map(|f| f.as_raw_fd());

    // C `precreate_device`: mknod OCI devices on the host before the child
    // enters the userns (mknod inside the userns is EPERM).
    let precreated_devs = state_dir_abs.join("precreated-devs");
    if need_userns
        && let Some(devs) = prepared
            .container
            .spec
            .linux
            .as_ref()
            .and_then(|l| l.devices.as_deref())
    {
        precreate_oci_devices_to_dir(&precreated_devs, devs)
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
        fs::write(state_dir_abs.join("seccomp.bpf"), bpf).map_err(|e| {
            Error::Message(format!(
                "write `{}`/seccomp.bpf: {e}",
                state_dir_abs.display()
            ))
        })?;
    }

    // C `get_seccomp_receiver_fd` / `setup_seccomp` notify wiring.
    let (seccomp_receiver, own_seccomp_receiver, plugins_for_wait) = open_seccomp_notify_fds(
        prepared.container.spec.annotations.as_ref(),
        seccomp_cfg.and_then(|s| s.listener_path.as_deref()),
    )?;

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
    if let Some(ref rl) = prepared.container.spec.process.as_ref().and_then(|p| p.rlimits.as_ref())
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
    libcrun_sys::block_all_signals().map_err(|e| Error::Message(format!("block signals: {e}")))?;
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

    let (fork_result, joined_cgroup) =
        clone3_or_fork(cgroup_fd).map_err(|e| Error::Message(format!("clone3/fork: {e}")))?;
    drop(cgroup_file);

    match fork_result {
        ForkResult::Parent(child) => {
            // Keep signals blocked; `wait_container_exit*` drains via signalfd
            // (C `wait_for_process`).
            drop(state_dir_fd);
            drop(rootfs_fd);
            drop(mount_fd_child);
            drop(seccomp_receiver);
            // Child inherited a duplicate; parent no longer needs the client.
            drop(console_client);
            let intermediate_pid = child.as_raw_nonzero().get() as i64;
            // On any failure after fork, kill the container init so it cannot
            // keep the caller's stdout pipe open (hangs `run` / test harnesses
            // after a failed prestart hook). Track the init pid separately —
            // `sync_init_pid` is unlinked before hooks run.
            let init_pid_slot = std::cell::Cell::new(Some(intermediate_pid));
            // Captured for C `cleanup_watch` OOM detection after a failed create.
            let cgroup_path_slot = std::cell::Cell::new(pre_path.clone().unwrap_or_default());
            let parent_result = (|| -> Result<CreateResult> {
                let parent_console = console_pair.map(|(a, b)| {
                    drop(b);
                    a
                });
                if need_userns {
                    wait_for_file(&sync_userns, child, 30)?;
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
                        use std::os::unix::fs::chown;
                        let _ = chown(&state_dir_abs, Some(u), Some(g));
                        if let Ok(entries) = fs::read_dir(&state_dir_abs) {
                            for ent in entries.flatten() {
                                let _ = chown(ent.path(), Some(u), Some(g));
                            }
                        }
                    }
                    fs::write(&sync_maps, b"ok")?;
                    let _ = fs::remove_file(&sync_userns);
                }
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
                        // C `maybe_get_idmapped_mount` opens `/proc/<init>/ns/user`.
                        // Join-userns (path) needs the same parent prepare as NEWUSER.
                        Some(intermediate_pid as i32),
                        in_userns,
                    );
                    let how_many = fds.iter().filter(|f| f.is_some()).count() as u32;
                    libcrun_sys::rustix::io::write(parent_sock.as_fd(), &how_many.to_le_bytes())
                        .map_err(|e| Error::Message(format!("send mount fd count: {e}")))?;
                    for (i, fd) in fds.into_iter().enumerate() {
                        if let Some(fd) = fd {
                            libcrun_sys::send_fd(
                                parent_sock.as_fd(),
                                fd.as_raw_fd(),
                                &(i as u32).to_le_bytes(),
                            )
                            .map_err(|e| Error::Message(format!("send mount fd `{i}`: {e}")))?;
                        }
                    }
                }

                // When a pidns fork is required, the intermediate writes the real
                // init pid and `_exit`s; with `PR_SET_CHILD_SUBREAPER` the runtime
                // adopts init and waits on it (C `libcrun_container_run_internal`).
                let pid = if do_pidns_fork {
                    wait_for_file_opts(&sync_init_pid, child, 60, true)?;
                    let raw = fs::read_to_string(&sync_init_pid)
                        .map_err(|e| Error::Message(format!("read init-pid: {e}")))?;
                    let init = raw
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| Error::Message(format!("invalid init-pid `{raw}`")))?;
                    let init_pid = libcrun_sys::rustix::process::Pid::from_raw(init as i32)
                        .ok_or_else(|| Error::Message("invalid init pid".into()))?;
                    // Reap the intermediate so init is adopted by our subreaper.
                    let _ = libcrun_sys::waitpid_ignore_stopped(
                        Some(child),
                        libcrun_sys::rustix::process::WaitOptions::empty(),
                    );
                    // Wait until pivot is done so we can move the init into its
                    // cgroup before it unshares CLONE_NEWCGROUP.
                    wait_for_file(&sync_cgroup_ready, init_pid, 60)?;
                    let _ = fs::remove_file(&sync_init_pid);
                    init_pid_slot.set(Some(init));
                    init
                } else {
                    wait_for_file(&sync_cgroup_ready, child, 60)?;
                    intermediate_pid
                };
                let wait_pid = pid;
                let sync_wait_pid = libcrun_sys::rustix::process::Pid::from_raw(pid as i32)
                    .ok_or_else(|| Error::Message("invalid wait pid".into()))?;

                let terminal_master = if let Some(ref sock) = parent_console {
                    Some(
                        libcrun_sys::recv_fd(sock.as_fd())
                            .map_err(|e| Error::Message(format!("recv console fd: {e}")))?,
                    )
                } else {
                    None
                };

                let linux = prepared.container.spec.linux.as_ref();
                let resources = linux.and_then(|l| l.resources.as_ref());
                let cgroups_path = linux.and_then(|l| l.cgroups_path.as_deref());

                let (mut cgroup_path, scope) = if force_no_cgroup {
                    (String::new(), String::new())
                } else if systemd_cgroup {
                    let subgroup = crate::annotations::systemd_subgroup(
                        prepared.container.spec.annotations.as_ref(),
                    );
                    let st = crun_cgroup::enter_systemd(
                        &prepared.id,
                        cgroups_path,
                        pid as i32,
                        resources,
                        false,
                        subgroup,
                        prepared.container.spec.annotations.as_ref(),
                        Some(ctx.store().run_dir.as_path()),
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    (st.path, st.scope)
                } else {
                    let path = if let Some(ref p) = pre_path {
                        if joined_cgroup && !do_pidns_fork {
                            if let Some(res) = resources {
                                let _ = crun_cgroup::update_cgroup_resources(p, res);
                            }
                            p.clone()
                        } else {
                            crun_cgroup::enter_cgroup_optional_ex(
                                &prepared.id,
                                cgroups_path,
                                pid as i32,
                                resources,
                                false,
                            )
                            .map_err(|e| Error::Message(e.to_string()))?
                        }
                    } else {
                        crun_cgroup::enter_cgroup_optional_ex(
                            &prepared.id,
                            cgroups_path,
                            pid as i32,
                            resources,
                            joined_cgroup && !do_pidns_fork,
                        )
                        .map_err(|e| Error::Message(e.to_string()))?
                    };
                    (path, String::new())
                };
                // Tell the child it is in the container cgroup (or that cgroup
                // setup was skipped) so it can safely unshare NEWCGROUP.
                fs::write(&sync_cgroup_done, b"ok").map_err(|e| {
                    Error::Message(format!("write cgroup-done: {e}"))
                })?;
                let _ = fs::remove_file(&sync_cgroup_ready);

                // C `set_scheduler` after cgroup enter / before prestart: by this
                // point `pid` is always the real init (parent waited on
                // `init-pid` when a pidns intermediate forked). Matches C's
                // non-delayed path; delayed C path sets scheduler after the
                // late fork — same pid here.
                if let Some(ref process) = prepared.container.spec.process {
                    crun_linux::set_scheduler(pid as i32, process)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    crun_linux::reset_cpu_affinity(Some(sync_wait_pid))
                        .map_err(|e| Error::Message(format!("reset cpu affinity: {e}")))?;
                    crun_linux::set_io_priority(pid as i32, process)
                        .map_err(|e| Error::Message(e.to_string()))?;
                }

                wait_for_file(&sync_ok, sync_wait_pid, 60)?;

                if let Some(delegated) = crun_cgroup::apply_delegate_cgroup(
                    pid as i32,
                    &cgroup_path,
                    crate::annotations::delegate_cgroup(
                        prepared.container.spec.annotations.as_ref(),
                    ),
                )
                .map_err(|e| Error::Message(e.to_string()))?
                {
                    cgroup_path = delegated;
                }
                cgroup_path_slot.set(cgroup_path.clone());

                // C `chown_cgroups` after enter (unified + userns mapped root).
                if need_userns && !cgroup_path.is_empty() {
                    let linux = prepared.container.spec.linux.as_ref();
                    let uids = linux.and_then(|l| l.uid_mappings.as_deref()).unwrap_or(&[]);
                    let gids = linux.and_then(|l| l.gid_mappings.as_deref()).unwrap_or(&[]);
                    let root_uid = uids
                        .iter()
                        .find(|m| m.container_id.unwrap_or(u32::MAX) == 0)
                        .and_then(|m| m.host_id)
                        .unwrap_or(prepared.container.host_uid);
                    let root_gid = gids
                        .iter()
                        .find(|m| m.container_id.unwrap_or(u32::MAX) == 0)
                        .and_then(|m| m.host_id)
                        .unwrap_or(prepared.container.host_gid);
                    if let Ok(crun_cgroup::CgroupMode::Unified) = crun_cgroup::cgroup_mode() {
                        let _ = crun_cgroup::chown_cgroups(&cgroup_path, root_uid, root_gid);
                    }
                }

                if let Some(devices) = linux.and_then(|l| l.net_devices.as_ref()) {
                    crun_linux::move_network_devices(devices, pid as i32)
                        .map_err(|e| Error::Message(e.to_string()))?;
                }

                crun_linux::apply_intelrdt(
                    &prepared.id,
                    linux.and_then(|l| l.intel_rdt.as_ref()),
                    pid as i32,
                    crun_linux::IntelRdtActions::CREATE_UPDATE_MOVE,
                )
                .map_err(|e| Error::Message(e.to_string()))?;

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

                let starttime = read_pid_stat(pid)
                    .map(|s| {
                        if s.starttime == 0 {
                            u64::MAX
                        } else {
                            s.starttime
                        }
                    })
                    .unwrap_or(u64::MAX);
                let external_descriptors = crun_linux::save_external_descriptors().ok();
                // Without CLONE_NEWNS the child bind-mounted rootfs in the host
                // mntns; record the mount id so delete can detach it safely.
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
                let _ = crun_linux::handle_pidfd_receiver(
                    pid as i32,
                    prepared.container.spec.annotations.as_ref(),
                );
                let _ = fs::remove_file(&sync_ok);
                let _ = fs::remove_file(&sync_maps);

                // C: receive NEW_LISTENER fd over the plugin socketpair.
                let seccomp_notify = if let Some(own) = own_seccomp_receiver {
                    match libcrun_sys::recv_fd(own.as_fd()) {
                        Ok(fd) => Some(fd),
                        Err(e) => {
                            return Err(Error::Message(format!("receive seccomp notify fd: {e}")));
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
                    for raw in [init_pid_slot.get(), Some(intermediate_pid)]
                        .into_iter()
                        .flatten()
                    {
                        if let Some(p) = libcrun_sys::rustix::process::Pid::from_raw(raw as i32) {
                            let _ = libcrun_sys::rustix::process::kill_process(
                                p,
                                libcrun_sys::rustix::process::Signal::KILL,
                            );
                            let _ = libcrun_sys::waitpid_ignore_stopped(
                                Some(p),
                                libcrun_sys::rustix::process::WaitOptions::empty(),
                            );
                        }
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
            let child_console = console_pair.map(|(a, b)| {
                drop(a);
                b
            });
            let child_result = (|| -> Result<()> {
                // C entrypoint `unblock_signals` once the init process is running.
                libcrun_sys::unblock_all_signals()
                    .map_err(|e| Error::Message(format!("unblock signals: {e}")))?;
                // C `set_init_non_dumpable` before joining any namespace.
                crun_linux::set_init_non_dumpable()
                    .map_err(|e| Error::Message(e.to_string()))?;
                drop(mount_fd_parent);
                // Prefer a stable absolute path for bind/propagation. Using
                // `.` after fchdir makes `mount(MS_PRIVATE)` return EINVAL on
                // some kernels (cwd still names the pre-mount dentry). When
                // CLONE_INTO_CGROUP hides the host path, address the O_PATH
                // inode via `/proc/self/fd/N` instead.
                let rootfs_path = if rootfs_abs.exists() {
                    rootfs_abs.clone()
                } else if rootfs_rel.exists() {
                    std::env::current_dir()
                        .map(|cwd| cwd.join(&rootfs_rel))
                        .unwrap_or_else(|_| rootfs_rel.clone())
                } else {
                    libcrun_sys::rustix::process::fchdir(&rootfs_fd)
                        .map_err(|e| Error::Message(format!("fchdir rootfs fd: {e}")))?;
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
                    let fd = openat(
                        &state_dir_fd,
                        name,
                        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
                        Mode::from_raw_mode(0o600),
                    )
                    .map_err(|e| Error::Message(format!("open state `{name}`: {e}")))?;
                    rwrite(&fd, data)
                        .map_err(|e| Error::Message(format!("write state `{name}`: {e}")))?;
                    Ok(())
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
                            Error::Message(format!("open delayed pidns `{path}`: {e}"))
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
                // Track for the delayed-fork gate (C `delayed_pidns_fork`); full
                // parent pid=0 sync still deferred, but skip early fork when
                // proc was fully pre-opened and `should_delay_pidns`.
                let delayed_pidns_fork = delay_pidns && pidns_proc_all_opened;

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

                notify_handler(crate::ConfigurePhase::BeforeUserns, &rootfs_path)?;
                if need_userns {
                    unshare_namespaces(clone_flags::NEWUSER)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    fs::write(&sync_userns, b"ok")?;
                    // Wait for parent to write id maps.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    while !sync_maps.exists() {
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
                // Receive parent-prepared bind mount fds (C `receive_mounts`).
                let mut preopened_mounts: Vec<Option<OwnedFd>> = Vec::new();
                if let Some(child_sock) = mount_fd_child {
                    use libcrun_sys::rustix::io::read as rread;
                    let mut count_buf = [0u8; 4];
                    let mut got = 0usize;
                    while got < 4 {
                        let n = rread(child_sock.as_fd(), &mut count_buf[got..])
                            .map_err(|e| Error::Message(format!("recv mount fd count: {e}")))?;
                        if n == 0 {
                            return Err(Error::Message(
                                "recv mount fd count: unexpected EOF".into(),
                            ));
                        }
                        got += n;
                    }
                    let how_many = u32::from_le_bytes(count_buf) as usize;
                    let n_mounts = prepared
                        .container
                        .spec
                        .mounts
                        .as_ref()
                        .map(|m| m.len())
                        .unwrap_or(0);
                    preopened_mounts.resize_with(n_mounts, || None);
                    for _ in 0..how_many {
                        let mut idx_buf = [0u8; 4];
                        let (fd, nbytes) =
                            libcrun_sys::recv_fd_payload(child_sock.as_fd(), &mut idx_buf)
                                .map_err(|e| Error::Message(format!("recv mount fd: {e}")))?;
                        if nbytes < 4 {
                            return Err(Error::Message(
                                "recv mount fd: short index payload".into(),
                            ));
                        }
                        let idx = u32::from_le_bytes(idx_buf) as usize;
                        let fd = fd.ok_or_else(|| {
                            Error::Message("recv mount fd: missing SCM_RIGHTS".into())
                        })?;
                        if idx < preopened_mounts.len() {
                            preopened_mounts[idx] = Some(fd);
                        }
                    }
                }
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

                crun_linux::configure_network(created_netns)
                    .map_err(|e| Error::Message(e.to_string()))?;

                // Early pidns fork (C `must_fork` when the join/create cannot be
                // delayed): unshare/setns(NEWPID) only affects children, so fork
                // before `do_mounts` and mount proc as pid 1. When
                // `delay_pidns_join` or C `delayed_pidns_fork` (proc fully
                // pre-opened), skip here — late fork after pivot writes
                // `init-pid` (parent already waits for that before cgroup).
                let mut did_early_pidns_fork = false;
                let want_early_pidns_fork =
                    do_pidns_fork && !delay_pidns_join && !delayed_pidns_fork;
                if want_early_pidns_fork {
                    match fork().map_err(|e| Error::Message(format!("pidns fork: {e}")))? {
                        ForkResult::Parent(init) => {
                            let init_i = i64::from(init.as_raw_nonzero().get());
                            write_state("init-pid", format!("{init_i}").as_bytes())?;
                            // C `_safe_exit` — must not run atexit/Drop after fork.
                            libcrun_sys::exit_immediately(0);
                        }
                        ForkResult::Child => {
                            did_early_pidns_fork = true;
                        }
                    }
                }

                // C `libcrun_set_sysctl` runs in `container_init_setup` before
                // mounts/pivot so `/proc/sys` is still the live (writable) proc;
                // maskedPaths later bind-mounts `/proc/sys` read-only.
                if let Some(ref linux) = prepared.container.spec.linux
                    && let Some(ref sysctl) = linux.sysctl
                {
                    let namespaces_for_sysctl =
                        specs.iter().fold(0_u64, |acc, s| acc | s.flags);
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
                let has_mnt = want_newns
                    || has_oci_mounts
                    || specs
                        .iter()
                        .any(|s| s.type_name == "mount" && s.path.is_none());
                let host_mntns = has_mnt && !want_newns;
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
                let mount_opts = {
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
                        cgroup_subsystem_mounts: &cgroup_subsystem_mounts,
                        has_sys_fs_cgroup_mount,
                        sys_fs_cgroup_readonly,
                        remounts: Some(&remount_queue),
                    }
                };
                if has_mnt {
                    notify_handler(crate::ConfigurePhase::BeforeMounts, &rootfs_path)?;
                    // C `setup_mount_namespace`: unshare NEWNS (or host_mntns
                    // slave+bind), then bind-mount the rootfs onto itself.
                    let root = rootfs_path.to_string_lossy().into_owned();
                    if want_newns {
                        unshare_namespaces(clone_flags::NEWNS)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        // C classic path: apply `rootfsPropagation` to `/`, then
                        // bind the rootfs as PRIVATE (shared rootfs binds break pivot).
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
                        crun_linux::mount_set_propagation("/", rootfs_prop)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        crun_linux::make_parent_mount_private(rootfs_path.as_path())
                            .map_err(|e| Error::Message(e.to_string()))?;
                    } else {
                        // C host_mntns: slave the rootfs so the bind does not
                        // tuck under a shared parent (EINVAL if not a mount).
                        let _ = crun_linux::mount_set_propagation(&root, crun_linux::ms::SLAVE);
                    }
                    // C: `MS_BIND | MS_REC | MS_PRIVATE` (rprivate) on the
                    // rootfs self-bind so the mount is detached from host peers.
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
                    if let Some(ref mounts) = prepared.container.spec.mounts {
                        let linux = prepared.container.spec.linux.as_ref();
                        // C premount: fsopen non-bind mounts (overlay, …) while
                        // host paths in options are still reachable.
                        if preopened_mounts.len() < mounts.len() {
                            preopened_mounts.resize_with(mounts.len(), || None);
                        }
                        // Merge chroot-isolated pidns proc fds (C `mount_fds`).
                        for (i, fd) in pidns_proc_fds.drain(..) {
                            if i < preopened_mounts.len() {
                                preopened_mounts[i] = Some(fd);
                            }
                        }
                        crun_linux::premount_fill_fds(
                            &rootfs_path,
                            mounts,
                            &mut preopened_mounts,
                        );
                        // C: fsopen remaining proc holes so move_mount keeps
                        // config order under delayed pidns / userns.
                        crun_linux::premount_proc_fds(mounts, &mut preopened_mounts);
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
                    setup_devices(
                        &rootfs_path,
                        linux.and_then(|l| l.devices.as_deref()),
                        in_userns,
                        pre_dir,
                        mount_dev_from_host,
                        wants_tty,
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
                    // reapplied after deferred proc mounts below.
                    // C `get_shared_empty_dir_cached` uses `<run_dir>/.empty-directory`.
                    let shared_empty = ctx.store().ensure_shared_empty_directory().ok();
                    apply_masked_and_readonly_paths(
                        &rootfs_path,
                        linux.and_then(|l| l.masked_paths.as_deref()),
                        linux.and_then(|l| l.readonly_paths.as_deref()),
                        shared_empty.as_deref(),
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    // C `do_finalize_notify_socket`: open_tree host notify dir,
                    // move_mount onto rootfs/$NOTIFY_SOCKET, then MS_REC|PRIVATE
                    // so the clone is not still a shared peer of the host.
                    if let (Some(host), Some(dest)) =
                        (notify_host_dir.as_ref(), notify_mount_dest.as_ref())
                    {
                        finalize_notify_socket_mount(&rootfs_path, host, dest)?;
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
                        let _ =
                            remount_queue
                                .borrow_mut()
                                .schedule_or_do(path.as_ref(), flags, true);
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
                        crate::hooks::run_named_hooks_with_output(
                            prepared.container.spec.hooks.as_ref(),
                            "createContainer",
                            false,
                            Some(prepared.bundle.as_path()),
                            &hook_stdin,
                            hooks_out.as_ref(),
                            hooks_err.as_ref(),
                        )?;
                    }
                    // host_mntns / userns: chroot. `--no-pivot`: C move_root.
                    // Else classic pivot_root.
                    let mode = if host_mntns || in_userns {
                        PivotMode::Chroot
                    } else if no_pivot {
                        PivotMode::MoveRoot
                    } else {
                        PivotMode::Pivot
                    };
                    do_pivot_root_with_mode(&rootfs_path, mode)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    // C `libcrun_finalize_mounts`: after pivot, apply
                    // `linux.rootfsPropagation` on `/` (default rprivate).
                    if want_newns {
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
                        crate::hooks::run_named_hooks_with_output(
                            prepared.container.spec.hooks.as_ref(),
                            "createContainer",
                            false,
                            Some(prepared.bundle.as_path()),
                            &hook_stdin,
                            hooks_out.as_ref(),
                            hooks_err.as_ref(),
                        )?;
                    }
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

                // setns/unshare(NEWPID) only affects children — fork so init is in the pidns
                // (skipped when we already forked before mounts for userns+join).
                if do_pidns_fork && !did_early_pidns_fork {
                    match fork().map_err(|e| Error::Message(format!("pidns fork: {e}")))? {
                        ForkResult::Parent(init) => {
                            let init_i = i64::from(init.as_raw_nonzero().get());
                            write_state("init-pid", format!("{init_i}").as_bytes())?;
                            // C `_safe_exit` — must not run atexit/Drop after fork.
                            libcrun_sys::exit_immediately(0);
                        }
                        ForkResult::Child => {}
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
                    // mounts including proc, then maskedPaths).
                    let linux = prepared.container.spec.linux.as_ref();
                    let shared_empty = ctx.store().ensure_shared_empty_directory().ok();
                    apply_masked_and_readonly_paths(
                        std::path::Path::new("/"),
                        linux.and_then(|l| l.masked_paths.as_deref()),
                        linux.and_then(|l| l.readonly_paths.as_deref()),
                        shared_empty.as_deref(),
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                }

                // C `finalize_mounts` after pivot — apply queued RDONLY remounts
                // via kept O_PATH fds (mount_setattr) with mount(2) fallback.
                if has_mnt {
                    let queue = remount_queue.replace(crun_linux::RemountQueue::new());
                    let _ = queue.finalize();
                }

                if let Some(ref hostname) = prepared.container.spec.hostname {
                    libcrun_sys::rustix::system::sethostname(hostname.as_bytes())
                        .map_err(|e| Error::Message(format!("set hostname `{hostname}`: {e}")))?;
                }
                if let Some(ref domainname) = prepared.container.spec.domainname {
                    libcrun_sys::rustix::system::setdomainname(domainname.as_bytes()).map_err(
                        |e| Error::Message(format!("set domainname `{domainname}`: {e}")),
                    )?;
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
                libcrun_sys::rustix::process::setsid()
                    .map_err(|e| Error::Message(format!("setsid: {e}")))?;

                let mut process = prepared
                    .container
                    .spec
                    .process
                    .clone()
                    .ok_or_else(|| Error::Message("spec missing process".into()))?;

                if let Some(master) =
                    crun_linux::set_terminal(&process).map_err(|e| Error::Message(e.to_string()))?
                {
                    if let Some(ref sock) = console_client {
                        // Parent opened this FD before clone (C setup_console_socket).
                        crun_linux::send_master_on_console_fd(&master, sock)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    } else if let Some(ref sock) = child_console {
                        libcrun_sys::send_fd(sock.as_fd(), master.as_raw_fd(), &[])
                            .map_err(|e| Error::Message(format!("send console fd: {e}")))?;
                    } else {
                        use libcrun_sys::rustix::io::{FdFlags, fcntl_setfd};
                        fcntl_setfd(&master, FdFlags::empty())
                            .map_err(|e| Error::Message(format!("fcntl master: {e}")))?;
                        std::mem::forget(master);
                    }
                }

                // Ask the parent to move us into the container cgroup (and apply
                // resources) before unshare(NEWCGROUP), so the cgroup ns roots
                // on the limited cgroup — required when CLONE_INTO_CGROUP was
                // skipped (nested Docker).
                write_state("cgroup-ready", b"ok")?;
                // Post-pivot: only state_dir_fd can see the sync files.
                let deadline =
                    std::time::Instant::now() + std::time::Duration::from_secs(60);
                loop {
                    match openat(
                        &state_dir_fd,
                        "cgroup-done",
                        OFlags::RDONLY | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(fd) => {
                            drop(fd);
                            let _ = libcrun_sys::rustix::fs::unlinkat(
                                &state_dir_fd,
                                "cgroup-done",
                                libcrun_sys::rustix::fs::AtFlags::empty(),
                            );
                            break;
                        }
                        Err(_) if std::time::Instant::now() > deadline => {
                            return Err(Error::Message(
                                "timed out waiting for cgroup-done".into(),
                            ));
                        }
                        Err(_) => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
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

                // C `container_init_setup`: final chdir + find_executable before
                // create-ready sync so missing cwd/argv0 fail create with ENOENT
                // (podman maps that to exit 127), not a post-create init exit 1.
                {
                    let process = prepared
                        .container
                        .spec
                        .process
                        .as_ref()
                        .ok_or_else(|| Error::Message("spec missing process".into()))?;
                    let cwd = process.cwd.as_deref().unwrap_or("/");
                    crun_linux::safe_chdir(cwd).map_err(|e| Error::Message(e.to_string()))?;
                    let args = process
                        .args
                        .as_ref()
                        .filter(|a| !a.is_empty())
                        .ok_or_else(|| Error::Message("process.args is empty".into()))?;
                    let custom_handler =
                        ctx.configure_handler(prepared.container.spec.annotations.as_ref(), Some(args.as_slice()))?;
                    if custom_handler.is_none() {
                        let path_env = process.env.as_ref().and_then(|env| {
                            env.iter().find_map(|kv| kv.strip_prefix("PATH="))
                        });
                        crun_utils::find_executable(&args[0], Some(cwd), path_env).map_err(
                            |e| Error::Message(e.to_string()),
                        )?;
                    }
                }

                // C `apply_security_settings` before the exec fifo so a paused
                // init already shows the final uid/caps (M3.10.1). Scheduler /
                // io_priority were set by the parent after cgroup enter (b38).
                // C: LSM → chown stdio → (seccomp if !NNP) → set_caps; setgroups
                // earlier in init — apply here immediately before set_caps.
                crun_linux::apply_process_lsm(&process, false)
                    .map_err(|e| Error::Message(e.to_string()))?;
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

                // C `setup_environment` (+ LISTEN_PID / NOTIFY_SOCKET) before
                // umask/seccomp/caps so a paused init and startContainer hooks
                // see the container environ via `/proc/self/environ`.
                crun_linux::setup_environment(
                    &mut process,
                    uid,
                    preserve_fds,
                    notify_env.as_deref(),
                )
                .map_err(|e| Error::Message(e.to_string()))?;

                // C `mark_or_close_fds_ge_than(..., false)` before
                // `apply_security_settings` — CLOEXEC while syscalls are still
                // unrestricted (post-fifo close is best-effort under seccomp).
                let _ = crun_linux::close_preserved_fds(preserve_fds, false);
                // C umask immediately before `apply_security_settings`.
                {
                    let umask_bits = process
                        .user
                        .as_ref()
                        .and_then(|u| u.umask)
                        .unwrap_or(0o022);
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
                let self_pid = libcrun_sys::rustix::process::getpid()
                    .as_raw_nonzero()
                    .get();
                let bundle_s = prepared.bundle.to_string_lossy();
                let no_new_privs = process.no_new_privileges.unwrap_or(false);
                let mut seccomp_receiver = seccomp_receiver;
                let seccomp_listener =
                    |receiver: Option<&std::os::fd::OwnedFd>| -> Result<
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
                                pid: self_pid,
                                receiver_fd: fd.as_raw_fd(),
                            })),
                            (Some(path), None) => Err(Error::Message(format!(
                                "seccomp listenerPath `{path}` set but receiver fd missing"
                            ))),
                            _ => Ok(None),
                        }
                    };
                // Pre-open create-sync and exec.fifo while still privileged —
                // after `apply_process_security` the container uid cannot
                // create/lookup under the host-owned state dir (C keeps open
                // sync/fifo fds across setuid). Open the fifo RDWR so the open
                // does not block on `start`, and so a later read waits for a
                // writer (Linux returns EOF on an O_RDONLY|O_NONBLOCK fifo
                // that never had a writer — which skipped the start barrier).
                let sync_fd = openat(
                    &state_dir_fd,
                    "create-sync",
                    OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|e| Error::Message(format!("open state `create-sync`: {e}")))?;
                let fifo_rd = openat(
                    &state_dir_fd,
                    "exec.fifo",
                    OFlags::RDWR | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| Error::Message(format!("open exec.fifo: {e}")))?;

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

                crun_linux::apply_process_security(&process)
                    .map_err(|e| Error::Message(e.to_string()))?;

                rwrite(&sync_fd, b"ok")
                    .map_err(|e| Error::Message(format!("write state `create-sync`: {e}")))?;
                drop(sync_fd);

                let mut buf = [0_u8; 1];
                let _ = libcrun_sys::rustix::io::read(&fifo_rd, &mut buf);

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
                    // C passes status "created" for startContainer (OCI state
                    // before the process is considered running).
                    let hook_stdin = crate::hooks::hook_state_json(
                        &prepared.container.spec,
                        &prepared.id,
                        i64::from(self_pid),
                        &prepared.bundle.to_string_lossy(),
                        "created",
                    );
                    crate::hooks::run_named_hooks_with_output(
                        prepared.container.spec.hooks.as_ref(),
                        "startContainer",
                        false,
                        None,
                        &hook_stdin,
                        hooks_out.as_ref(),
                        hooks_err.as_ref(),
                    )?;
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
                    // C handler path: re-apply LSM with now=true before run_func.
                    crun_linux::apply_process_lsm(&process, true)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    let closed = handler
                        .close_fds(preserve_fds)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    if !closed {
                        crun_linux::close_preserved_fds(preserve_fds, false)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        crun_linux::close_preserved_fds(preserve_fds, true)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    let args = process.args.clone().unwrap_or_default();
                    let pathname = args.first().cloned().unwrap_or_default();
                    handler.run(&pathname, &args).map_err(|e| {
                        Error::Message(format!(
                            "exec container process failed with handler as `{}`: {e}",
                            handler.name()
                        ))
                    })
                } else {
                    // C: CLOEXEC pass earlier; final close after seccomp is
                    // best-effort (filter may block close_range /proc walks).
                    let _ = crun_linux::close_preserved_fds(preserve_fds, false);
                    let _ = crun_linux::close_preserved_fds(preserve_fds, true);
                    exec_process_with_options(
                        &process,
                        prepared.container.spec.annotations.as_ref(),
                        ExecProcessOptions {
                            security_already_applied: true,
                        },
                    )
                    .map_err(|e| Error::Message(e.to_string()))
                }
            })();
            if let Err(e) = child_result {
                // C sync_socket_write_error → parent; stderr fallback so podman
                // can classify ENOENT (`no such file or directory`) → exit 127.
                eprintln!("{e}");
                std::process::exit(1);
            }
            std::process::exit(0);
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

/// Wait for container init `pid` and return its exit code (signal → 128+sig).
///
/// While waiting, forward asynchronous signals to the container init via
/// signalfd (C `wait_for_process` in `container.c`).
#[cfg(target_os = "linux")]
#[allow(dead_code)] // used by non-detach helpers / future wait paths
fn wait_container_exit(pid: i64) -> Result<i32> {
    wait_for_process(
        pid,
        false,
        None,
        None,
        None,
        crun_seccomp::NotifyLoadConf::default(),
    )
}

/// C `wait_for_process`: epoll over signalfd (+ optional notify / seccomp).
#[cfg(target_os = "linux")]
fn wait_for_process(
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

    libcrun_sys::block_all_signals().map_err(|e| Error::Message(format!("block signals: {e}")))?;
    let sfd =
        libcrun_sys::create_signalfd().map_err(|e| Error::Message(format!("signalfd: {e}")))?;
    // Forward async signals via handlers (unblocks USR1/INT/…); SIGCHLD stays
    // on the signalfd for the wait loop.
    libcrun_sys::install_signal_forwarder(pid as i32)
        .map_err(|e| Error::Message(format!("signal forwarder: {e}")))?;

    let mut seccomp_ctx = match plugins.as_deref() {
        Some(spec) if !spec.is_empty() && seccomp_notify.is_some() => Some(
            crun_seccomp::load_notify_plugins(spec, &conf)
                .map_err(|e| Error::Message(format!("load seccomp notify plugins: {e}")))?,
        ),
        _ => None,
    };

    if let Some(ref sock) = notify_sock {
        sock.set_nonblocking(true)
            .map_err(|e| Error::Message(format!("notify socket nonblocking: {e}")))?;
    }

    let epoll_fd = epoll::create(CreateFlags::CLOEXEC)
        .map_err(|e| Error::Message(format!("epoll_create1: {e}")))?;
    epoll::add(
        &epoll_fd,
        &sfd,
        EventData::new_u64(EV_SIGNAL),
        EventFlags::IN,
    )
    .map_err(|e| Error::Message(format!("epoll_ctl signalfd: {e}")))?;
    if let Some(ref sock) = notify_sock {
        epoll::add(
            &epoll_fd,
            sock,
            EventData::new_u64(EV_NOTIFY),
            EventFlags::IN,
        )
        .map_err(|e| Error::Message(format!("epoll_ctl notify: {e}")))?;
    }
    if let Some(ref fd) = seccomp_notify {
        epoll::add(
            &epoll_fd,
            fd,
            EventData::new_u64(EV_SECCOMP),
            EventFlags::IN,
        )
        .map_err(|e| Error::Message(format!("epoll_ctl seccomp: {e}")))?;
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
                Err(e) => return Err(Error::Message(format!("waitpid: {e}"))),
            }
        }
        Ok(false) => {}
        Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => {}
        Err(e) => return Err(Error::Message(format!("waitpid: {e}"))),
    }

    let mut event_list = Vec::with_capacity(4);
    loop {
        epoll_wait(&epoll_fd, spare_capacity(&mut event_list), None)
            .map_err(|e| Error::Message(format!("epoll_wait: {e}")))?;
        for event in event_list.drain(..) {
            match event.data.u64() {
                EV_SIGNAL => {
                    let signo = libcrun_sys::read_signalfd_signo(&sfd)
                        .map_err(|e| Error::Message(format!("read signalfd: {e}")))?;
                    // Match C: act on raw `ssi_signo` (not only rustix-named signals).
                    if signo == libcrun_sys::signal_number::CHLD {
                        match libcrun_sys::reap_subprocesses(&mut main, &mut exit_code) {
                            Ok(true) => return Ok(exit_code),
                            Ok(false) => {}
                            Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => {}
                            Err(e) => return Err(Error::Message(format!("waitpid: {e}"))),
                        }
                    } else if signo == libcrun_sys::signal_number::WINCH {
                        // Terminal resize handled when a pty is present.
                    } else if let Some(target) = main {
                        if let Err(e) = libcrun_sys::kill_raw(target, signo as i32) {
                            eprintln!(
                                "crun: forward signal {signo} to {}: {e}",
                                target.as_raw_nonzero()
                            );
                        }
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
fn wait_container_exit_maybe_tty(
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
fn notify_load_conf(ctx: &RuntimeContext, id: &str, bundle: &str) -> crun_seccomp::NotifyLoadConf {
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
fn open_seccomp_notify_fds(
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
        .map_err(|e| Error::Message(format!("create seccomp plugin socket pair: {e}")))?;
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
    let fd = libcrun_sys::connect_unix_stream(&path)
        .map_err(|e| Error::Message(format!("open seccomp receiver `{path}`: {e}")))?;
    Ok((Some(fd), None, None))
}

/// C `do_finalize_notify_socket` — move a cloned notify dir into the rootfs and
/// detach it from the host peer group (`MS_REC|MS_PRIVATE`).
#[cfg(target_os = "linux")]
fn finalize_notify_socket_mount(
    rootfs: &Path,
    host_notify_dir: &Path,
    container_notify_socket: &str,
) -> Result<()> {
    let rel = container_notify_socket.trim_start_matches('/');
    if !rel.is_empty() {
        crun_utils::safe_ensure_directory_under(
            rootfs,
            rel,
            libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o755),
        )
        .map_err(|e| Error::Message(format!("mkdir notify mount `{rel}`: {e}")))?;
    }
    let target = rootfs.join(rel);
    let target_s = target.to_string_lossy();
    let host_s = host_notify_dir.to_string_lossy();

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        // Prefer open_tree + move_mount (C), then force private propagation.
        match crun_linux::get_bind_mount(None, host_s.as_ref(), true, false, false, 0) {
            Ok(tree) => {
                use libcrun_sys::rustix::fs::{Mode, OFlags, open};
                use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};
                let target_fd = open(
                    &target,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    Error::Message(format!("open notify target `{}`: {e}", target.display()))
                })?;
                move_mount(
                    tree.as_fd(),
                    "",
                    target_fd.as_fd(),
                    "",
                    MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH
                        | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
                )
                .map_err(|e| {
                    Error::Message(format!("move_mount notify to `{}`: {e}", target.display()))
                })?;
                crun_linux::apply_propagation_flags(
                    target_s.as_ref(),
                    Some(target_fd.as_fd()),
                    crun_linux::ms::REC | crun_linux::ms::PRIVATE,
                )
                .map_err(|e| Error::Message(format!("set notify mount private: {e}")))?;
                return Ok(());
            }
            Err(_) => {
                // ENOSYS/EPERM → classic bind + private (C fallback).
            }
        }
    }

    let bind = crun_linux::ParsedMountOptions {
        flags: crun_linux::ms::BIND | crun_linux::ms::REC,
        propagation: crun_linux::ms::REC | crun_linux::ms::PRIVATE,
        ..crun_linux::ParsedMountOptions::default()
    };
    crun_linux::mount_bind(host_s.as_ref(), target_s.as_ref(), &bind)
        .map_err(|e| Error::Message(format!("bind notify socket dir: {e}")))?;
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
    let sock = std::os::unix::net::UnixDatagram::bind(path)
        .map_err(|e| Error::Message(format!("bind notify socket `{}`: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o777));
    }
    Ok(Some(sock))
}

fn validate_terminal_options(ctx: &RuntimeContext, prepared: &PreparedCreate) -> Result<()> {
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
    // Non-detach `run` can use an internal socketpair; create/detach need the socket.
    if ctx.detach {
        return Err(Error::Message(
            "use --console-socket with --detach when a terminal is used".into(),
        ));
    }
    Ok(())
}
