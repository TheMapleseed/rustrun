//! Container create: fork, namespaces, mounts, pivot, wait for start, exec.

use std::fs;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use crate::container_api::Container;
use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;
use crate::status::{StatusError, create_exec_fifo};

#[cfg(target_os = "linux")]
use crate::status::{StatusFile, exec_fifo_path, read_pid_stat};
#[cfg(target_os = "linux")]
use std::io::Read;

/// Result of validating a create and preparing on-disk state.
#[derive(Debug)]
pub struct PreparedCreate {
    pub id: String,
    pub bundle: PathBuf,
    pub state_dir: PathBuf,
    pub container: Container,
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

        let bundle_abs = bundle.canonicalize().unwrap_or_else(|_| bundle.clone());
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
    /// When a terminal is allocated without `--console-socket`, returns the
    /// pty master fd for the caller to hold / proxy (see [`Self::run`]).
    pub fn create(&self, id: &str, bundle: &str) -> Result<Option<OwnedFd>> {
        let prepared = self.prepare_create(id, bundle)?;
        validate_terminal_options(self, &prepared)?;
        match create_linux(self, &prepared) {
            Ok(master) => Ok(master),
            Err(e) => {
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
        #[cfg(target_os = "linux")]
        if self.prefork && !self.detach {
            return run_with_prefork(self, id, bundle);
        }
        self.run_direct(id, bundle)
    }

    fn run_direct(&self, id: &str, bundle: &str) -> Result<i32> {
        let notify_sock = bind_notify_socket(self.notify_socket.as_deref())?;
        let terminal_master = self.create(id, bundle)?;
        self.start(id)?;
        if let Some(ref sock) = notify_sock {
            #[cfg(target_os = "linux")]
            {
                crun_linux::wait_ready(sock, std::time::Duration::from_secs(30))
                    .map_err(|e| Error::Message(e.to_string()))?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = sock;
            }
        }
        if self.detach {
            return Ok(0);
        }
        let status = self.store().read_status(id)?;
        let code = wait_container_exit_maybe_tty(status.pid, terminal_master)?;
        if !self.keep {
            let _ = self.delete(id, true);
        }
        Ok(code)
    }

    /// Write `pid` to `pid_file` when configured.
    pub fn write_pid_file(&self, pid: i64) -> Result<()> {
        let Some(ref path) = self.pid_file else {
            return Ok(());
        };
        fs::write(path, format!("{pid}\n"))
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

#[cfg(target_os = "linux")]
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
        match libcrun_sys::rustix::process::waitpid(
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

/// Prefork steward for `run` (C `LIBCRUN_RUN_OPTIONS_PREFORK` without detach).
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
            // Reap steward; exit status is delivered on the pipe.
            let _ = wait_container_exit(i64::from(child.as_raw_nonzero().get()));
            let mut buf = [0_u8; 4];
            parent_r
                .read_exact(&mut buf)
                .map_err(|e| Error::Message(format!("prefork read status: {e}")))?;
            Ok(i32::from_le_bytes(buf))
        }
        ForkResult::Child => {
            drop(parent_r);
            // Become session leader so the steward is not tied to the caller tty.
            let _ = libcrun_sys::rustix::process::setsid();
            let code = match ctx.run_direct(id, bundle) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("crun-rs prefork: {e}");
                    if !ctx.keep {
                        let _ = ctx.delete(id, true);
                    }
                    -1
                }
            };
            let _ = child_w.write_all(&code.to_le_bytes());
            drop(child_w);
            std::process::exit(if code < 0 { 1 } else { 0 });
        }
    }
}

#[cfg(target_os = "linux")]
fn create_linux(ctx: &RuntimeContext, prepared: &PreparedCreate) -> Result<Option<OwnedFd>> {
    use std::os::fd::{AsFd, AsRawFd};

    use crun_linux::{
        ApplyMountsOpts, apply_deferred_proc_mounts, apply_masked_and_readonly_paths,
        apply_mounts_with_opts, clone_flags, do_pivot_root, enter_namespace_paths,
        exec_process_with_annotations, needs_pidns_fork, plan_namespaces, setup_devices,
        should_delay_pidns, unshare_namespaces, write_id_mappings,
    };
    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use libcrun_sys::{ForkResult, clone3_or_fork, fork};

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
    let do_pidns_fork = needs_pidns_fork(&specs, unshare_flags) || delay_pidns;

    let rootfs = prepared
        .container
        .spec
        .root
        .as_ref()
        .and_then(|r| r.path.as_deref())
        .unwrap_or("rootfs");
    let rootfs_path = if std::path::Path::new(rootfs).is_absolute() {
        PathBuf::from(rootfs)
    } else {
        prepared.bundle.join(rootfs)
    };
    if !rootfs_path.is_dir() {
        return Err(Error::Message(format!(
            "rootfs not found: `{}`",
            rootfs_path.display()
        )));
    }

    let fifo = exec_fifo_path(&prepared.state_dir);
    let sync_userns = prepared.state_dir.join("userns-wait");
    let sync_maps = prepared.state_dir.join("userns-done");
    let sync_ok = prepared.state_dir.join("create-sync");
    let sync_init_pid = prepared.state_dir.join("init-pid");
    let need_userns = unshare_flags & clone_flags::NEWUSER != 0;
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
    let notify_env = ctx.notify_socket.clone();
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
        Some(
            socketpair(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC,
                None,
            )
            .map_err(|e| Error::Message(format!("socketpair: {e}")))?,
        )
    } else {
        None
    };

    // Precreate cgroup for CLONE_INTO_CGROUP when not using systemd.
    let linux_for_cg = prepared.container.spec.linux.as_ref();
    let cgroups_path_opt = linux_for_cg.and_then(|l| l.cgroups_path.as_deref());
    let (pre_path, cgroup_file) = if force_no_cgroup || systemd_cgroup {
        (None, None)
    } else {
        match crun_cgroup::precreate_cgroup(&prepared.id, cgroups_path_opt) {
            Ok((path, abs)) => {
                let f = std::fs::OpenOptions::new().read(true).open(&abs).ok();
                (Some(path), f)
            }
            Err(_) => (None, None),
        }
    };
    let cgroup_fd = cgroup_file.as_ref().map(|f| f.as_raw_fd());

    let (fork_result, joined_cgroup) =
        clone3_or_fork(cgroup_fd).map_err(|e| Error::Message(format!("clone3/fork: {e}")))?;
    drop(cgroup_file);

    match fork_result {
        ForkResult::Parent(child) => {
            let intermediate_pid = child.as_raw_nonzero().get() as i64;
            let parent_console = console_pair.map(|(a, b)| {
                drop(b);
                a
            });
            if need_userns {
                wait_for_file(&sync_userns, child, 30)?;
                let linux = prepared.container.spec.linux.as_ref();
                let uids = linux.and_then(|l| l.uid_mappings.as_deref()).unwrap_or(&[]);
                let gids = linux.and_then(|l| l.gid_mappings.as_deref()).unwrap_or(&[]);
                write_id_mappings(intermediate_pid as i32, uids, gids)
                    .map_err(|e| Error::Message(e.to_string()))?;
                fs::write(&sync_maps, b"ok")?;
                let _ = fs::remove_file(&sync_userns);
            }

            // When a pidns fork is required, the intermediate exits after writing
            // the real init pid; then wait for sync_ok against that init.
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
                wait_for_file(&sync_ok, init_pid, 60)?;
                let _ = fs::remove_file(&sync_init_pid);
                init
            } else {
                wait_for_file(&sync_ok, child, 60)?;
                intermediate_pid
            };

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

            if let Some(delegated) = crun_cgroup::apply_delegate_cgroup(
                pid as i32,
                &cgroup_path,
                crate::annotations::delegate_cgroup(prepared.container.spec.annotations.as_ref()),
            )
            .map_err(|e| Error::Message(e.to_string()))?
            {
                cgroup_path = delegated;
            }

            if let Some(ref devices) = linux.and_then(|l| l.net_devices.as_ref()) {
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
            let status = StatusFile {
                pid,
                process_start_time: starttime,
                cgroup_path,
                scope,
                rootfs: rootfs_path.to_string_lossy().into_owned(),
                systemd_cgroup,
                bundle: prepared.bundle.to_string_lossy().into_owned(),
                created: humantime_now(),
                owner: None,
                detached,
                no_new_keyring,
                external_descriptors,
                rootfs_mount_id: 0,
            };
            ctx.store().write_status(&prepared.id, &status)?;
            ctx.write_pid_file(pid)?;
            let _ = crun_linux::handle_pidfd_receiver(
                pid as i32,
                prepared.container.spec.annotations.as_ref(),
            );
            let _ = fs::remove_file(&sync_ok);
            let _ = fs::remove_file(&sync_maps);
            Ok(terminal_master)
        }
        ForkResult::Child => {
            let child_console = console_pair.map(|(a, b)| {
                drop(a);
                b
            });
            let child_result = (|| -> Result<()> {
                // When delaying pidns, join every path except pid first.
                let early_specs: Vec<_> = if delay_pidns {
                    specs
                        .iter()
                        .filter(|s| s.type_name != "pid")
                        .cloned()
                        .collect()
                } else {
                    specs.clone()
                };
                enter_namespace_paths(&early_specs).map_err(|e| Error::Message(e.to_string()))?;

                let mut flags = unshare_flags;
                // Delay cgroup ns until after mounts/pivot (C enter_cgroup_ns).
                let want_cgroupns = flags & clone_flags::NEWCGROUP != 0;
                flags &= !clone_flags::NEWCGROUP;
                // NEWPID only takes effect for children — unshare now, fork later.
                let unshared_pidns = flags & clone_flags::NEWPID != 0;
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
                if flags != 0 {
                    unshare_namespaces(flags).map_err(|e| Error::Message(e.to_string()))?;
                }
                debug_assert!(
                    unshared_pidns || !do_pidns_fork || delay_pidns || pidns_path.is_some()
                );

                if let Some(ref linux) = prepared.container.spec.linux {
                    if let Some(ref offsets) = linux.time_offsets {
                        crun_linux::apply_time_offsets(offsets)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                }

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

                crun_linux::configure_network(created_netns)
                    .map_err(|e| Error::Message(e.to_string()))?;

                let has_mnt = unshare_flags & clone_flags::NEWNS != 0
                    || specs
                        .iter()
                        .any(|s| s.type_name == "mount" && s.path.is_none());
                let defer_proc = do_pidns_fork || delay_pidns;
                let mut deferred_proc: Vec<crun_oci_spec::Mount> = Vec::new();
                let mount_opts = {
                    let ann = prepared.container.spec.annotations.as_ref();
                    let linux = prepared.container.spec.linux.as_ref();
                    ApplyMountsOpts {
                        prefer_fsopen: true,
                        defer_proc,
                        context_type: crate::annotations::mount_context_type(ann),
                        mount_label: linux.and_then(|l| l.mount_label.as_deref()),
                        force_cgroup_v1_dest: crate::annotations::force_cgroup_v1_dest(ann),
                    }
                };
                if has_mnt {
                    // Make rootfs a mount point (C: MS_BIND|MS_REC|MS_PRIVATE on itself).
                    let root = rootfs_path.to_string_lossy();
                    let bind = crun_linux::ParsedMountOptions {
                        flags: crun_linux::ms::BIND | crun_linux::ms::REC,
                        propagation: crun_linux::ms::PRIVATE | crun_linux::ms::REC,
                        ..crun_linux::ParsedMountOptions::default()
                    };
                    crun_linux::mount_bind(&root, &root, &bind)
                        .map_err(|e| Error::Message(e.to_string()))?;
                    if let Some(ref mounts) = prepared.container.spec.mounts {
                        let linux = prepared.container.spec.linux.as_ref();
                        deferred_proc = apply_mounts_with_opts(
                            &rootfs_path,
                            mounts,
                            linux.and_then(|l| l.uid_mappings.as_deref()),
                            linux.and_then(|l| l.gid_mappings.as_deref()),
                            &mount_opts,
                        )
                        .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    let linux = prepared.container.spec.linux.as_ref();
                    setup_devices(
                        &rootfs_path,
                        linux.and_then(|l| l.devices.as_deref()),
                        need_userns,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    apply_masked_and_readonly_paths(
                        &rootfs_path,
                        linux.and_then(|l| l.masked_paths.as_deref()),
                        linux.and_then(|l| l.readonly_paths.as_deref()),
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
                    do_pivot_root(&rootfs_path, no_pivot)
                        .map_err(|e| Error::Message(e.to_string()))?;
                } else {
                    // No mount ns: chroot into rootfs.
                    do_pivot_root(&rootfs_path, true).map_err(|e| Error::Message(e.to_string()))?;
                }

                if prepared
                    .container
                    .spec
                    .root
                    .as_ref()
                    .and_then(|r| r.readonly)
                    == Some(true)
                {
                    let ro = crun_linux::ParsedMountOptions {
                        flags: crun_linux::ms::BIND
                            | crun_linux::ms::REMOUNT
                            | crun_linux::ms::RDONLY
                            | crun_linux::ms::REC,
                        ..crun_linux::ParsedMountOptions::default()
                    };
                    crun_linux::mount_bind("/", "/", &ro)
                        .map_err(|e| Error::Message(e.to_string()))?;
                }

                crun_linux::enter_cgroup_ns(want_cgroupns)
                    .map_err(|e| Error::Message(e.to_string()))?;

                // Delayed join of an existing pidns after mounts/pivot.
                if delay_pidns {
                    if let Some(ref path) = pidns_path {
                        let delayed = [crun_linux::NamespaceSpec {
                            type_name: "pid".into(),
                            flags: clone_flags::NEWPID,
                            path: Some(path.clone()),
                        }];
                        enter_namespace_paths(&delayed)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                }

                // setns/unshare(NEWPID) only affects children — fork so init is in the pidns.
                if do_pidns_fork {
                    match fork().map_err(|e| Error::Message(format!("pidns fork: {e}")))? {
                        ForkResult::Parent(init) => {
                            let init_i = i64::from(init.as_raw_nonzero().get());
                            fs::write(&sync_init_pid, format!("{init_i}"))?;
                            // Intermediate exits; parent watches init via sync_init_pid.
                            std::process::exit(0);
                        }
                        ForkResult::Child => {}
                    }
                }

                // Proc mounts opened/moved after the process is in the target pidns.
                if !deferred_proc.is_empty() {
                    let mut proc_opts = mount_opts.clone();
                    proc_opts.defer_proc = false;
                    proc_opts.prefer_fsopen = true;
                    apply_deferred_proc_mounts(
                        std::path::Path::new("/"),
                        &deferred_proc,
                        &proc_opts,
                    )
                    .map_err(|e| Error::Message(e.to_string()))?;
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
                    if let Some(ref sysctl) = linux.sysctl {
                        crun_linux::set_sysctl(sysctl)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    if let Some(ref persona) = linux.personality {
                        crun_linux::set_personality(persona)
                            .map_err(|e| Error::Message(e.to_string()))?;
                    }
                    crun_linux::set_mempolicy(linux.memory_policy.as_ref())
                        .map_err(|e| Error::Message(e.to_string()))?;
                }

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
                crate::hooks::run_named_hooks(
                    prepared.container.spec.hooks.as_ref(),
                    "createContainer",
                    false,
                    None,
                    &hook_stdin,
                    prepared.container.spec.annotations.as_ref(),
                )?;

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
                    if let Some(ref path) = console_socket {
                        crun_linux::send_master_to_console_socket(&master, path)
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

                // Ready for start.
                fs::write(&sync_ok, b"ok")?;
                let mut f = fs::File::open(&fifo)?;
                let mut buf = [0_u8; 1];
                let _ = f.read(&mut buf);

                crate::hooks::run_named_hooks(
                    prepared.container.spec.hooks.as_ref(),
                    "startContainer",
                    false,
                    None,
                    &hook_stdin,
                    prepared.container.spec.annotations.as_ref(),
                )?;

                let seccomp = prepared
                    .container
                    .spec
                    .linux
                    .as_ref()
                    .and_then(|l| l.seccomp.as_ref());
                let fail_unknown = crate::annotations::seccomp_fail_unknown_syscall(
                    prepared.container.spec.annotations.as_ref(),
                );
                crun_seccomp::apply_seccomp(seccomp, fail_unknown)
                    .map_err(|e| Error::Message(e.to_string()))?;

                crun_linux::apply_process_lsm(&process)
                    .map_err(|e| Error::Message(e.to_string()))?;

                crun_linux::apply_exec_cpu_affinity_initial(&process)
                    .map_err(|e| Error::Message(e.to_string()))?;

                if let Some(ref notify) = notify_env {
                    let mut env = process.env.take().unwrap_or_default();
                    env.retain(|e| !e.starts_with("NOTIFY_SOCKET="));
                    env.push(format!("NOTIFY_SOCKET={notify}"));
                    process.env = Some(env);
                }
                // Mark CLOEXEC then close leftovers just before exec (C order).
                crun_linux::close_preserved_fds(preserve_fds, false)
                    .map_err(|e| Error::Message(e.to_string()))?;
                crun_linux::close_preserved_fds(preserve_fds, true)
                    .map_err(|e| Error::Message(e.to_string()))?;
                exec_process_with_annotations(
                    &process,
                    prepared.container.spec.annotations.as_ref(),
                )
                .map_err(|e| Error::Message(e.to_string()))
            })();
            if let Err(e) = child_result {
                eprintln!("crun-rs create child: {e}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn create_linux(_ctx: &RuntimeContext, _prepared: &PreparedCreate) -> Result<Option<OwnedFd>> {
    Err(Error::Message(
        "create: linux namespace/mount/cgroup setup requires a Linux host".into(),
    ))
}

#[cfg(target_os = "linux")]
fn humantime_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

/// Wait for container init `pid` and return its exit code (signal → 128+sig).
#[cfg(target_os = "linux")]
fn wait_container_exit(pid: i64) -> Result<i32> {
    use libcrun_sys::rustix::process::{Pid, WaitOptions, waitpid};
    let Some(child) = Pid::from_raw(pid as i32) else {
        return Err(Error::Message(format!("invalid container pid {pid}")));
    };
    loop {
        match waitpid(Some(child), WaitOptions::empty()) {
            Ok(Some((_pid, status))) => {
                if let Some(code) = status.exit_status() {
                    return Ok(code);
                }
                if let Some(sig) = status.terminating_signal() {
                    return Ok(128 + sig);
                }
                return Ok(0);
            }
            Ok(None) => continue,
            Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => continue,
            Err(e) => return Err(Error::Message(format!("waitpid: {e}"))),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn wait_container_exit(_pid: i64) -> Result<i32> {
    Err(Error::Message("wait requires Linux".into()))
}

#[cfg(target_os = "linux")]
fn wait_container_exit_maybe_tty(pid: i64, master: Option<OwnedFd>) -> Result<i32> {
    use libcrun_sys::rustix::process::Pid;
    let Some(master) = master else {
        return wait_container_exit(pid);
    };
    let Some(child) = Pid::from_raw(pid as i32) else {
        return Err(Error::Message(format!("invalid container pid {pid}")));
    };
    crun_linux::wait_with_terminal_proxy(child, master).map_err(|e| Error::Message(e.to_string()))
}

#[cfg(not(target_os = "linux"))]
fn wait_container_exit_maybe_tty(pid: i64, _master: Option<OwnedFd>) -> Result<i32> {
    wait_container_exit(pid)
}

fn bind_notify_socket(path: Option<&str>) -> Result<Option<std::os::unix::net::UnixDatagram>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let _ = fs::remove_file(path);
    if let Some(parent) = std::path::Path::new(path).parent() {
        fs::create_dir_all(parent)?;
    }
    let sock = std::os::unix::net::UnixDatagram::bind(path)
        .map_err(|e| Error::Message(format!("bind notify socket `{path}`: {e}")))?;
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
