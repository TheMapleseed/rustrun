//! Checkpoint / restore entry points (CRIU).

use std::fs;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use crun_cgroup::CgroupMode;
use crun_criu::{
    self, CheckpointRequest, CheckpointRestoreOptions, CriuError, PostRestoreHook, RestoreMount,
    RestoreRequest,
};
use crun_linux::is_bind_mount;

use crate::container_api::Container;
use crate::error::{Error, Result};
use crate::runtime::RuntimeContext;
use crate::status::{StatusFile, read_pid_stat};

impl From<CriuError> for Error {
    fn from(value: CriuError) -> Self {
        Error::Message(value.to_string())
    }
}

impl RuntimeContext {
    /// Checkpoint a running container (C `libcrun_container_checkpoint`).
    ///
    /// Without the `criu` feature this returns the C "compiled without CRIU"
    /// message after validating the container is running. On a successful
    /// dump that is not `leave_running` / `pre_dump`, the container is force
    /// deleted (C parity).
    pub fn checkpoint(&self, id: &str, mut opts: CheckpointRestoreOptions) -> Result<()> {
        if opts.image_path.is_none() {
            opts.image_path = Some(crun_criu::default_image_path()?);
        }
        let status = self.require_running(id)?;
        let rootfs = absolute_rootfs(&status.bundle, &status.rootfs);
        let freezer = freezer_cgroup_path(&status.cgroup_path);

        // Load OCI config for dump-side external mounts / namespace keys (C).
        // C reads the state config unconditionally; a missing one is an error.
        let config_path = self.store().state_dir(id)?.join("config.json");
        let c = Container::from_file(&config_path).map_err(|e| Error::Message(e.to_string()))?;
        let mut external_mounts = cgroup_v1_external_mounts(&c, false)?;
        external_mounts.extend(collect_dump_external_mounts(&c, &rootfs));
        let store = self.store();
        append_masked_path_mounts_for_dump(&c, &store, &mut external_mounts)?;
        let externals = collect_dump_externals(&c)?;
        let config_file = resolve_criu_config_file(&c);

        let req = CheckpointRequest {
            pid: status.pid as i32,
            rootfs,
            freezer_cgroup: freezer,
            external_descriptors: status.external_descriptors.clone(),
            external_mounts,
            externals,
            config_file,
            opts: opts.clone(),
        };
        crun_criu::checkpoint(&req)?;

        if !(opts.leave_running || opts.pre_dump) {
            self.delete(id, true)?;
        }
        Ok(())
    }

    /// Restore a container from a CRIU image (C `libcrun_container_restore`).
    ///
    /// Sets up state dir + config, restores via CRIU, writes status / pid-file,
    /// then waits unless `detach` (or context detach) is set.
    pub fn restore(&mut self, id: &str, mut opts: CheckpointRestoreOptions) -> Result<i32> {
        if opts.image_path.is_none() {
            opts.image_path = Some(crun_criu::default_image_path()?);
        }

        // Prefer an absolute bundle (C restore chdir/realpath behaviour).
        if let Some(ref bundle) = self.bundle.clone() {
            let abs = absolute_path(Path::new(bundle))?;
            self.bundle = Some(abs.to_string_lossy().into_owned());
            std::env::set_current_dir(&abs).map_err(|e| {
                Error::Message(format!(
                    "chdir to `{}`: {}",
                    abs.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        } else {
            let cwd = std::env::current_dir()?;
            self.bundle = Some(cwd.to_string_lossy().into_owned());
        }

        let bundle = PathBuf::from(
            self.bundle
                .as_deref()
                .ok_or_else(|| Error::Message("missing bundle".into()))?,
        );

        let store = self.store();
        match store.read_status(id) {
            Ok(_) => {
                return Err(Error::Message(format!("container `{id}` already exists")));
            }
            Err(crate::status::StatusError::NotFound(_)) => {}
            Err(e) => return Err(e.into()),
        }

        let config_name = if self.config.is_empty() {
            "config.json"
        } else {
            self.config.as_str()
        };
        let config_path = bundle.join(config_name);
        let container = Container::from_file(&config_path)?;
        // C `libcrun_container_restore` calls `check_config_file` before CRIU.
        crate::create::check_config_file(self, &container, &bundle)?;

        let (reservation, state_dir) = crate::create::StateDirReservation::reserve(&store, id)?;
        crate::create::write_state_file(
            &state_dir.join("config.json"),
            container.config_json().as_bytes(),
        )?;

        // C regenerates seccomp.bpf so later `exec` can reload the filter.
        write_restore_seccomp_bpf(&container, &state_dir)?;

        // CRIU child would inherit the session keyring; create one first.
        if !self.no_new_keyring {
            let label = container
                .spec
                .process
                .as_ref()
                .and_then(|p| p.selinux_label.as_deref());
            crun_linux::create_keyring(Some(id), label)
                .map_err(|e| Error::Message(e.to_string()))?;
        }

        let rootfs_rel = container
            .spec
            .root
            .as_ref()
            .and_then(|r| r.path.as_deref())
            .unwrap_or("rootfs");
        let rootfs_abs = absolute_rootfs(bundle.to_string_lossy().as_ref(), rootfs_rel);

        let cgroups_path = container
            .spec
            .linux
            .as_ref()
            .and_then(|l| l.cgroups_path.as_deref());
        let resources = container
            .spec
            .linux
            .as_ref()
            .and_then(|l| l.resources.as_ref());

        let mut external_mounts = collect_external_mounts(&container, &bundle);
        external_mounts.extend(cgroup_v1_external_mounts(&container, true)?);
        append_masked_path_mounts(&container, &store, &mut external_mounts)?;
        let prepare_mounts = collect_prepare_mounts(&container, &bundle);
        let post_restore = restrict_mounts_hook(&container);
        // `criu swrk` inherits these by number; they stay open until it returns.
        let namespace_fds = collect_namespace_inherit_fds(&container)?;
        let inherit_fds = namespace_fds
            .iter()
            .map(|(fd, key)| (fd.as_raw_fd(), key.clone()))
            .collect();
        let join_ns = collect_join_ns(&container)?;
        let config_file = resolve_criu_config_file(&container);

        let detach = opts.detach || self.detach;
        if !detach {
            // CRIU creates the restored init as a sibling of `criu` itself
            // (`rst_sibling`), so a `criu` reached through a wrapper that does
            // not exec it would leave the init with the wrapper, and then with
            // PID 1, instead of with us to be waited for.
            libcrun_sys::set_child_subreaper().map_err(|e| {
                Error::Message(format!(
                    "prctl set child subreaper: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
        }

        let subgroup = crate::annotations::systemd_subgroup(container.spec.annotations.as_ref());

        let (cgroup_rel, scope, pid) = if self.force_no_cgroup {
            let req = RestoreRequest {
                bundle: bundle.clone(),
                rootfs: rootfs_abs,
                freezer_cgroup: None,
                external_mounts,
                inherit_fds,
                join_ns,
                config_file,
                prepare_mounts,
                post_restore: post_restore.clone(),
                opts: opts.clone(),
            };
            match crun_criu::restore(&req) {
                Ok(pid) => (String::new(), String::new(), pid),
                Err(e) => {
                    let _ = store.delete_status(id);
                    return Err(e.into());
                }
            }
        } else if self.systemd_cgroup {
            restore_with_systemd_proxy(
                self,
                id,
                &bundle,
                &rootfs_abs,
                cgroups_path,
                resources,
                subgroup,
                container.spec.annotations.as_ref(),
                external_mounts,
                inherit_fds,
                join_ns,
                config_file,
                prepare_mounts,
                post_restore,
                &opts,
            )?
        } else {
            let (cgroup_rel, _cgroup_abs, cgroup_created) =
                match crun_cgroup::precreate_cgroup(id, cgroups_path) {
                    Ok(Some(precreated)) => precreated,
                    Ok(None) | Err(_) => (
                        crun_cgroup::make_cgroup_path(cgroups_path, id),
                        PathBuf::new(),
                        false,
                    ),
                };
            let freezer = freezer_cgroup_path(&cgroup_rel);
            let req = RestoreRequest {
                bundle: bundle.clone(),
                rootfs: rootfs_abs,
                freezer_cgroup: freezer,
                external_mounts,
                inherit_fds,
                join_ns,
                config_file,
                prepare_mounts,
                post_restore: post_restore.clone(),
                opts: opts.clone(),
            };
            let pid = match crun_criu::restore(&req) {
                Ok(pid) => pid,
                Err(e) => {
                    // A failed restore leaves no status, so nothing could
                    // destroy the cgroup created for it later (C `fail:`).
                    if cgroup_created {
                        let _ = crun_cgroup::destroy_cgroup_path(&cgroup_rel);
                    }
                    let _ = store.delete_status(id);
                    return Err(e.into());
                }
            };
            if !cgroup_rel.is_empty() {
                // The restored init must end up in its cgroup with its limits
                // applied; on failure, tear the restored process down (C `fail:`).
                let placed = crun_cgroup::move_process_to_cgroup(pid, &cgroup_rel, None)
                    .map_err(|e| e.to_string())
                    .and_then(|()| match resources {
                        Some(res) => crun_cgroup::update_cgroup_resources(&cgroup_rel, res)
                            .map_err(|e| e.to_string()),
                        None => Ok(()),
                    });
                if let Err(msg) = placed {
                    if let Some(p) = libcrun_sys::rustix::process::Pid::from_raw(pid) {
                        let _ = libcrun_sys::rustix::process::kill_process(
                            p,
                            libcrun_sys::rustix::process::Signal::KILL,
                        );
                    }
                    if cgroup_created {
                        let _ = crun_cgroup::destroy_cgroup_path(&cgroup_rel);
                    }
                    let _ = store.delete_status(id);
                    return Err(Error::Message(format!(
                        "place restored container in cgroup `{cgroup_rel}`: {msg}"
                    )));
                }
            }
            (cgroup_rel, String::new(), pid)
        };
        drop(namespace_fds);

        if !detach {
            // C: from here on a signal for the container is forwarded to its
            // init by the wait loop instead of acting on us, including one sent
            // as soon as the status below shows it running. Not earlier: `criu`
            // would inherit the blocked mask.
            libcrun_sys::block_all_signals().map_err(|e| {
                Error::Message(format!(
                    "sigprocmask: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
        }

        let starttime = read_pid_stat(i64::from(pid))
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
            pid: i64::from(pid),
            process_start_time: starttime,
            cgroup_path: cgroup_rel,
            scope,
            rootfs: rootfs_rel.to_string(),
            systemd_cgroup: self.systemd_cgroup,
            bundle: bundle.to_string_lossy().into_owned(),
            created: humantime_now(),
            owner: Some(crun_utils::get_user_name(
                libcrun_sys::rustix::process::geteuid().as_raw(),
            )),
            detached: detach,
            no_new_keyring: self.no_new_keyring,
            external_descriptors,
            rootfs_mount_id: 0,
        };
        if let Err(e) = store.write_status(id, &status) {
            if let Some(p) = libcrun_sys::rustix::process::Pid::from_raw(pid) {
                let _ = libcrun_sys::rustix::process::kill_process(
                    p,
                    libcrun_sys::rustix::process::Signal::KILL,
                );
            }
            let _ = store.delete_status(id);
            return Err(e.into());
        }
        reservation.keep();
        self.write_pid_file(i64::from(pid))?;

        if detach {
            return Ok(0);
        }

        // Non-detach: wait for init the same way `run` does.
        wait_restored_exit(i64::from(pid))
    }

    /// True when this build advertises CRIU support.
    pub fn criu_enabled() -> bool {
        crun_criu::criu_available()
    }
}

/// Systemd needs a live process before a scope can be created. Fork a proxy,
/// enter the scope with it, move it under `.proxy-crun`, restore into the
/// parent cgroup, then kill the proxy (C `restore_proxy_process`).
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn restore_with_systemd_proxy(
    ctx: &RuntimeContext,
    id: &str,
    bundle: &Path,
    rootfs_abs: &Path,
    cgroups_path: Option<&str>,
    resources: Option<&crun_oci_spec::LinuxResources>,
    subgroup: Option<&str>,
    annotations: Option<&std::collections::HashMap<String, Option<String>>>,
    external_mounts: Vec<(String, String)>,
    inherit_fds: Vec<(i32, String)>,
    join_ns: Vec<(String, String)>,
    config_file: Option<String>,
    prepare_mounts: Vec<RestoreMount>,
    post_restore: Option<PostRestoreHook>,
    opts: &CheckpointRestoreOptions,
) -> Result<(String, String, i32)> {
    use libcrun_sys::{ForkResult, fork};

    let (r, w): (OwnedFd, OwnedFd) =
        libcrun_sys::rustix::pipe::pipe_with(libcrun_sys::rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|e| {
                Error::Message(format!(
                    "pipe: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;

    let proxy_pid = match fork().map_err(|e| {
        Error::Message(format!(
            "fork: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })? {
        ForkResult::Parent(pid) => {
            drop(r);
            pid.as_raw_nonzero().get()
        }
        ForkResult::Child => {
            drop(w);
            // Block until the parent closes the write end or kills us.
            let mut buf = [0_u8; 1];
            let mut reader = std::fs::File::from(r);
            let _ = reader.read(&mut buf);
            libcrun_sys::exit_immediately(0);
        }
    };
    let write_keep_alive = w;

    let st = crun_cgroup::enter_systemd(
        id,
        cgroups_path,
        proxy_pid,
        resources,
        false,
        subgroup,
        annotations,
        Some(ctx.store().run_dir.as_path()),
    )
    .map_err(|e| Error::Message(e.to_string()))?;

    let target_cgroup = st.path.clone();
    let scope = st.scope.clone();
    let proxy_cgroup = format!("{}/.proxy-crun", target_cgroup.trim_end_matches('/'));
    let abs_proxy = Path::new(crun_cgroup::CGROUP_ROOT).join(proxy_cgroup.trim_start_matches('/'));
    let _ = fs::create_dir_all(&abs_proxy);
    if let Err(e) = crun_cgroup::move_process_to_cgroup(proxy_pid, &proxy_cgroup, None) {
        terminate_proxy_best_effort(proxy_pid, &proxy_cgroup);
        return Err(Error::Message(e.to_string()));
    }

    let freezer = freezer_cgroup_path(&target_cgroup);
    let req = RestoreRequest {
        bundle: bundle.to_path_buf(),
        rootfs: rootfs_abs.to_path_buf(),
        freezer_cgroup: freezer,
        external_mounts,
        inherit_fds,
        join_ns,
        config_file,
        prepare_mounts,
        post_restore,
        opts: opts.clone(),
    };
    let pid = match crun_criu::restore(&req) {
        Ok(pid) => pid,
        Err(e) => {
            terminate_proxy_best_effort(proxy_pid, &proxy_cgroup);
            let _ = ctx.store().delete_status(id);
            return Err(e.into());
        }
    };

    // Notify systemd of the real main pid (best-effort; C `send_sd_notify`).
    send_sd_notify(&format!("MAINPID={pid}"));

    terminate_proxy_best_effort(proxy_pid, &proxy_cgroup);
    drop(write_keep_alive);

    Ok((target_cgroup, scope, pid))
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn restore_with_systemd_proxy(
    _ctx: &RuntimeContext,
    _id: &str,
    _bundle: &Path,
    _rootfs_abs: &Path,
    _cgroups_path: Option<&str>,
    _resources: Option<&crun_oci_spec::LinuxResources>,
    _subgroup: Option<&str>,
    _annotations: Option<&std::collections::HashMap<String, Option<String>>>,
    _external_mounts: Vec<(String, String)>,
    _inherit_fds: Vec<(i32, String)>,
    _join_ns: Vec<(String, String)>,
    _config_file: Option<String>,
    _prepare_mounts: Vec<RestoreMount>,
    _post_restore: Option<PostRestoreHook>,
    _opts: &CheckpointRestoreOptions,
) -> Result<(String, String, i32)> {
    Err(Error::Message(
        "systemd restore proxy requires Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
fn terminate_proxy_best_effort(proxy_pid: i32, proxy_cgroup: &str) {
    use libcrun_sys::rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

    if let Some(p) = Pid::from_raw(proxy_pid) {
        let _ = kill_process(p, Signal::KILL);
        let mode = crun_cgroup::cgroup_mode().unwrap_or(CgroupMode::Unified);
        let opts = match mode {
            CgroupMode::Unified => WaitOptions::empty(),
            CgroupMode::Legacy | CgroupMode::Hybrid => WaitOptions::NOHANG,
        };
        let _ = waitpid(Some(p), opts);
    }
    let _ = crun_cgroup::destroy_cgroup_path(proxy_cgroup);
}

/// Best-effort `sd_notify`-style datagram to `$NOTIFY_SOCKET`.
#[cfg(target_os = "linux")]
fn send_sd_notify(msg: &str) {
    crun_linux::send_sd_notify(msg);
}

fn write_restore_seccomp_bpf(container: &Container, state_dir: &Path) -> Result<()> {
    let Some(seccomp) = container
        .spec
        .linux
        .as_ref()
        .and_then(|l| l.seccomp.as_ref())
    else {
        return Ok(());
    };
    let fail_unknown =
        crate::annotations::seccomp_fail_unknown_syscall(container.spec.annotations.as_ref());
    let bpf = crun_seccomp::export_seccomp_bpf(seccomp, fail_unknown)
        .map_err(|e| Error::Message(e.to_string()))?;
    let bpf_path = state_dir.join("seccomp.bpf");
    crun_utils::write_file(&bpf_path, &bpf).map_err(|e| {
        Error::Message(format!(
            "open `{}` for writing: {}",
            bpf_path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok(())
}

fn collect_prepare_mounts(container: &Container, bundle: &Path) -> Vec<RestoreMount> {
    let Some(mounts) = container.spec.mounts.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(mounts.len());
    for m in mounts {
        let Some(dest) = m.destination.as_deref() else {
            continue;
        };
        let (is_bind, _, nofollow) = is_bind_mount(m.options.as_deref());
        let source = m.source.as_ref().map(|s| {
            if Path::new(s).is_absolute() {
                s.clone()
            } else {
                bundle.join(s).to_string_lossy().into_owned()
            }
        });
        out.push(RestoreMount {
            destination: dest.to_string(),
            mount_type: m.r#type.clone(),
            source,
            is_bind,
            nofollow,
        });
    }
    out
}

/// Mounts whose restrictions are re-applied once CRIU has restored them
/// (C `add_restored_ext_mount`): the configured bind mounts with their
/// options, and the masked paths, which must stay read-only.
///
/// CRIU takes the source of an external mount from us but its flags from the
/// image, i.e. from whatever was mounted at that path when the container was
/// checkpointed. The container can move its mount points around.
fn collect_restrict_mounts(container: &Container) -> Vec<crun_oci_spec::Mount> {
    let mut out = Vec::new();
    for m in container.spec.mounts.as_deref().unwrap_or_default() {
        let (is_bind, _, nofollow) = is_bind_mount(m.options.as_deref());
        if !is_bind || nofollow {
            continue;
        }
        let Some(dest) = m.destination.as_deref() else {
            continue;
        };
        out.push(crun_oci_spec::Mount {
            destination: Some(format!("/{}", dest.trim_start_matches('/'))),
            options: m.options.clone(),
            ..Default::default()
        });
    }
    for path in container
        .spec
        .linux
        .as_ref()
        .and_then(|l| l.masked_paths.as_deref())
        .unwrap_or_default()
    {
        match fs::metadata(path) {
            Ok(meta) if meta.is_dir() || meta.is_file() => out.push(crun_oci_spec::Mount {
                destination: Some(path.clone()),
                options: Some(vec!["ro".to_string()]),
                ..Default::default()
            }),
            _ => {}
        }
    }
    out
}

/// `post-restore` hook applying [`collect_restrict_mounts`] to the restored
/// container before it is resumed.
fn restrict_mounts_hook(container: &Container) -> Option<PostRestoreHook> {
    let mounts = collect_restrict_mounts(container);
    if mounts.is_empty() {
        return None;
    }
    Some(PostRestoreHook::new(move |pid| {
        crun_linux::restrict_mounts_in_container(pid, &mounts).map_err(|e| e.to_string())
    }))
}

/// C `checkpoint_cgroup_v1_mount` / `restore_cgroup_v1_mount`: on cgroup v1 or
/// hybrid hosts every hierarchy of `/proc/self/cgroup` is an external mount
/// for CRIU (dump: `source -> source`; restore: `source -> source+subpath`).
fn cgroup_v1_external_mounts(
    container: &Container,
    restore: bool,
) -> Result<Vec<(String, String)>> {
    if crun_cgroup::cgroup_mode().map_err(|e| Error::Message(e.to_string()))? == CgroupMode::Unified
    {
        return Ok(Vec::new());
    }
    let has_cgroup_mount = container
        .spec
        .mounts
        .as_ref()
        .is_some_and(|mounts| mounts.iter().any(|m| m.r#type.as_deref() == Some("cgroup")));
    if !has_cgroup_mount {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string("/proc/self/cgroup").map_err(|e| {
        Error::Message(format!(
            "read from file `self/cgroup`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    if content.is_empty() {
        return Err(Error::Message(
            "invalid content from `/proc/self/cgroup`".into(),
        ));
    }
    let mut out = Vec::new();
    for line in content.lines() {
        let Some((_id, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((subsystem, subpath)) = rest.split_once(':') else {
            continue;
        };
        if subsystem.is_empty() {
            continue;
        }
        let subsystem = subsystem.strip_prefix("name=").unwrap_or(subsystem);
        let subsystem = match subsystem {
            "net_prio,net_cls" => "net_cls,net_prio",
            "cpuacct,cpu" => "cpu,cpuacct",
            other => other,
        };
        let source = format!("{}/{subsystem}", crun_cgroup::CGROUP_ROOT);
        let destination = if restore {
            format!("{source}/{}", subpath.trim_start_matches('/'))
                .trim_end_matches('/')
                .to_string()
        } else {
            source.clone()
        };
        out.push((source, destination));
    }
    Ok(out)
}

/// Dump-side external bind mounts (C `criu_add_ext_mount(dest, dest)`).
fn collect_dump_external_mounts(container: &Container, rootfs: &Path) -> Vec<(String, String)> {
    let Some(mounts) = container.spec.mounts.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let rootfs_s = rootfs.to_string_lossy();
    for m in mounts {
        let (is_bind, _, nofollow) = is_bind_mount(m.options.as_deref());
        if !is_bind {
            continue;
        }
        if nofollow {
            // C errors on src-nofollow for CRIU; skip here and let dump proceed
            // without that mount marked external (same as omitting it).
            continue;
        }
        let Some(dest) = m.destination.as_deref() else {
            continue;
        };
        let resolved = match crun_utils::chroot_realpath(rootfs_s.as_ref(), dest) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let dest_in_root = resolved
            .strip_prefix(rootfs)
            .map(|p| {
                let s = p.to_string_lossy();
                if s.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", s.trim_start_matches('/'))
                }
            })
            .unwrap_or_else(|_| dest.to_string());
        out.push((dest_in_root.clone(), dest_in_root));
    }
    out
}

/// Dump-side maskedPaths externals (C `register_masked_paths_mounts(..., false)`).
fn append_masked_path_mounts_for_dump(
    container: &Container,
    store: &crun_status::StatusStore,
    out: &mut Vec<(String, String)>,
) -> Result<()> {
    let Some(masked) = container
        .spec
        .linux
        .as_ref()
        .and_then(|l| l.masked_paths.as_ref())
    else {
        return Ok(());
    };
    let mut empty_dir: Option<String> = None;
    for path in masked {
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            if empty_dir.is_none() {
                let dir = store
                    .ensure_shared_empty_directory()
                    .map_err(|e| Error::Message(format!("create shared empty directory: {e}")))?;
                let s = dir.to_string_lossy().into_owned();
                out.push((s.clone(), s.clone()));
                empty_dir = Some(s);
            }
            if let Some(ref empty) = empty_dir {
                out.push((path.clone(), empty.clone()));
            }
        } else if meta.is_file() {
            // Dump: bind the path to itself (restore uses /dev/null).
            out.push((path.clone(), path.clone()));
        }
    }
    Ok(())
}

/// Dump-side external namespaces when OCI gives a join path (C net/pid external).
fn collect_dump_externals(container: &Container) -> Result<Vec<String>> {
    let Some(linux) = container.spec.linux.as_ref() else {
        return Ok(Vec::new());
    };
    let Some(namespaces) = linux.namespaces.as_ref() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for ns in namespaces {
        let Some(path) = ns.path.as_deref().filter(|p| !p.is_empty()) else {
            continue;
        };
        let (prefix, key) = match ns.r#type.as_deref() {
            Some("network") => ("net", "extRootNetNS"),
            Some("pid") => ("pid", "extRootPidNS"),
            _ => continue,
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(path).map_err(|e| {
                Error::Message(format!(
                    "unable to stat(): `{path}`: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
            out.push(format!("{prefix}[{}]:{key}", meta.ino()));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (path, prefix, key, &mut out);
        }
    }
    Ok(out)
}

fn collect_external_mounts(container: &Container, bundle: &Path) -> Vec<(String, String)> {
    let Some(mounts) = container.spec.mounts.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for m in mounts {
        let (is_bind, _, nofollow) = is_bind_mount(m.options.as_deref());
        if !is_bind || nofollow {
            continue;
        }
        let Some(dest) = m.destination.as_deref() else {
            continue;
        };
        let Some(source) = m.source.as_deref() else {
            continue;
        };
        let key = dest.trim_start_matches('/').to_string();
        let key = if key.is_empty() {
            dest.to_string()
        } else {
            format!("/{key}")
        };
        let host = if Path::new(source).is_absolute() {
            source.to_string()
        } else {
            bundle.join(source).to_string_lossy().into_owned()
        };
        out.push((key, host));
    }
    out
}

fn append_masked_path_mounts(
    container: &Container,
    store: &crun_status::StatusStore,
    out: &mut Vec<(String, String)>,
) -> Result<()> {
    let Some(masked) = container
        .spec
        .linux
        .as_ref()
        .and_then(|l| l.masked_paths.as_ref())
    else {
        return Ok(());
    };
    let mut empty_dir: Option<String> = None;
    for path in masked {
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            if empty_dir.is_none() {
                let dir = store
                    .ensure_shared_empty_directory()
                    .map_err(|e| Error::Message(format!("create shared empty directory: {e}")))?;
                let s = dir.to_string_lossy().into_owned();
                // Register the empty dir as its own external mount once (C).
                out.push((s.clone(), s.clone()));
                empty_dir = Some(s);
            }
            if let Some(ref empty) = empty_dir {
                out.push((path.clone(), empty.clone()));
            }
        } else if meta.is_file() {
            out.push((path.clone(), "/dev/null".into()));
        }
    }
    Ok(())
}

fn collect_namespace_inherit_fds(
    container: &Container,
) -> Result<Vec<(std::os::fd::OwnedFd, String)>> {
    use std::fs::OpenOptions;

    let Some(linux) = container.spec.linux.as_ref() else {
        return Ok(Vec::new());
    };
    let Some(namespaces) = linux.namespaces.as_ref() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for ns in namespaces {
        let Some(path) = ns.path.as_deref().filter(|p| !p.is_empty()) else {
            continue;
        };
        let key = match ns.r#type.as_deref() {
            Some("network") => "extRootNetNS",
            Some("pid") => "extRootPidNS",
            _ => continue,
        };
        let file = OpenOptions::new().read(true).open(path).map_err(|e| {
            Error::Message(format!(
                "unable to open(): `{path}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        // `criu swrk` must inherit this fd across exec. `std` always opens
        // with O_CLOEXEC, so clear it explicitly (C opens with plain O_RDONLY).
        let owned = std::os::fd::OwnedFd::from(file);
        libcrun_sys::rustix::io::fcntl_setfd(&owned, libcrun_sys::rustix::io::FdFlags::empty())
            .map_err(|e| {
                Error::Message(format!(
                    "clear close-on-exec on `{path}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
        out.push((owned, key.to_string()));
    }
    Ok(out)
}

/// Shared time/ipc/uts namespaces via CRIU `join_ns` (C `criu_join_ns_add`).
fn collect_join_ns(container: &Container) -> Result<Vec<(String, String)>> {
    let Some(linux) = container.spec.linux.as_ref() else {
        return Ok(Vec::new());
    };
    let Some(namespaces) = linux.namespaces.as_ref() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for ns in namespaces {
        let Some(path) = ns.path.as_deref().filter(|p| !p.is_empty()) else {
            continue;
        };
        let name = match ns.r#type.as_deref() {
            Some("time") => "time",
            Some("ipc") => "ipc",
            Some("uts") => "uts",
            _ => continue,
        };
        out.push((name.to_string(), path.to_string()));
    }
    Ok(out)
}

const CRIU_RUNC_CONFIG_FILE: &str = "/etc/criu/runc.conf";
const CRIU_CRUN_CONFIG_FILE: &str = "/etc/criu/crun.conf";

/// Resolve CRIU RPC config path (C `handle_criu_config_file`).
fn resolve_criu_config_file(container: &Container) -> Option<String> {
    if let Some(path) = container
        .spec
        .annotations
        .as_ref()
        .and_then(|a| a.get("org.criu.config"))
        .and_then(|v| v.as_deref())
        .filter(|s| !s.is_empty())
    {
        return Some(path.to_string());
    }
    resolve_criu_config_file_default()
}

fn resolve_criu_config_file_default() -> Option<String> {
    if Path::new(CRIU_CRUN_CONFIG_FILE).is_file() {
        Some(CRIU_CRUN_CONFIG_FILE.to_string())
    } else {
        // C always sets runc.conf when the set_config_file API exists.
        Some(CRIU_RUNC_CONFIG_FILE.to_string())
    }
}

fn freezer_cgroup_path(cgroup_path: &str) -> Option<String> {
    if cgroup_path.is_empty() {
        return None;
    }
    let trimmed = cgroup_path.trim_start_matches('/');
    let mode = crun_cgroup::cgroup_mode().unwrap_or(CgroupMode::Unified);
    let path = match mode {
        CgroupMode::Unified => format!("/sys/fs/cgroup/{trimmed}"),
        CgroupMode::Legacy | CgroupMode::Hybrid => {
            format!("/sys/fs/cgroup/freezer/{trimmed}")
        }
    };
    Some(path)
}

fn absolute_rootfs(bundle: &str, rootfs: &str) -> PathBuf {
    let p = Path::new(rootfs);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        Path::new(bundle).join(p)
    }
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir()?;
    Ok(cwd.join(path))
}

fn humantime_now() -> String {
    // C `get_current_timestamp`: `YYYY-MM-DDTHH:MM:SS.uuuuuuZ`.
    crun_utils::get_current_timestamp()
}

/// Wait for the restored init like `run` does (C `wait_for_process`): reap
/// every child, forward every other signal to the init. Signals must already
/// be blocked (see `restore`).
#[cfg(target_os = "linux")]
fn wait_restored_exit(pid: i64) -> Result<i32> {
    use libcrun_sys::rustix::process::Pid;
    use libcrun_sys::signal_number;

    let Some(child) = Pid::from_raw(pid as i32) else {
        return Err(Error::Message(format!("invalid container pid {pid}")));
    };
    let mut main = Some(child);
    let mut exit_code = 0i32;
    let sfd = libcrun_sys::create_signalfd().map_err(|e| {
        Error::Message(format!(
            "signalfd: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // No children left: the init's status if we reaped it. Otherwise it was
    // never our child and its exit status is unknown, which must not read as 0.
    let all_reaped = |main: Option<Pid>, exit_code: i32| match main {
        None => Ok(exit_code),
        Some(_) => Err(Error::Message(format!(
            "waitpid: container pid {pid} is not a child of this process"
        ))),
    };

    match libcrun_sys::reap_subprocesses(&mut main, &mut exit_code) {
        Ok(true) => return all_reaped(main, exit_code),
        Ok(false) => {}
        Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => {}
        Err(e) => {
            return Err(Error::Message(format!(
                "waitpid: {}",
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    }
    loop {
        let signo = libcrun_sys::read_signalfd_signo(&sfd).map_err(|e| {
            Error::Message(format!(
                "read from signalfd: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        // Raw `ssi_signo`, so real-time signals are forwarded too.
        if signo == signal_number::CHLD {
            match libcrun_sys::reap_subprocesses(&mut main, &mut exit_code) {
                Ok(true) => return all_reaped(main, exit_code),
                Ok(false) => {}
                Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => {}
                Err(e) => {
                    return Err(Error::Message(format!(
                        "waitpid: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            }
        } else if signo != signal_number::WINCH
            && let Some(target) = main
            && let Err(e) = libcrun_sys::kill_raw(target, signo as i32)
        {
            eprintln!(
                "crun: forward signal {signo} to {}: {e}",
                target.as_raw_nonzero()
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn wait_restored_exit(_pid: i64) -> Result<i32> {
    Err(Error::Message("restore wait requires Linux".into()))
}
