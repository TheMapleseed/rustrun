//! Checkpoint / restore entry points (CRIU).

use std::fs;
#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crun_cgroup::CgroupMode;
use crun_criu::{
    self, CheckpointRequest, CheckpointRestoreOptions, CriuError, RestoreMount, RestoreRequest,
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
        let bundle = PathBuf::from(&status.bundle);
        let config_path = bundle.join("config.json");
        let container = Container::from_file(&config_path).ok();
        let (external_mounts, externals, config_file) = if let Some(ref c) = container {
            let mut mounts = collect_dump_external_mounts(c, &rootfs);
            let store = self.store();
            append_masked_path_mounts_for_dump(c, &store, &mut mounts)?;
            let externals = collect_dump_externals(c)?;
            let config_file = resolve_criu_config_file(c);
            (mounts, externals, config_file)
        } else {
            (Vec::new(), Vec::new(), resolve_criu_config_file_default())
        };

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
            std::env::set_current_dir(&abs)
                .map_err(|e| Error::Message(format!("chdir `{}` failed: {e}", abs.display())))?;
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

        let state_dir = store.state_dir(id)?;
        fs::create_dir_all(&state_dir)?;
        fs::write(state_dir.join("config.json"), container.config_json())?;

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
        append_masked_path_mounts(&container, &store, &mut external_mounts)?;
        let prepare_mounts = collect_prepare_mounts(&container, &bundle);
        let inherit_fds = collect_namespace_inherit_fds(&container)?;
        let join_ns = collect_join_ns(&container)?;
        let config_file = resolve_criu_config_file(&container);

        let detach = opts.detach || self.detach;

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
                &opts,
            )?
        } else {
            let (cgroup_rel, _cgroup_abs, _created) =
                crun_cgroup::precreate_cgroup(id, cgroups_path).unwrap_or_else(|_| {
                    (
                        crun_cgroup::make_cgroup_path(cgroups_path, id),
                        PathBuf::new(),
                        false,
                    )
                });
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
                opts: opts.clone(),
            };
            let pid = match crun_criu::restore(&req) {
                Ok(pid) => pid,
                Err(e) => {
                    let _ = store.delete_status(id);
                    return Err(e.into());
                }
            };
            if !cgroup_rel.is_empty() {
                let _ = crun_cgroup::move_process_to_cgroup(pid, &cgroup_rel, None);
                if let Some(res) = resources {
                    let _ = crun_cgroup::update_cgroup_resources(&cgroup_rel, res);
                }
            }
            (cgroup_rel, String::new(), pid)
        };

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
            owner: None,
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
    opts: &CheckpointRestoreOptions,
) -> Result<(String, String, i32)> {
    use libcrun_sys::{ForkResult, fork};

    let (r, w): (OwnedFd, OwnedFd) =
        libcrun_sys::rustix::pipe::pipe_with(libcrun_sys::rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|e| Error::Message(format!("restore proxy pipe: {e}")))?;

    let proxy_pid = match fork().map_err(|e| Error::Message(format!("restore proxy fork: {e}")))? {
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
            std::process::exit(0);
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
    fs::write(state_dir.join("seccomp.bpf"), bpf)
        .map_err(|e| Error::Message(format!("write `{}/seccomp.bpf`: {e}", state_dir.display())))?;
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
                let dir = store.run_dir.join(".empty-directory");
                fs::create_dir_all(&dir).map_err(|e| {
                    Error::Message(format!(
                        "create shared empty directory `{}`: {e}",
                        dir.display()
                    ))
                })?;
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
            let meta = fs::metadata(path)
                .map_err(|e| Error::Message(format!("unable to stat(): `{path}`: {e}")))?;
            out.push(format!("{prefix}[{}]:{key}", meta.ino()));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (path, prefix, key);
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
                let dir = store.run_dir.join(".empty-directory");
                fs::create_dir_all(&dir).map_err(|e| {
                    Error::Message(format!(
                        "create shared empty directory `{}`: {e}",
                        dir.display()
                    ))
                })?;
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

fn collect_namespace_inherit_fds(container: &Container) -> Result<Vec<(i32, String)>> {
    use std::fs::OpenOptions;
    use std::os::fd::IntoRawFd;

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
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| Error::Message(format!("unable to open(): `{path}`: {e}")))?;
        // Must not be CLOEXEC so criu swrk inherits it (rust-criu docs).
        let fd = file.into_raw_fd();
        out.push((fd, key.to_string()));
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
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

#[cfg(target_os = "linux")]
fn wait_restored_exit(pid: i64) -> Result<i32> {
    use libcrun_sys::rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

    let Some(child) = Pid::from_raw(pid as i32) else {
        return Err(Error::Message(format!("invalid container pid {pid}")));
    };
    // Same signalfd drain as create `wait_for_process` (C restore wait path).
    libcrun_sys::block_all_signals()
        .map_err(|e| Error::Message(format!("block signals: {e}")))?;
    let sfd = libcrun_sys::create_signalfd()
        .map_err(|e| Error::Message(format!("signalfd: {e}")))?;

    let try_reap = || -> Result<Option<i32>> {
        match waitpid(Some(child), WaitOptions::NOHANG) {
            Ok(Some((_pid, status))) => {
                if let Some(code) = status.exit_status() {
                    return Ok(Some(code));
                }
                if let Some(sig) = status.terminating_signal() {
                    return Ok(Some(128 + sig as i32));
                }
                Ok(Some(-1))
            }
            Ok(None) => Ok(None),
            Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => Ok(None),
            Err(e) if e == libcrun_sys::rustix::io::Errno::CHILD => Ok(Some(-1)),
            Err(e) => Err(Error::Message(format!("waitpid: {e}"))),
        }
    };

    if let Some(code) = try_reap()? {
        return Ok(code);
    }
    loop {
        let signo = libcrun_sys::read_signalfd_signo(&sfd)
            .map_err(|e| Error::Message(format!("read signalfd: {e}")))?;
        let Some(sig) = Signal::from_named_raw(signo as i32) else {
            continue;
        };
        if sig == Signal::CHILD {
            if let Some(code) = try_reap()? {
                return Ok(code);
            }
        } else if sig != Signal::WINCH {
            let _ = kill_process(child, sig);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn wait_restored_exit(_pid: i64) -> Result<i32> {
    Err(Error::Message("restore wait requires Linux".into()))
}
