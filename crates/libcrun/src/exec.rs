//! OCI `exec` — join a running container and run another process.

use crate::error::{Error, Result};
use crate::oci_spec::Process;
use crate::runtime::RuntimeContext;

/// Options for `exec` (CLI / process.json).
#[derive(Debug, Clone, Default)]
pub struct ExecOptions {
    /// Path to a process.json (OCI Process); overrides `process` when set.
    pub process_file: Option<String>,
    /// Inline process (from remaining CLI args / constructed by the CLI).
    pub process: Option<Process>,
    pub tty: bool,
    pub cwd: Option<String>,
    pub user: Option<(u32, Option<u32>)>,
    pub env: Vec<String>,
    pub caps: Vec<String>,
    pub no_new_privs: bool,
    pub cgroup: Option<String>,
    pub process_label: Option<String>,
    pub apparmor: Option<String>,
    /// Merge container config `process.env` under the exec process env
    /// (C `libcrun_exec_options_s.merge_env`).
    pub merge_env: bool,
}

impl RuntimeContext {
    /// Exec into a running container. Returns the process exit code when not detached.
    pub fn exec(&self, id: &str, opts: &ExecOptions) -> Result<i32> {
        #[cfg(target_os = "linux")]
        {
            exec_linux(self, id, opts)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, opts);
            Err(Error::Message("exec requires a Linux host".into()))
        }
    }
}

#[cfg(target_os = "linux")]
fn build_process(opts: &ExecOptions) -> Result<Process> {
    let mut process = if let Some(ref path) = opts.process_file {
        let json = std::fs::read_to_string(path)
            .map_err(|e| Error::Message(format!("read process file `{path}`: {e}")))?;
        Process::from_json(&json).map_err(|e| Error::Message(format!("parse process file: {e}")))?
    } else if let Some(ref p) = opts.process {
        p.clone()
    } else {
        return Err(Error::Message(
            "exec: need a process file (`-p`) or command arguments".into(),
        ));
    };

    if let Some(ref cwd) = opts.cwd {
        process.cwd = Some(cwd.clone());
    }
    if let Some((uid, gid)) = opts.user {
        let mut user = process.user.take().unwrap_or_default();
        user.uid = Some(uid);
        if let Some(g) = gid {
            user.gid = Some(g);
        }
        process.user = Some(user);
    }
    if !opts.env.is_empty() {
        let mut env = process.env.take().unwrap_or_default();
        env.extend(opts.env.iter().cloned());
        process.env = Some(env);
    }
    if opts.tty {
        process.terminal = Some(true);
    }
    if opts.no_new_privs {
        process.no_new_privileges = Some(true);
    }
    if let Some(ref label) = opts.process_label {
        process.selinux_label = Some(label.clone());
    }
    if let Some(ref profile) = opts.apparmor {
        process.apparmor_profile = Some(profile.clone());
    }
    // Match C `build_process_json` for `--cap`: effective/bounding/ambient/permitted
    // only (no inheritable). Ambient raise without inheritable is ignored → CapAmb=0.
    if !opts.caps.is_empty() {
        let mut caps = process.capabilities.take().unwrap_or_default();
        let list = opts.caps.clone();
        caps.bounding = Some(list.clone());
        caps.effective = Some(list.clone());
        caps.permitted = Some(list.clone());
        caps.ambient = Some(list);
        caps.inheritable = None;
        process.capabilities = Some(caps);
    }
    Ok(process)
}

#[cfg(target_os = "linux")]
fn exec_linux(ctx: &RuntimeContext, id: &str, opts: &ExecOptions) -> Result<i32> {
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;

    use crate::status::check_pid_valid;
    use crun_linux::{exec_process_with_annotations, join_process_namespaces};
    use libcrun_sys::{ForkResult, fork};

    let status = ctx.store().read_status(id)?;
    if !check_pid_valid(&status) {
        return Err(Error::Message(format!(
            "cannot exec in a container that is not running: `{id}`"
        )));
    }
    let mut process = build_process(opts)?;
    let (annotations, container_process, configured_ns, no_new_keyring, seccomp_cfg) = {
        let config_path = ctx.store().state_dir(id)?.join("config.json");
        match std::fs::read_to_string(&config_path)
            .ok()
            .and_then(|j| crate::oci_spec::Spec::from_json(&j).ok())
        {
            Some(spec) => {
                let ns: Vec<String> = spec
                    .linux
                    .as_ref()
                    .and_then(|l| l.namespaces.as_ref())
                    .map(|list| list.iter().filter_map(|n| n.r#type.clone()).collect())
                    .unwrap_or_default();
                let seccomp = spec.linux.as_ref().and_then(|l| l.seccomp.clone());
                (
                    spec.annotations,
                    spec.process,
                    ns,
                    status.no_new_keyring,
                    seccomp,
                )
            }
            None => (None, None, Vec::new(), status.no_new_keyring, None),
        }
    };
    let container_env = container_process
        .as_ref()
        .and_then(|p| p.env.clone())
        .unwrap_or_default();

    // Inherit oom / user / scheduler / io_priority from the container config
    // when the exec process block omits them (C parity).
    if let Some(ref cp) = container_process {
        if process.oom_score_adj.is_none() {
            process.oom_score_adj = cp.oom_score_adj;
        }
        if process.user.is_none() {
            process.user = cp.user.clone();
        }
        if process.scheduler.is_none() {
            process.scheduler = cp.scheduler.clone();
        }
        if process.io_priority.is_none() {
            process.io_priority = cp.io_priority.clone();
        }
        if process.selinux_label.is_none() {
            process.selinux_label = cp.selinux_label.clone();
        }
        if process.apparmor_profile.is_none() {
            process.apparmor_profile = cp.apparmor_profile.clone();
        }
    }

    if (opts.merge_env || process.env.as_ref().map(|e| e.is_empty()).unwrap_or(true))
        && !container_env.is_empty()
    {
        let mut env = container_env;
        if let Some(ref extra) = process.env {
            for e in extra {
                if let Some((k, _)) = e.split_once('=') {
                    env.retain(|old| !old.starts_with(&format!("{k}=")));
                }
                env.push(e.clone());
            }
        }
        process.env = Some(env);
    }

    // C: anonymous session keyring + oom before join so the forked child inherits.
    if !ctx.no_new_keyring && !no_new_keyring {
        let _ = crun_linux::create_keyring(None, process.selinux_label.as_deref());
    }
    if let Some(score) = process.oom_score_adj {
        crun_linux::set_oom_score_adj(score).map_err(|e| Error::Message(e.to_string()))?;
    }

    if let Some(ref sub) = opts.cgroup {
        // C `path_has_dot_dot_component`.
        if sub.split('/').any(|p| p == "..") {
            return Err(Error::Message(format!(
                "invalid cgroup path `{sub}`: `..` components are not allowed"
            )));
        }
    }

    let init_pid = status.pid as i32;
    let cgroup_path = status.cgroup_path.clone();
    let sub_cgroup = opts.cgroup.clone();
    let detach = ctx.detach;
    let preserve_fds = ctx.preserve_fds;
    let pid_file = ctx.pid_file.clone();

    // C `libcrun_open_seccomp_bpf` before setns — host state dir is unreachable
    // after joining the container mount namespace.
    let seccomp_bpf = if let Some(ref seccomp) = seccomp_cfg {
        let bpf_path = ctx.store().state_dir(id)?.join("seccomp.bpf");
        let bpf = std::fs::read(&bpf_path)
            .map_err(|e| Error::Message(format!("open `seccomp.bpf`: {e}")))?;
        Some((bpf, seccomp.flags.clone()))
    } else {
        None
    };

    // Sync pipe: grandchild writes 0 on success (before exec) or 1 on failure.
    let (sync_r, sync_w): (OwnedFd, OwnedFd) =
        libcrun_sys::rustix::pipe::pipe_with(libcrun_sys::rustix::pipe::PipeFlags::CLOEXEC)
            .map_err(|e| Error::Message(format!("exec sync pipe: {e}")))?;
    let mut sync_r = std::fs::File::from(sync_r);
    let sync_w = std::fs::File::from(sync_w);

    match fork().map_err(|e| Error::Message(format!("fork: {e}")))? {
        ForkResult::Parent(child) => {
            drop(sync_w);
            let pid = i64::from(child.as_raw_nonzero().get());
            if let Some(ref path) = pid_file {
                std::fs::write(path, format!("{pid}\n"))
                    .map_err(|e| Error::Message(format!("write pid-file `{path}`: {e}")))?;
            }
            if !cgroup_path.is_empty() {
                let dest = resolve_exec_cgroup(&cgroup_path, sub_cgroup.as_deref(), init_pid);
                // C `libcrun_cgroup_ensure_not_frozen` before joining a
                // container-managed sub-cgroup (exec would hang forever).
                if let Err(e) = crun_cgroup::ensure_not_frozen(&dest) {
                    let _ = libcrun_sys::rustix::process::kill_process(
                        child,
                        libcrun_sys::rustix::process::Signal::KILL,
                    );
                    return Err(Error::Message(e.to_string()));
                }
                let _ = crun_cgroup::move_process_to_cgroup(pid as i32, &dest, None);
            }
            let mut buf = [0_u8; 1];
            match sync_r.read(&mut buf) {
                Ok(0) => {
                    return Err(Error::Message(
                        "exec child exited before signaling ready".into(),
                    ));
                }
                Ok(_) if buf[0] == 0 => {}
                Ok(_) => {
                    // Child already printed the error; surface a generic failure.
                    return Err(Error::Message("exec failed".into()));
                }
                Err(e) => {
                    return Err(Error::Message(format!("read exec sync: {e}")));
                }
            }
            if detach {
                return Ok(0);
            }
            wait_exec_exit(child)
        }
        ForkResult::Child => {
            drop(sync_r);
            let mut sync_w = Some(sync_w);
            let child_result = (|| -> Result<()> {
                // Open the container root before setns(mnt): with userns create
                // we chroot rather than pivot, so joining mntns alone still
                // sees the host tree — `/proc/<pid>/root` is the real rootfs.
                #[cfg(target_os = "linux")]
                let container_root = {
                    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
                    let path = format!("/proc/{init_pid}/root");
                    Some(
                        open(
                            path.as_str(),
                            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                            Mode::empty(),
                        )
                        .map_err(|e| {
                            Error::Message(format!("open `/proc/{init_pid}/root`: {e}"))
                        })?,
                    )
                };
                #[cfg(not(target_os = "linux"))]
                let container_root: Option<()> = None;

                join_process_namespaces(init_pid, &configured_ns)
                    .map_err(|e| Error::Message(e.to_string()))?;
                // Become container root after joining the user namespace.
                if configured_ns.iter().any(|t| t == "user") {
                    crun_linux::set_id_init(None, None)
                        .map_err(|e| Error::Message(e.to_string()))?;
                }
                #[cfg(target_os = "linux")]
                if let Some(root_fd) = container_root {
                    use libcrun_sys::rustix::process::{chdir, fchdir};
                    fchdir(&root_fd)
                        .map_err(|e| Error::Message(format!("fchdir container root: {e}")))?;
                    std::os::unix::fs::chroot(".")
                        .map_err(|e| Error::Message(format!("chroot container root: {e}")))?;
                    chdir("/").map_err(|e| Error::Message(format!("chdir / after chroot: {e}")))?;
                }
                // C `libcrun_reopen_dev_null` after joining the mount namespace.
                crun_linux::reopen_dev_null().map_err(|e| Error::Message(e.to_string()))?;
                // Clone before the pidns fork so each process owns a distinct FD
                // (rustix forbids using an OwnedFd after the other fork sibling closes it).
                let sync_w_for_exec = sync_w
                    .as_ref()
                    .map(|w| w.try_clone())
                    .transpose()
                    .map_err(|e| Error::Message(format!("dup exec sync: {e}")))?;
                match fork().map_err(|e| Error::Message(format!("fork in pidns: {e}")))? {
                    ForkResult::Parent(inner) => {
                        drop(sync_w.take());
                        drop(sync_w_for_exec);
                        if detach {
                            // Orphan the exec process; parent already waits on sync.
                            std::process::exit(0);
                        }
                        let code = wait_exec_exit(inner)?;
                        std::process::exit(code);
                    }
                    ForkResult::Child => {
                        drop(sync_w.take());
                        let mut sync_w = sync_w_for_exec;
                        libcrun_sys::rustix::process::setsid()
                            .map_err(|e| Error::Message(format!("setsid: {e}")))?;
                        if process.terminal == Some(true) && ctx.console_socket.is_none() && detach
                        {
                            return Err(Error::Message(
                                "use --console-socket with --detach when a terminal is used".into(),
                            ));
                        }
                        if let Some(master) = crun_linux::set_terminal(&process)
                            .map_err(|e| Error::Message(e.to_string()))?
                        {
                            if let Some(ref path) = ctx.console_socket {
                                crun_linux::send_master_to_console_socket(&master, path)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            } else {
                                use libcrun_sys::rustix::io::{FdFlags, fcntl_setfd};
                                fcntl_setfd(&master, FdFlags::empty())
                                    .map_err(|e| Error::Message(format!("fcntl master: {e}")))?;
                                std::mem::forget(master);
                            }
                        }
                        crun_linux::apply_process_lsm(&process)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        crun_linux::apply_exec_cpu_affinity_initial(&process)
                            .map_err(|e| Error::Message(e.to_string()))?;
                        // C: parent opened `seccomp.bpf` before setns; load here.
                        if let Some((ref bpf, ref flags)) = seccomp_bpf {
                            crun_seccomp::load_seccomp_bpf(bpf, flags.as_deref(), None)
                                .map_err(|e| Error::Message(e.to_string()))?;
                        }
                        // Probe + signal ready before close_preserved_fds, which
                        // would otherwise close the sync pipe FD.
                        let args = process
                            .args
                            .as_ref()
                            .filter(|a| !a.is_empty())
                            .ok_or_else(|| Error::Message("process.args is empty".into()))?;
                        // Re-configure in this process (not across fork).
                        let custom_handler =
                            ctx.configure_handler(annotations.as_ref(), Some(args.as_slice()))?;
                        // C skips the on-disk executable check when a handler runs.
                        if custom_handler.is_none() && !std::path::Path::new(&args[0]).exists() {
                            return Err(Error::Message(format!(
                                "executable file `{}` not found",
                                args[0]
                            )));
                        }
                        if let Some(mut w) = sync_w.take() {
                            let _ = w.write_all(&[0]);
                        }
                        if let Some(ref handler) = custom_handler {
                            let closed = handler
                                .close_fds(preserve_fds)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            if !closed {
                                crun_linux::close_preserved_fds(preserve_fds, false)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                                crun_linux::close_preserved_fds(preserve_fds, true)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            }
                            crun_linux::apply_exec_cpu_affinity_final(&process)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            handler.exec(&args[0], args).map_err(|e| {
                                Error::Message(format!(
                                    "exec container process failed with handler as `{}`: {e}",
                                    handler.name()
                                ))
                            })
                        } else {
                            crun_linux::close_preserved_fds(preserve_fds, false)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            crun_linux::close_preserved_fds(preserve_fds, true)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            crun_linux::apply_exec_cpu_affinity_final(&process)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            exec_process_with_annotations(&process, annotations.as_ref())
                                .map_err(|e| Error::Message(e.to_string()))
                        }
                    }
                }
            })();
            if let Err(e) = child_result {
                eprintln!("crun-rs exec child: {e}");
                if let Some(mut w) = sync_w.take() {
                    let _ = w.write_all(&[1]);
                }
                std::process::exit(255);
            }
            std::process::exit(0);
        }
    }
}

/// Resolve the cgroup path for an exec process (C `libcrun_cgroup_enter` /
/// `read_unified_cgroup_pid` when no `--cgroup`).
#[cfg(target_os = "linux")]
fn resolve_exec_cgroup(container_cgroup: &str, sub: Option<&str>, init_pid: i32) -> String {
    if let Some(sub) = sub {
        return format!(
            "{}/{}",
            container_cgroup.trim_end_matches('/'),
            sub.trim_start_matches('/')
        );
    }
    // Prefer the init process's current cgroup when it is under the container
    // path (controllers enabled → init moved to a sub-cgroup).
    if let Some(init_cg) = read_unified_cgroup_pid(init_pid) {
        let prefix = container_cgroup.trim_end_matches('/');
        if init_cg == prefix
            || init_cg.starts_with(&(prefix.to_string() + "/"))
            || init_cg.starts_with(prefix)
        {
            // Normalize: status paths are like `/foo`; /proc may use the same.
            if init_cg.starts_with('/') {
                return init_cg;
            }
            return format!("/{init_cg}");
        }
    }
    container_cgroup.to_string()
}

#[cfg(target_os = "linux")]
fn read_unified_cgroup_pid(pid: i32) -> Option<String> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn wait_exec_exit(child: libcrun_sys::rustix::process::Pid) -> Result<i32> {
    use libcrun_sys::rustix::process::{WaitOptions, waitpid};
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
