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
        // C `libcrun_load_process_from_file`: `open \`path\`` then
        // `cannot parse process file: \`…\``.
        let json = std::fs::read_to_string(path).map_err(|e| {
            Error::Message(format!(
                "open `{path}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        Process::from_json(&json)
            .map_err(|e| Error::Message(format!("cannot parse process file: `{e}`")))?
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

    use crate::status::{is_container_paused, is_container_running};
    use crun_linux::{ExecProcessOptions, exec_process_with_options, join_process_namespaces};
    use libcrun_sys::{ForkResult, fork};

    // exec_linux phase 1/4 — pre-fork setup (runtime process): validate the
    // container state, detect the host LSMs, block signals, load the seccomp
    // program, and open the join socketpair. These run before the fork so the
    // child can inherit the fds and the parent can sync over the socket.
    let status = ctx.store().read_status(id)?;
    if !is_container_running(&status)? {
        return Err(Error::Message(format!(
            "the container `{id}` is not running"
        )));
    }
    if is_container_paused(&status)? {
        return Err(Error::Message(format!(
            "cannot exec in a paused container `{id}`"
        )));
    }
    let mut process = build_process(opts)?;
    let (
        annotations,
        container_process,
        container_linux,
        configured_ns,
        has_explicit_ns_path,
        no_new_keyring,
        seccomp_cfg,
        intel_rdt,
        memory_policy,
        personality,
    ) = {
        // C `read_container_config_from_state`: a missing or invalid state
        // config is fatal, never an exec without the container's security setup.
        let config_path = ctx.store().state_dir(id)?.join("config.json");
        let spec = crate::container_api::Container::from_file(&config_path)
            .map_err(|e| Error::Message(e.to_string()))?
            .spec;
        let ns_list = spec.linux.as_ref().and_then(|l| l.namespaces.as_ref());
        let ns: Vec<String> = ns_list
            .map(|list| list.iter().filter_map(|n| n.r#type.clone()).collect())
            .unwrap_or_default();
        let has_explicit = ns_list.is_some_and(|list| {
            list.iter()
                .any(|n| n.path.as_ref().is_some_and(|p| !p.is_empty()))
        });
        let linux = spec.linux.as_ref();
        let seccomp = linux.and_then(|l| l.seccomp.clone());
        let rdt = linux.and_then(|l| l.intel_rdt.clone());
        let mem = linux.and_then(|l| l.memory_policy.clone());
        let persona = linux.and_then(|l| l.personality.clone());
        (
            spec.annotations,
            spec.process,
            spec.linux,
            ns,
            has_explicit,
            status.no_new_keyring,
            seccomp,
            rdt,
            mem,
            persona,
        )
    };
    let container_env = container_process
        .as_ref()
        .and_then(|p| p.env.clone())
        .unwrap_or_default();

    // Inherit oom / user / scheduler / io_priority / rlimits from the container
    // config when the exec process block omits them (C parity).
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
        // C: if process->rlimits_len == 0, use the container config rlimits.
        if process
            .rlimits
            .as_ref()
            .map(|r| r.is_empty())
            .unwrap_or(true)
            && let Some(ref rl) = cp.rlimits
        {
            process.rlimits = Some(rl.clone());
        }
        // C `exec_process_entrypoint`: fall back to container process
        // capabilities when the exec process omits them.
        if process.capabilities.is_none() {
            process.capabilities = cp.capabilities.clone();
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

    // C `initialize_security`: detect the LSMs on the host before joining.
    crun_linux::initialize_security(Some(&process)).map_err(|e| Error::Message(e.to_string()))?;

    // C: rlimits + mempolicy before join so the forked child inherits them.
    if let Some(ref rl) = process.rlimits {
        crun_linux::set_rlimits(rl).map_err(|e| Error::Message(e.to_string()))?;
    }
    crun_linux::set_mempolicy(memory_policy.as_ref()).map_err(|e| Error::Message(e.to_string()))?;

    // C: anonymous session keyring + oom before join so the forked child inherits.
    if !ctx.no_new_keyring && !no_new_keyring {
        crun_linux::create_keyring(None, process.selinux_label.as_deref())
            .map_err(|e| Error::Message(e.to_string()))?;
    }
    if let Some(score) = process.oom_score_adj {
        crun_linux::set_oom_score_adj(score).map_err(|e| Error::Message(e.to_string()))?;
    }
    // C `block_signals` then `PR_SET_DUMPABLE, 0` before join (after oom so
    // /proc/self/oom_score_adj is still writable).
    libcrun_sys::block_all_signals().map_err(|e| {
        Error::Message(format!(
            "sigprocmask: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    libcrun_sys::set_dumpable(false).map_err(|e| {
        Error::Message(format!(
            "prctl unset dumpable: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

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
        let bpf = std::fs::read(&bpf_path).map_err(|e| {
            Error::Message(format!(
                "open `seccomp.bpf`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        Some((bpf, seccomp.flags.clone()))
    } else {
        None
    };
    let seccomp_listener_meta = seccomp_cfg
        .as_ref()
        .and_then(|s| s.listener_metadata.clone())
        .unwrap_or_default();
    let (seccomp_receiver_child, own_seccomp_receiver, seccomp_plugins) = if seccomp_bpf.is_some() {
        crate::create::open_seccomp_notify_fds(
            annotations.as_ref(),
            seccomp_cfg
                .as_ref()
                .and_then(|s| s.listener_path.as_deref()),
        )?
    } else {
        (None, None, None)
    };
    let bundle_for_listener = ctx
        .bundle
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| status.bundle.clone());
    let id_for_listener = id.to_string();

    // C `libcrun_join_process`: socketpair sync so the parent can apply
    // execCPUAffinity.initial, join the cgroup, then unblock the grandchild.
    if !detach {
        libcrun_sys::set_child_subreaper().map_err(|e| {
            Error::Message(format!(
                "prctl set child subreaper: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }

    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    let (parent_sock, child_sock) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| {
        Error::Message(format!(
            "exec sync socketpair: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let mut parent_sock = std::fs::File::from(parent_sock);
    let child_sock = std::fs::File::from(child_sock);

    let dest_cgroup = if !cgroup_path.is_empty() {
        let dest = resolve_exec_cgroup(&cgroup_path, sub_cgroup.as_deref(), init_pid);
        if let Err(e) = crun_cgroup::ensure_not_frozen(&dest) {
            return Err(Error::Message(e.to_string()));
        }
        Some(dest)
    } else {
        None
    };

    let has_exec_cpu_affinity = process.exec_cpu_affinity.as_ref().is_some_and(|a| {
        a.initial.as_ref().is_some_and(|s| !s.is_empty())
            || a.final_.as_ref().is_some_and(|s| !s.is_empty())
    });
    let process_for_child = process.clone();

    // exec_linux phase 2/4 — the fork: the intermediate child joins the
    // container namespaces and forks the exec grandchild, while this parent
    // stays outside to drive the sync handshake.
    match fork().map_err(|e| {
        Error::Message(format!(
            "fork: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })? {
        ForkResult::Parent(intermediate) => {
            // exec_linux phase 3/4 — parent (runtime process): receive the
            // grandchild pid, apply intelrdt/cgroup placement, hand over the pty
            // master, release the child, and wait for or detach from it.
            drop(child_sock);
            drop(seccomp_receiver_child);
            // Intermediate reports grandchild pid (C join_process_parent_helper).
            let mut status = [0_u8; 1];
            match parent_sock.read(&mut status) {
                Ok(0) => {
                    return Err(Error::Message(
                        "exec child exited before signaling ready".into(),
                    ));
                }
                Ok(_) if status[0] == b'0' => {}
                Ok(_) => {
                    let mut msg = Vec::new();
                    let mut buf = [0_u8; 256];
                    loop {
                        match parent_sock.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if let Some(nul) = buf[..n].iter().position(|&b| b == 0) {
                                    msg.extend_from_slice(&buf[..nul]);
                                    break;
                                }
                                msg.extend_from_slice(&buf[..n]);
                            }
                            Err(_) => break,
                        }
                    }
                    let text = String::from_utf8_lossy(&msg).trim().to_string();
                    return Err(Error::Message(if text.is_empty() {
                        "fail startup".into()
                    } else {
                        text
                    }));
                }
                Err(e) => {
                    return Err(Error::Message(format!(
                        "read exec sync: {}",
                        crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                    )));
                }
            }
            let mut pid_buf = [0_u8; 4];
            parent_sock.read_exact(&mut pid_buf).map_err(|e| {
                Error::Message(format!(
                    "read exec pid: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
            let gpid_i32 = i32::from_ne_bytes(pid_buf);

            // Reparent grandchild onto this subreaper (C waitpid intermediate).
            let _ = wait_exec_exit(intermediate);

            let gpid = libcrun_sys::rustix::process::Pid::from_raw(gpid_i32)
                .ok_or_else(|| Error::Message(format!("invalid exec grandchild pid {gpid_i32}")))?;

            // C writes `--pid-file` only in `wait_for_process` after the exec
            // child signals ready (chdir/find_executable succeeded). Writing
            // earlier makes conmon report success and podman keeps exit 255
            // instead of remapping via getOCIRuntimeError to 126/127.

            let kill_gpid = |msg: String| -> Error {
                let _ = libcrun_sys::rustix::process::kill_process(
                    gpid,
                    libcrun_sys::rustix::process::Signal::KILL,
                );
                Error::Message(msg)
            };

            // C: initial affinity (or reset) before joining the target cgroup.
            if let Some(ref aff) = process.exec_cpu_affinity
                && aff.initial.as_ref().is_some_and(|s| !s.is_empty())
            {
                crun_linux::set_cpu_affinity_from_string(Some(gpid), aff.initial.as_deref())
                    .map_err(|e| kill_gpid(e.to_string()))?;
            }
            if !has_exec_cpu_affinity {
                crun_linux::reset_cpu_affinity(Some(gpid)).map_err(|e| kill_gpid(e.to_string()))?;
            }

            if let Some(ref dest) = dest_cgroup {
                crun_cgroup::join_process_to_cgroup(gpid_i32, init_pid, dest)
                    .map_err(|e| kill_gpid(e.to_string()))?;
            }

            crun_linux::set_scheduler(gpid_i32, &process).map_err(|e| kill_gpid(e.to_string()))?;

            if let Some(ref aff) = process.exec_cpu_affinity
                && aff.final_.as_ref().is_some_and(|s| !s.is_empty())
            {
                crun_linux::set_cpu_affinity_from_string(Some(gpid), aff.final_.as_deref())
                    .map_err(|e| kill_gpid(e.to_string()))?;
            }

            // C `libcrun_apply_intelrdt(..., LIBCRUN_INTELRDT_MOVE)` then
            // `libcrun_set_io_priority` before unblocking the grandchild.
            crun_linux::apply_intelrdt(
                id,
                intel_rdt.as_ref(),
                gpid_i32,
                crun_linux::IntelRdtActions::MOVE,
            )
            .map_err(|e| kill_gpid(e.to_string()))?;
            crun_linux::set_io_priority(gpid_i32, &process)
                .map_err(|e| kill_gpid(e.to_string()))?;

            // Unblock grandchild with host own_pid (C writes sizeof(int) status
            // on the sync socket, then own_pid on the exec pipe; we pack the
            // host pid into the unblock word — negative means parent failure).
            parent_sock
                .write_all(&gpid_i32.to_ne_bytes())
                .map_err(|e| {
                    kill_gpid(format!(
                        "unblock exec child: {}",
                        crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                    ))
                })?;

            // C `join_process_parent_helper`: receive pty master after unblock,
            // then forward to `--console-socket` on the host (child already
            // chrooted and cannot reach the host path).
            let mut terminal_master = None;
            if process.terminal == Some(true) {
                let master = libcrun_sys::recv_fd_as(&parent_sock).map_err(|e| {
                    kill_gpid(format!(
                        "recvmsg: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                if let Some(ref path) = ctx.console_socket {
                    crun_linux::send_master_to_console_socket(&master, path)
                        .map_err(|e| kill_gpid(e.to_string()))?;
                } else if !detach {
                    // Interactive exec without console-socket: keep master for
                    // C terminal_setup (clear ONLCR / set raw) + proxy wait.
                    terminal_master = Some(master);
                }
            }

            // Phase 3: grandchild reports exec readiness or failure.
            // C `write_error_to_pipe`: `int` status (0 = ready) then, on
            // failure, a NUL-terminated message. A normal exec closes the
            // CLOEXEC sync socket without writing, so EOF before any byte is
            // success. Setup failures (chdir / find_executable) must surface
            // as Err so the CLI exits 255; podman remaps to 126/127.
            let mut status_buf = [0_u8; 4];
            let mut filled = 0;
            while filled < status_buf.len() {
                match parent_sock.read(&mut status_buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        return Err(Error::Message(format!(
                            "read exec sync: {}",
                            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                        )));
                    }
                }
            }
            if filled != 0 && filled < status_buf.len() {
                return Err(Error::Message(
                    "exec child exited before signaling ready".into(),
                ));
            }
            let ret_from_child = if filled == 0 {
                0
            } else {
                i32::from_ne_bytes(status_buf)
            };
            if ret_from_child != 0 {
                let mut msg = Vec::new();
                let mut buf = [0_u8; 256];
                loop {
                    match parent_sock.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Some(nul) = buf[..n].iter().position(|&b| b == 0) {
                                msg.extend_from_slice(&buf[..nul]);
                                break;
                            }
                            msg.extend_from_slice(&buf[..n]);
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&msg).trim().to_string();
                return Err(Error::Message(if text.is_empty() {
                    "exec failed".into()
                } else {
                    text
                }));
            }

            // C `write_pid_file`: `"%d"` only, after ready (no trailing `\n`).
            if let Some(ref path) = pid_file {
                crate::create::write_pid_file_at(path, i64::from(gpid_i32))?;
            }

            // C: after ready, receive NEW_LISTENER over the plugin socketpair
            // and fold it into `wait_for_process` (listenerPath already sent).
            let seccomp_notify = if let Some(own) = own_seccomp_receiver {
                use std::os::fd::AsFd;
                Some(libcrun_sys::recv_fd(own.as_fd()).map_err(|e| {
                    kill_gpid(format!(
                        "recvmsg: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?)
            } else {
                None
            };

            if detach {
                return Ok(0);
            }

            if let Some(ref master) = terminal_master {
                // C exec parent sizes the master before terminal_setup /
                // wait_for_process (ONLCR/raw applied inside the wait helper).
                let (rows, cols) = process
                    .console_size
                    .as_ref()
                    .map(|s| (s.height.unwrap_or(0) as u16, s.width.unwrap_or(0) as u16))
                    .unwrap_or((0, 0));
                if let Err(e) = crun_linux::setup_size(master, rows, cols) {
                    crun_linux::flush_fd_to_err(master);
                    return Err(kill_gpid(e.to_string()));
                }
            }

            let notify_conf =
                crate::create::notify_load_conf(ctx, &id_for_listener, &bundle_for_listener);
            crate::create::wait_container_exit_maybe_tty(
                i64::from(gpid_i32),
                false,
                None,
                terminal_master,
                seccomp_notify,
                seccomp_plugins,
                notify_conf,
            )
        }
        ForkResult::Child => {
            // exec_linux phase 4/4 — intermediate child: join the container
            // namespaces, then fork the exec grandchild that applies the process
            // setup and execs the command. The closure below forks once more for
            // that grandchild.
            drop(parent_sock);
            drop(own_seccomp_receiver);
            let mut process = process_for_child;
            let mut child_sock = Some(child_sock);
            let mut seccomp_receiver = seccomp_receiver_child;
            let child_result = (|| -> Result<()> {
                // Open the container root before setns(mnt): with userns create
                // we chroot rather than pivot, so joining mntns alone still
                // sees the host tree — `/proc/<pid>/root` is the real rootfs.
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
                            Error::Message(format!(
                                "open `/proc/{init_pid}/root`: {}",
                                crun_utils::errno_message(e.raw_os_error())
                            ))
                        })?,
                    )
                };

                join_process_namespaces(
                    init_pid,
                    &configured_ns,
                    Some(&status),
                    has_explicit_ns_path,
                )
                .map_err(|e| Error::Message(e.to_string()))?;
                // Become container root after joining the user namespace
                // (C `set_id_init(container)` — use process uid/gid when root
                // is unmapped).
                if configured_ns.iter().any(|t| t == "user") {
                    crun_linux::set_id_init(container_linux.as_ref(), Some(&process))
                        .map_err(|e| Error::Message(e.to_string()))?;
                }
                if let Some(root_fd) = container_root {
                    use libcrun_sys::rustix::process::{chdir, fchdir};
                    fchdir(&root_fd).map_err(|e| {
                        Error::Message(format!(
                            "fchdir container root: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?;
                    std::os::unix::fs::chroot(".").map_err(|e| {
                        Error::Message(format!(
                            "chroot container root: {}",
                            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                        ))
                    })?;
                    chdir("/").map_err(|e| {
                        Error::Message(format!(
                            "chdir / after chroot: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?;
                }
                // C `libcrun_reopen_dev_null` after joining the mount namespace.
                crun_linux::reopen_dev_null().map_err(|e| Error::Message(e.to_string()))?;
                // Distinct FD copies across the pidns fork (OwnedFd is not shared).
                let sync_for_grandchild = child_sock
                    .as_ref()
                    .map(|w| w.try_clone())
                    .transpose()
                    .map_err(|e| {
                        Error::Message(format!(
                            "dup exec sync: {}",
                            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                        ))
                    })?;
                match fork().map_err(|e| {
                    Error::Message(format!(
                        "fork in pidns: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })? {
                    ForkResult::Parent(inner) => {
                        // C: report grandchild pid then exit so the outer parent
                        // reparents and finishes cgroup / affinity setup.
                        drop(sync_for_grandchild);
                        if let Some(mut sock) = child_sock.take() {
                            let raw = inner.as_raw_nonzero().get();
                            let _ = sock.write_all(b"0");
                            let _ = sock.write_all(&raw.to_ne_bytes());
                        }
                        libcrun_sys::exit_immediately(0);
                    }
                    ForkResult::Child => {
                        drop(child_sock.take());
                        let mut sock =
                            Some(sync_for_grandchild.ok_or_else(|| {
                                Error::Message("missing exec sync socket".into())
                            })?);
                        // Isolate so setup failures can still write the error
                        // payload on `sock` (C `write_error_to_pipe`).
                        let grandchild_result = (|| -> Result<()> {
                            // Wait for parent affinity + cgroup join; the
                            // unblock word is the host own_pid (C exec pipe).
                            let own_pid = {
                                let s = sock.as_mut().ok_or_else(|| {
                                    Error::Message("missing exec sync socket".into())
                                })?;
                                let mut unblock = [0_u8; 4];
                                s.read_exact(&mut unblock).map_err(|e| {
                                    Error::Message(format!(
                                        "wait for exec parent setup: {}",
                                        crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                                    ))
                                })?;
                                let pid = i32::from_ne_bytes(unblock);
                                if pid < 0 {
                                    return Err(Error::Message("exec parent setup failed".into()));
                                }
                                pid
                            };

                            // C `unblock_signals` in the exec grandchild after parent setup.
                            libcrun_sys::unblock_all_signals().map_err(|e| {
                                Error::Message(format!(
                                    "sigprocmask: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            })?;

                            libcrun_sys::rustix::process::setsid().map_err(|e| {
                                Error::Message(format!(
                                    "setsid: {}",
                                    crun_utils::errno_message(e.raw_os_error())
                                ))
                            })?;
                            if process.terminal == Some(true)
                                && ctx.console_socket.is_none()
                                && detach
                            {
                                return Err(Error::Message(
                                    "use --console-socket with --detach when a terminal is used"
                                        .into(),
                                ));
                            }
                            // C: `set_id_init` immediately before `open_terminal`
                            // (setresuid may have been reset across the pidns fork).
                            if process.terminal == Some(true) {
                                crun_linux::set_id_init(container_linux.as_ref(), Some(&process))
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            }
                            // C `libcrun_join_process` uses `open_terminal` (no
                            // `/dev/console` / no in-child console_size — parent
                            // sizes the master).
                            if let Some(master) = crun_linux::open_terminal(&process)
                                .map_err(|e| Error::Message(e.to_string()))?
                            {
                                // C sends the pty master to the parent over the sync
                                // socket; the parent forwards to `--console-socket`
                                // (host path is unreachable after chroot).
                                use std::os::fd::{AsFd, AsRawFd};
                                let s = sock.as_mut().ok_or_else(|| {
                                    Error::Message("missing exec sync socket".into())
                                })?;
                                libcrun_sys::send_fd(s.as_fd(), master.as_raw_fd(), &[]).map_err(
                                    |e| {
                                        Error::Message(format!(
                                            "sendmsg: {}",
                                            crun_utils::errno_message(e.raw_os_error())
                                        ))
                                    },
                                )?;
                            }
                            // Affinity already applied by the parent helper.
                            let args = process.args.clone().filter(|a| !a.is_empty()).ok_or_else(
                                || Error::Message("executable path not specified".into()),
                            )?;
                            let custom_handler =
                                ctx.configure_handler(annotations.as_ref(), Some(args.as_slice()))?;
                            // C `exec_process_entrypoint`: soft chdir early
                            // (`cwd` defaults to `/`), then clearenv/env/HOME,
                            // LSM, soft find (ENOENT hard even with a handler;
                            // other errors retry after setuid), personality.
                            let cwd = process.cwd.clone().filter(|c| !c.is_empty());
                            let cwd_str = cwd.as_deref().unwrap_or("/");
                            let mut chdir_done = crun_linux::safe_chdir(cwd_str).is_ok();
                            let uid_for_env =
                                process.user.as_ref().and_then(|u| u.uid).unwrap_or(0);
                            // C exec entrypoint does not set LISTEN_*/NOTIFY here
                            // (those are create `setup_environment` only).
                            crun_linux::setup_environment(&mut process, uid_for_env, 0, None)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            crun_linux::apply_process_lsm(&process, false)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            let path_env = process
                                .env
                                .as_ref()
                                .and_then(|env| env.iter().find_map(|kv| kv.strip_prefix("PATH=")));
                            let mut resolved_exec_path: Option<String> = None;
                            match crun_utils::find_executable(&args[0], cwd.as_deref(), path_env) {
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
                            if let Some(ref persona) = personality {
                                crun_linux::set_personality(persona)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            }
                            // C `mark_or_close_fds_ge_than(..., false)` then
                            // `reopen_dev_null` before seccomp/caps.
                            crun_linux::close_preserved_fds(preserve_fds, false)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            crun_linux::reopen_dev_null()
                                .map_err(|e| Error::Message(e.to_string()))?;
                            // C: seccomp before caps when `!noNewPrivileges`,
                            // after caps when NNP.
                            let no_new_privs = process.no_new_privileges.unwrap_or(false);
                            let apply_seccomp =
                                |receiver: &mut Option<std::os::fd::OwnedFd>| -> Result<()> {
                                    let Some((ref bpf, ref flags)) = seccomp_bpf else {
                                        return Ok(());
                                    };
                                    use std::os::fd::AsRawFd;
                                    let listener = receiver.as_ref().map(|fd| {
                                        (
                                            crun_seccomp::SeccompListenerInfo {
                                                container_id: &id_for_listener,
                                                bundle: &bundle_for_listener,
                                                pid: own_pid,
                                                status: "running",
                                                annotations: annotations.as_ref(),
                                                receiver_fd: fd.as_raw_fd(),
                                            },
                                            seccomp_listener_meta.as_str(),
                                        )
                                    });
                                    crun_seccomp::load_seccomp_bpf(bpf, flags.as_deref(), listener)
                                        .map_err(|e| Error::Message(e.to_string()))?;
                                    if let Some(fd) = receiver.take() {
                                        // C closes the receiver after apply; keep
                                        // the OwnedFd from Drop-closing a still-
                                        // inherited duplicate when plugins send.
                                        std::mem::forget(fd);
                                    }
                                    Ok(())
                                };
                            if !no_new_privs {
                                apply_seccomp(&mut seccomp_receiver)?;
                            }
                            // C: setgroups → chown → set_caps(no_exec=handler)
                            // before ready for both handler and execve paths.
                            crun_linux::set_container_groups(&process, annotations.as_ref())
                                .map_err(|e| Error::Message(e.to_string()))?;
                            let uid = process.user.as_ref().and_then(|u| u.uid).unwrap_or(0);
                            let gid = process.user.as_ref().and_then(|u| u.gid).unwrap_or(0);
                            if uid == u32::MAX || gid == u32::MAX {
                                return Err(Error::Message(format!("invalid user `{uid}:{gid}`")));
                            }
                            crun_linux::maybe_chown_std_streams(uid, gid)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            crun_linux::apply_process_security(&process, custom_handler.is_some())
                                .map_err(|e| Error::Message(e.to_string()))?;
                            // C post-setuid find_executable when early lookup
                            // soft-failed; handlers may pass argv0 without +x.
                            // Keep the resolved path so execve does not re-lookup
                            // under seccomp (same as create).
                            if resolved_exec_path.is_none() {
                                match crun_utils::find_executable(
                                    &args[0],
                                    cwd.as_deref(),
                                    path_env,
                                ) {
                                    Ok(p) => resolved_exec_path = Some(p),
                                    Err(e) if custom_handler.is_some() && !args[0].is_empty() => {
                                        let _ = e;
                                        resolved_exec_path = Some(args[0].clone());
                                    }
                                    Err(e) => {
                                        return Err(Error::Message(e.to_string()));
                                    }
                                }
                            }
                            // C: hard chdir after setuid when early attempt failed.
                            if !chdir_done {
                                crun_linux::safe_chdir(cwd_str)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                                chdir_done = true;
                            }
                            debug_assert!(chdir_done);
                            if no_new_privs {
                                apply_seccomp(&mut seccomp_receiver)?;
                            }
                            // C: umask only when `process.user` is set (default
                            // 0022); skip when user omitted so inherited stays.
                            if let Some(ref user) = process.user {
                                let umask_bits = user.umask.unwrap_or(0o022);
                                libcrun_sys::rustix::process::umask(
                                    libcrun_sys::rustix::fs::Mode::from_raw_mode(umask_bits),
                                );
                            }
                            if let Some(ref handler) = custom_handler {
                                // C: `exec_func == NULL` → hard fail before ready, so
                                // the parent sees the error rather than a success.
                                if !handler.supports_exec() {
                                    return Err(Error::Message(
                                        "the handler does not support exec".into(),
                                    ));
                                }
                                // An in-process handler runs the workload itself and
                                // does not return from `exec` on success, so ready is
                                // signalled here: `int` 0 (C `write_error_to_pipe`).
                                {
                                    let s = sock.as_mut().ok_or_else(|| {
                                        Error::Message("missing exec sync socket".into())
                                    })?;
                                    s.write_all(&0_i32.to_ne_bytes()).map_err(|e| {
                                        Error::Message(format!(
                                            "exec ready sync: {}",
                                            crun_utils::errno_message(
                                                e.raw_os_error().unwrap_or(0)
                                            )
                                        ))
                                    })?;
                                }
                                drop(sock.take());
                                // C custom-handler path skips post-ready
                                // mark_or_close; fall back only when the
                                // handler does not close fds itself.
                                let closed = handler
                                    .close_fds(preserve_fds)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                                if !closed {
                                    let _ = crun_linux::close_preserved_fds(preserve_fds, true);
                                }
                                // C exec handler: erase_initial_environment only
                                // (no rewrite_argv); before handler.exec.
                                libcrun_sys::erase_initial_environment();
                                let _ = libcrun_sys::set_process_name(handler.name());
                                crun_linux::apply_process_lsm(&process, true)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                                handler.exec(&args[0], &args).map_err(|_| {
                                    // C create uses errno 0; exec uses `-ret`.
                                    Error::Message(format!(
                                        "exec container process failed with handler as `{}`",
                                        handler.name()
                                    ))
                                })
                            } else {
                                // The sync socket stays open (CLOEXEC) across
                                // execve: the successful exec closes it, which the
                                // parent reads as ready, and an exec failure is
                                // reported on it by the error path below. Other
                                // fds are marked CLOEXEC rather than closed so the
                                // socket survives; execve then drops them as well.
                                crun_linux::close_preserved_fds(preserve_fds, false)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                                exec_process_with_options(
                                    &process,
                                    annotations.as_ref(),
                                    ExecProcessOptions {
                                        security_already_applied: true,
                                        create_exec_error: false,
                                        resolved_exec_path,
                                    },
                                )
                                .map_err(|e| Error::Message(e.to_string()))
                            }
                        })();
                        if let Err(e) = grandchild_result {
                            // C `write_error_to_pipe`: int status + NUL msg.
                            // Use nonzero status so the parent never treats a
                            // message-only failure as ready (C errno may be 0).
                            let msg = e.to_string();
                            if let Some(mut w) = sock.take() {
                                let _ = w.write_all(&1_i32.to_ne_bytes());
                                let _ = w.write_all(msg.as_bytes());
                                let _ = w.write_all(&[0]);
                            }
                            libcrun_sys::exit_immediately(255);
                        }
                        libcrun_sys::exit_immediately(0);
                    }
                }
            })();
            if let Err(e) = child_result {
                // Intermediate (pre-pidns) failure: report on sync if still open.
                let msg = e.to_string();
                if let Some(mut w) = child_sock.take() {
                    let _ = w.write_all(b"1");
                    let _ = w.write_all(msg.as_bytes());
                    let _ = w.write_all(&[0]);
                } else {
                    eprintln!("{msg}");
                }
                libcrun_sys::exit_immediately(255);
            }
            libcrun_sys::exit_immediately(0);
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
        // Match whole path components only: `/foo` must not match `/foobar`.
        if init_cg == prefix || init_cg.starts_with(&(prefix.to_string() + "/")) {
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
    use libcrun_sys::rustix::process::WaitOptions;
    loop {
        match libcrun_sys::waitpid_ignore_stopped(Some(child), WaitOptions::empty()) {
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
            Err(e) => {
                return Err(Error::Message(format!(
                    "waitpid: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    }
}
