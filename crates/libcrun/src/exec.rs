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
    let (
        annotations,
        container_process,
        configured_ns,
        no_new_keyring,
        seccomp_cfg,
        intel_rdt,
        memory_policy,
        personality,
    ) = {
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
                let linux = spec.linux.as_ref();
                let seccomp = linux.and_then(|l| l.seccomp.clone());
                let rdt = linux.and_then(|l| l.intel_rdt.clone());
                let mem = linux.and_then(|l| l.memory_policy.clone());
                let persona = linux.and_then(|l| l.personality.clone());
                (
                    spec.annotations,
                    spec.process,
                    ns,
                    status.no_new_keyring,
                    seccomp,
                    rdt,
                    mem,
                    persona,
                )
            }
            None => (
                None,
                None,
                Vec::new(),
                status.no_new_keyring,
                None,
                None,
                None,
                None,
            ),
        }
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
        {
            if let Some(ref rl) = cp.rlimits {
                process.rlimits = Some(rl.clone());
            }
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

    // C: rlimits + mempolicy before join so the forked child inherits them.
    if let Some(ref rl) = process.rlimits {
        crun_linux::set_rlimits(rl).map_err(|e| Error::Message(e.to_string()))?;
    }
    crun_linux::set_mempolicy(memory_policy.as_ref()).map_err(|e| Error::Message(e.to_string()))?;

    // C: anonymous session keyring + oom before join so the forked child inherits.
    if !ctx.no_new_keyring && !no_new_keyring {
        let _ = crun_linux::create_keyring(None, process.selinux_label.as_deref());
    }
    if let Some(score) = process.oom_score_adj {
        crun_linux::set_oom_score_adj(score).map_err(|e| Error::Message(e.to_string()))?;
    }
    // C `block_signals` then `PR_SET_DUMPABLE, 0` before join (after oom so
    // /proc/self/oom_score_adj is still writable).
    libcrun_sys::block_all_signals().map_err(|e| Error::Message(format!("block signals: {e}")))?;
    libcrun_sys::set_dumpable(false)
        .map_err(|e| Error::Message(format!("prctl unset dumpable: {e}")))?;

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

    // C `libcrun_join_process`: socketpair sync so the parent can apply
    // execCPUAffinity.initial, join the cgroup, then unblock the grandchild.
    if !detach {
        libcrun_sys::set_child_subreaper()
            .map_err(|e| Error::Message(format!("set child subreaper: {e}")))?;
    }

    use libcrun_sys::rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    let (parent_sock, child_sock) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| Error::Message(format!("exec sync socketpair: {e}")))?;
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

    match fork().map_err(|e| Error::Message(format!("fork: {e}")))? {
        ForkResult::Parent(intermediate) => {
            drop(child_sock);
            // Phase 1: intermediate reports grandchild pid (C join_process_parent_helper).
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
                Err(e) => return Err(Error::Message(format!("read exec sync: {e}"))),
            }
            let mut pid_buf = [0_u8; 4];
            parent_sock
                .read_exact(&mut pid_buf)
                .map_err(|e| Error::Message(format!("read exec pid: {e}")))?;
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
            if let Some(ref aff) = process.exec_cpu_affinity {
                if aff.initial.as_ref().is_some_and(|s| !s.is_empty()) {
                    crun_linux::set_cpu_affinity_from_string(Some(gpid), aff.initial.as_deref())
                        .map_err(|e| kill_gpid(e.to_string()))?;
                }
            }
            if !has_exec_cpu_affinity {
                crun_linux::reset_cpu_affinity(Some(gpid)).map_err(|e| kill_gpid(e.to_string()))?;
            }

            if let Some(ref dest) = dest_cgroup {
                crun_cgroup::join_process_to_cgroup(gpid_i32, init_pid, dest)
                    .map_err(|e| kill_gpid(e.to_string()))?;
            }

            crun_linux::set_scheduler(gpid_i32, &process).map_err(|e| kill_gpid(e.to_string()))?;

            if let Some(ref aff) = process.exec_cpu_affinity {
                if aff.final_.as_ref().is_some_and(|s| !s.is_empty()) {
                    crun_linux::set_cpu_affinity_from_string(Some(gpid), aff.final_.as_deref())
                        .map_err(|e| kill_gpid(e.to_string()))?;
                }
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

            // Unblock grandchild (C writes sizeof(int) status).
            parent_sock
                .write_all(&0_i32.to_ne_bytes())
                .map_err(|e| kill_gpid(format!("unblock exec child: {e}")))?;

            // C `join_process_parent_helper`: receive pty master after unblock,
            // then forward to `--console-socket` on the host (child already
            // chrooted and cannot reach the host path).
            if process.terminal == Some(true) {
                let master = libcrun_sys::recv_fd_as(&parent_sock).map_err(|e| {
                    kill_gpid(format!("receive exec terminal fd: {e}"))
                })?;
                if let Some(ref path) = ctx.console_socket {
                    crun_linux::send_master_to_console_socket(&master, path)
                        .map_err(|e| kill_gpid(e.to_string()))?;
                } else if !detach {
                    // Interactive exec without console-socket: keep master open
                    // for the wait path (C clears ONLCR / sets raw + proxy).
                    use libcrun_sys::rustix::io::{FdFlags, fcntl_setfd};
                    fcntl_setfd(&master, FdFlags::empty())
                        .map_err(|e| kill_gpid(format!("fcntl exec terminal: {e}")))?;
                    std::mem::forget(master);
                }
            }

            // Phase 3: grandchild signals ready-to-exec (or failure).
            // C `write_error_to_pipe` / parent `read` of errno+msg — setup
            // failures (chdir / find_executable) must surface as Err so the
            // CLI exits 255 with the message; podman remaps to 126/127.
            let mut ready = [0_u8; 1];
            match parent_sock.read(&mut ready) {
                Ok(0) => {
                    return Err(Error::Message(
                        "exec child exited before signaling ready".into(),
                    ));
                }
                Ok(_) if ready[0] == 0 => {}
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
                        "exec failed".into()
                    } else {
                        text
                    }));
                }
                Err(e) => return Err(Error::Message(format!("read exec sync: {e}"))),
            }

            // C `write_pid_file`: `"%d"` only, after ready (no trailing `\n`).
            if let Some(ref path) = pid_file {
                std::fs::write(path, format!("{gpid_i32}"))
                    .map_err(|e| Error::Message(format!("write pid-file `{path}`: {e}")))?;
            }

            if detach {
                return Ok(0);
            }
            wait_exec_exit(gpid)
        }
        ForkResult::Child => {
            drop(parent_sock);
            let process = process_for_child;
            let mut child_sock = Some(child_sock);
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
                            Error::Message(format!("open `/proc/{init_pid}/root`: {e}"))
                        })?,
                    )
                };

                join_process_namespaces(init_pid, &configured_ns)
                    .map_err(|e| Error::Message(e.to_string()))?;
                // Become container root after joining the user namespace.
                if configured_ns.iter().any(|t| t == "user") {
                    crun_linux::set_id_init(None, None)
                        .map_err(|e| Error::Message(e.to_string()))?;
                }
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
                // Distinct FD copies across the pidns fork (OwnedFd is not shared).
                let sync_for_grandchild = child_sock
                    .as_ref()
                    .map(|w| w.try_clone())
                    .transpose()
                    .map_err(|e| Error::Message(format!("dup exec sync: {e}")))?;
                match fork().map_err(|e| Error::Message(format!("fork in pidns: {e}")))? {
                    ForkResult::Parent(inner) => {
                        // C: report grandchild pid then exit so the outer parent
                        // reparents and finishes cgroup / affinity setup.
                        drop(sync_for_grandchild);
                        if let Some(mut sock) = child_sock.take() {
                            let raw = inner.as_raw_nonzero().get();
                            let _ = sock.write_all(&[b'0']);
                            let _ = sock.write_all(&raw.to_ne_bytes());
                        }
                        std::process::exit(0);
                    }
                    ForkResult::Child => {
                        drop(child_sock.take());
                        let mut sock = Some(
                            sync_for_grandchild
                                .ok_or_else(|| Error::Message("missing exec sync socket".into()))?,
                        );
                        // Isolate so setup failures can still write the error
                        // payload on `sock` (C `write_error_to_pipe`).
                        let grandchild_result = (|| -> Result<()> {
                            // Wait for parent affinity + cgroup join (C grandchild read).
                            {
                                let s = sock.as_mut().ok_or_else(|| {
                                    Error::Message("missing exec sync socket".into())
                                })?;
                                let mut unblock = [0_u8; 4];
                                s.read_exact(&mut unblock).map_err(|e| {
                                    Error::Message(format!("wait for exec parent setup: {e}"))
                                })?;
                                if i32::from_ne_bytes(unblock) < 0 {
                                    return Err(Error::Message("exec parent setup failed".into()));
                                }
                            }

                            // C `unblock_signals` in the exec grandchild after parent setup.
                            libcrun_sys::unblock_all_signals()
                                .map_err(|e| Error::Message(format!("unblock signals: {e}")))?;

                            libcrun_sys::rustix::process::setsid()
                                .map_err(|e| Error::Message(format!("setsid: {e}")))?;
                            if process.terminal == Some(true)
                                && ctx.console_socket.is_none()
                                && detach
                            {
                                return Err(Error::Message(
                                    "use --console-socket with --detach when a terminal is used"
                                        .into(),
                                ));
                            }
                            if let Some(master) = crun_linux::set_terminal(&process)
                                .map_err(|e| Error::Message(e.to_string()))?
                            {
                                // C sends the pty master to the parent over the sync
                                // socket; the parent forwards to `--console-socket`
                                // (host path is unreachable after chroot).
                                use std::os::fd::{AsFd, AsRawFd};
                                let s = sock.as_mut().ok_or_else(|| {
                                    Error::Message("missing exec sync socket".into())
                                })?;
                                libcrun_sys::send_fd(s.as_fd(), master.as_raw_fd(), &[])
                                    .map_err(|e| {
                                        Error::Message(format!("send exec terminal fd: {e}"))
                                    })?;
                            }
                            crun_linux::apply_process_lsm(&process, false)
                                .map_err(|e| Error::Message(e.to_string()))?;
                            // C `libcrun_set_personality` from container linux.personality.
                            if let Some(ref persona) = personality {
                                crun_linux::set_personality(persona)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            }
                            // Affinity already applied by the parent helper.
                            if let Some((ref bpf, ref flags)) = seccomp_bpf {
                                crun_seccomp::load_seccomp_bpf(bpf, flags.as_deref(), None)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            }
                            let args = process
                                .args
                                .as_ref()
                                .filter(|a| !a.is_empty())
                                .ok_or_else(|| Error::Message("process.args is empty".into()))?;
                            let custom_handler = ctx.configure_handler(
                                annotations.as_ref(),
                                Some(args.as_slice()),
                            )?;
                            // C `exec_process_entrypoint`: chdir (best-effort) →
                            // find_executable → chdir (required) before the ready
                            // sync so failures become OCI runtime errors (podman
                            // 126/127), not a waited process exit 255.
                            let cwd = process.cwd.as_deref().unwrap_or("/");
                            let mut chdir_done = crun_linux::safe_chdir(cwd).is_ok();
                            if custom_handler.is_none() {
                                let path_env = process.env.as_ref().and_then(|env| {
                                    env.iter().find_map(|kv| kv.strip_prefix("PATH="))
                                });
                                crun_utils::find_executable(&args[0], Some(cwd), path_env)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                            }
                            if !chdir_done {
                                crun_linux::safe_chdir(cwd)
                                    .map_err(|e| Error::Message(e.to_string()))?;
                                chdir_done = true;
                            }
                            debug_assert!(chdir_done);
                            // Close sync before close_preserved_fds so rustix does
                            // not see a double-close of this OwnedFd-backed socket.
                            {
                                let s = sock.as_mut().ok_or_else(|| {
                                    Error::Message("missing exec sync socket".into())
                                })?;
                                s.write_all(&[0]).map_err(|e| {
                                    Error::Message(format!("exec ready sync: {e}"))
                                })?;
                            }
                            drop(sock.take());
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
                                exec_process_with_annotations(&process, annotations.as_ref())
                                    .map_err(|e| Error::Message(e.to_string()))
                            }
                        })();
                        if let Err(e) = grandchild_result {
                            // C `write_error_to_pipe`: parent prints + exits 255.
                            let msg = e.to_string();
                            if let Some(mut w) = sock.take() {
                                let _ = w.write_all(&[1]);
                                let _ = w.write_all(msg.as_bytes());
                                let _ = w.write_all(&[0]);
                            }
                            std::process::exit(255);
                        }
                        std::process::exit(0);
                    }
                }
            })();
            if let Err(e) = child_result {
                // Intermediate (pre-pidns) failure: report on sync if still open.
                let msg = e.to_string();
                if let Some(mut w) = child_sock.take() {
                    let _ = w.write_all(&[b'1']);
                    let _ = w.write_all(msg.as_bytes());
                    let _ = w.write_all(&[0]);
                } else {
                    eprintln!("{msg}");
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
            Err(e) => return Err(Error::Message(format!("waitpid: {e}"))),
        }
    }
}
