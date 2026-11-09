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
    if !opts.caps.is_empty() {
        let mut caps = process.capabilities.take().unwrap_or_default();
        let list = opts.caps.clone();
        caps.bounding = Some(list.clone());
        caps.effective = Some(list.clone());
        caps.permitted = Some(list.clone());
        caps.inheritable = Some(list.clone());
        caps.ambient = Some(list);
        process.capabilities = Some(caps);
    }
    Ok(process)
}

#[cfg(target_os = "linux")]
fn exec_linux(ctx: &RuntimeContext, id: &str, opts: &ExecOptions) -> Result<i32> {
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
    let (annotations, container_env) = {
        let config_path = ctx.store().state_dir(id)?.join("config.json");
        match std::fs::read_to_string(&config_path)
            .ok()
            .and_then(|j| crate::oci_spec::Spec::from_json(&j).ok())
        {
            Some(spec) => (
                spec.annotations,
                spec.process.and_then(|p| p.env).unwrap_or_default(),
            ),
            None => (None, Vec::new()),
        }
    };
    if opts.merge_env || process.env.as_ref().map(|e| e.is_empty()).unwrap_or(true) {
        if !container_env.is_empty() {
            let mut env = container_env;
            if let Some(ref extra) = process.env {
                for e in extra {
                    // Later entries override earlier ones with the same key.
                    if let Some((k, _)) = e.split_once('=') {
                        env.retain(|old| !old.starts_with(&format!("{k}=")));
                    }
                    env.push(e.clone());
                }
            }
            process.env = Some(env);
        }
    }
    let init_pid = status.pid as i32;
    let cgroup_path = status.cgroup_path.clone();
    let sub_cgroup = opts.cgroup.clone();
    let detach = ctx.detach;
    let preserve_fds = ctx.preserve_fds;
    let pid_file = ctx.pid_file.clone();

    match fork().map_err(|e| Error::Message(format!("fork: {e}")))? {
        ForkResult::Parent(child) => {
            let pid = i64::from(child.as_raw_nonzero().get());
            if let Some(ref path) = pid_file {
                std::fs::write(path, format!("{pid}\n"))
                    .map_err(|e| Error::Message(format!("write pid-file `{path}`: {e}")))?;
            }
            if !cgroup_path.is_empty() {
                let dest = if let Some(ref sub) = sub_cgroup {
                    format!(
                        "{}/{}",
                        cgroup_path.trim_end_matches('/'),
                        sub.trim_start_matches('/')
                    )
                } else {
                    cgroup_path
                };
                let _ = crun_cgroup::move_process_to_cgroup(pid as i32, &dest, None);
            }
            if detach {
                return Ok(0);
            }
            wait_exec_exit(child)
        }
        ForkResult::Child => {
            let child_result = (|| -> Result<()> {
                join_process_namespaces(init_pid).map_err(|e| Error::Message(e.to_string()))?;
                // After joining the pid ns, fork again so the exec'd process is
                // not the namespace init (C does the same for NEWPID).
                match fork().map_err(|e| Error::Message(format!("fork in pidns: {e}")))? {
                    ForkResult::Parent(inner) => {
                        // Reap the inner process and exit with its status.
                        let code = wait_exec_exit(inner)?;
                        std::process::exit(code);
                    }
                    ForkResult::Child => {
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
            })();
            if let Err(e) = child_result {
                eprintln!("crun-rs exec child: {e}");
                std::process::exit(255);
            }
            std::process::exit(0);
        }
    }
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
