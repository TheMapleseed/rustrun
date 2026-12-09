//! Replace the current process with the container process (OCI `process`).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::process::Command;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crun_oci_spec::Process;

#[derive(Debug)]
pub enum ExecError {
    Message(String),
}

impl std::fmt::Display for ExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ExecError {}

fn env_map(process: &Process) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(ref env) = process.env {
        for e in env {
            if let Some((k, v)) = e.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    // C `setup_environment` / `set_home_env`: HOME from passwd, else `/`.
    if map.get("HOME").map(|h| h.is_empty()).unwrap_or(true) {
        let uid = process.user.as_ref().and_then(|u| u.uid).unwrap_or(0);
        let home = match crun_utils::home_for_uid(uid) {
            Some(h) if !h.is_empty() => h,
            _ => {
                // C `libcrun_warning` when `set_home_env` fails.
                eprintln!("cannot detect HOME environment variable, setting default");
                "/".into()
            }
        };
        map.insert("HOME".into(), home);
    }
    map
}

/// C `setup_environment` (+ LISTEN_PID / NOTIFY_SOCKET): clear the real process
/// environ, apply OCI `process.env`, default `HOME`, and optional listen/notify
/// keys. Also updates `process.env` so later `Command::env_clear` + [`env_map`]
/// match `/proc/self/environ` for a paused create-init and `startContainer`.
#[cfg(target_os = "linux")]
pub fn setup_environment(
    process: &mut Process,
    container_uid: u32,
    listen_fds: u32,
    notify_socket: Option<&str>,
) -> Result<(), ExecError> {
    let mut env = process.env.take().unwrap_or_default();
    for e in &env {
        if e.is_empty() || e.starts_with('=') {
            return Err(ExecError::Message(
                "environment variable is not specified".into(),
            ));
        }
        if !e.contains('=') {
            return Err(ExecError::Message(format!("putenv `{e}`")));
        }
    }

    let home_missing = !env
        .iter()
        .any(|e| e.strip_prefix("HOME=").is_some_and(|v| !v.is_empty()));
    if home_missing {
        env.retain(|e| !e.starts_with("HOME="));
        let home = match crun_utils::home_for_uid(container_uid) {
            Some(h) if !h.is_empty() => h,
            _ => {
                // C `libcrun_warning` when `set_home_env` fails.
                eprintln!("cannot detect HOME environment variable, setting default");
                "/".into()
            }
        };
        env.push(format!("HOME={home}"));
    }

    // C: only when `context->listen_fds > 0` (socket activation), not for
    // bare `--preserve-fds`.
    if listen_fds > 0 {
        if !env.iter().any(|e| e.starts_with("LISTEN_PID=")) {
            // C `libcrun_warning` when listen_fds > 0 and LISTEN_PID unset.
            eprintln!("setting LISTEN_PID=1 since no previous configuration was found");
            env.push("LISTEN_PID=1".into());
        }
        // C does not re-set LISTEN_FDS after clearenv; keep the activation
        // count for the container (runc / sd_listen_fds consumers).
        if !env.iter().any(|e| e.starts_with("LISTEN_FDS=")) {
            env.push(format!("LISTEN_FDS={listen_fds}"));
        }
    }

    if let Some(path) = notify_socket.filter(|p| !p.is_empty()) {
        env.retain(|e| !e.starts_with("NOTIFY_SOCKET="));
        env.push(format!("NOTIFY_SOCKET={path}"));
    }

    libcrun_sys::clearenv().map_err(|e| {
        ExecError::Message(format!(
            "clearenv: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    for e in &env {
        let (k, v) = e
            .split_once('=')
            .ok_or_else(|| ExecError::Message(format!("putenv `{e}`")))?;
        if k.is_empty() {
            return Err(ExecError::Message(
                "environment variable is not specified".into(),
            ));
        }
        // C uses `putenv`; message is `putenv \`KEY=VAL\``.
        libcrun_sys::setenv(k, v).map_err(|err| {
            // C: `setenv HOME` / `setenv LISTEN_PID`; other keys via `putenv`.
            let strerror = crun_utils::errno_message(err.raw_os_error());
            if k == "HOME" {
                ExecError::Message(format!("setenv HOME: {strerror}"))
            } else if k == "LISTEN_PID" {
                ExecError::Message(format!("setenv LISTEN_PID: {strerror}"))
            } else {
                ExecError::Message(format!("putenv `{e}`: {strerror}"))
            }
        })?;
    }

    process.env = Some(env);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn setup_environment(
    _process: &mut Process,
    _container_uid: u32,
    _listen_fds: u32,
    _notify_socket: Option<&str>,
) -> Result<(), ExecError> {
    Ok(())
}

/// Options for [`exec_process_with_options`].
#[derive(Debug, Clone, Default)]
pub struct ExecProcessOptions {
    /// Groups/uid/caps/`noNewPrivileges` already applied (C create path does
    /// this before the exec fifo wait so a paused init shows the final caps).
    pub security_already_applied: bool,
    /// Use C `container_init` execve error text (`exec container process…`)
    /// instead of the exec-entrypoint `exec \`path\`` form.
    pub create_exec_error: bool,
    /// Absolute path resolved before seccomp (C `exec_path`). When set, skip
    /// re-running [`crun_utils::find_executable`] under the filter — podman's
    /// default seccomp returns `ENOSYS` for some lookup syscalls after load.
    pub resolved_exec_path: Option<String>,
}

/// `execve` the OCI process. Only returns if exec fails.
pub fn exec_process(process: &Process) -> Result<(), ExecError> {
    exec_process_with_annotations(process, None)
}

/// Like [`exec_process`], honouring `run.oci.keep_original_groups` and
/// `/proc/self/setgroups` deny when `annotations` is provided.
pub fn exec_process_with_annotations(
    process: &Process,
    annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<(), ExecError> {
    exec_process_with_options(process, annotations, ExecProcessOptions::default())
}

/// Like [`exec_process_with_annotations`] with explicit create/exec options.
pub fn exec_process_with_options(
    process: &Process,
    annotations: Option<&HashMap<String, Option<String>>>,
    opts: ExecProcessOptions,
) -> Result<(), ExecError> {
    let args = process
        .args
        .as_ref()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| ExecError::Message("executable path not specified".into()))?;

    if let Some(ref rlimits) = process.rlimits {
        crate::rlimits::set_rlimits(rlimits).map_err(|e| ExecError::Message(e.to_string()))?;
    }
    // C `libcrun_set_oom` runs once, before entering the userns; a rewrite here
    // fails with EACCES once the process is dumpable-reset in a rootless userns.
    if !opts.security_already_applied
        && let Some(score) = process.oom_score_adj
    {
        crate::sysctl::set_oom_score_adj(score).map_err(|e| ExecError::Message(e.to_string()))?;
    }
    // C: umask only when `process.user` is set; default 0022 when umask omitted.
    #[cfg(target_os = "linux")]
    if let Some(ref user) = process.user {
        let umask_bits = user.umask.unwrap_or(0o022);
        libcrun_sys::rustix::process::umask(libcrun_sys::rustix::fs::Mode::from_raw_mode(
            umask_bits,
        ));
    }

    // C: soft chdir only when `process.cwd` is set.
    let cwd_opt = process.cwd.as_deref().filter(|c| !c.is_empty());
    let mut chdir_done = if let Some(cwd) = cwd_opt {
        crate::chdir::safe_chdir(cwd).is_ok()
    } else {
        true
    };

    // C `setup_executable_path`: early lookup; soft-fail non-ENOENT for post-setuid retry.
    // Prefer a path already resolved before seccomp (create/exec entry points).
    let mut exec_path_early: Option<String> = opts.resolved_exec_path.clone();
    if exec_path_early.is_none() && !opts.security_already_applied {
        let path_env = process
            .env
            .as_ref()
            .and_then(|env| env.iter().find_map(|kv| kv.strip_prefix("PATH=")));
        match crun_utils::find_executable(&args[0], cwd_opt, path_env) {
            Ok(p) => exec_path_early = Some(p),
            Err(e)
                if e.raw_os_error()
                    == Some(libcrun_sys::rustix::io::Errno::NOENT.raw_os_error()) =>
            {
                let allow_raw = annotations.is_some_and(|a| {
                    a.get("run.oci.handler")
                        .is_some_and(|v| v.as_ref().is_some_and(|s| !s.is_empty()))
                });
                if !allow_raw {
                    return Err(ExecError::Message(e.to_string()));
                }
            }
            Err(_) => {}
        }
    }

    if !opts.security_already_applied {
        // Scheduler / ioprio need privileges (e.g. IOPRIO_CLASS_RT → CAP_SYS_ADMIN).
        // Apply before set_caps drops them. C also sets these while still privileged
        // (parent `set_scheduler` / child before `libcrun_set_caps`).
        crate::scheduler::set_scheduler(0, process)
            .map_err(|e| ExecError::Message(e.to_string()))?;
        crate::io_priority::set_io_priority(0, process)
            .map_err(|e| ExecError::Message(e.to_string()))?;
        crate::scheduler::apply_exec_cpu_affinity_final(process)
            .map_err(|e| ExecError::Message(e.to_string()))?;

        // C: setgroups → maybe_chown_std_streams → libcrun_set_caps.
        crate::groups::set_container_groups(process, annotations)
            .map_err(|e| ExecError::Message(e.to_string()))?;
        let uid = process.user.as_ref().and_then(|u| u.uid).unwrap_or(0);
        let gid = process.user.as_ref().and_then(|u| u.gid).unwrap_or(0);
        // C: (uid_t/gid_t)-1 means "leave unchanged" for setresuid/setresgid.
        if uid == u32::MAX || gid == u32::MAX {
            return Err(ExecError::Message(format!("invalid user `{uid}:{gid}`")));
        }
        crate::descriptors::maybe_chown_std_streams(uid, gid)
            .map_err(|e| ExecError::Message(e.to_string()))?;
        // Non-handler exec path: execve clears KEEPCAPS (C `no_exec=false`).
        crate::caps::apply_process_security(process, false)
            .map_err(|e| ExecError::Message(e.to_string()))?;
    } else {
        crate::scheduler::apply_exec_cpu_affinity_final(process)
            .map_err(|e| ExecError::Message(e.to_string()))?;
    }

    if !chdir_done {
        if let Some(cwd) = cwd_opt {
            crate::chdir::safe_chdir(cwd).map_err(|e| ExecError::Message(e.to_string()))?;
        }
        chdir_done = true;
    }
    debug_assert!(chdir_done);

    let env = env_map(process);
    let path_env = env.get("PATH").map(String::as_str);
    // C: reuse early success, else retry after setuid (NFS / DAC_OVERRIDE).
    let exec_path = if let Some(p) = exec_path_early {
        p
    } else {
        match crun_utils::find_executable(&args[0], cwd_opt, path_env) {
            Ok(p) => p,
            Err(e) => {
                // C: custom handlers may pass argv0 even when `+x` is missing (e.g. wasm).
                let allow_raw = annotations.is_some_and(|a| {
                    a.get("run.oci.handler")
                        .is_some_and(|v| v.as_ref().is_some_and(|s| !s.is_empty()))
                });
                if allow_raw && !args[0].is_empty() {
                    args[0].clone()
                } else {
                    return Err(ExecError::Message(e.to_string()));
                }
            }
        }
    };

    let mut cmd = Command::new(OsStr::new(&exec_path));
    // Keep argv[0] as specified by the OCI process (C passes original argv).
    cmd.arg0(OsStr::new(&args[0]));
    if args.len() > 1 {
        cmd.args(&args[1..]);
    }
    cmd.env_clear();
    for (k, v) in env {
        cmd.env(k, v);
    }
    // cwd already applied via safe_chdir; keep Command consistent.
    cmd.current_dir(".");

    let err = cmd.exec();
    let errno = err.raw_os_error().unwrap_or(0);
    let strerror = crun_utils::errno_message(errno);
    if opts.create_exec_error {
        // C `container_init` + `crun_error_write_warning_and_release`:
        // `msg: strerror` (podman matches `no such file or directory` → 127).
        if errno == libcrun_sys::rustix::io::Errno::NOENT.raw_os_error() {
            Err(ExecError::Message(format!(
                "exec container process (missing dynamic library?) `{exec_path}`: {strerror}"
            )))
        } else {
            Err(ExecError::Message(format!(
                "exec container process `{exec_path}`: {strerror}"
            )))
        }
    } else {
        // C `libcrun_fail_with_error`: log `exec \`path\`: strerror`.
        Err(ExecError::Message(format!(
            "exec `{exec_path}`: {strerror}"
        )))
    }
}

/// Close fds ≥ `preserve_fds + 3` before exec (C `mark_or_close_fds_ge_than`).
#[cfg(target_os = "linux")]
pub fn close_preserved_fds(preserve_fds: u32, close_now: bool) -> Result<(), ExecError> {
    let n = (preserve_fds as i32).saturating_add(3);
    // C `mark_or_close_fds_ge_than`: primary path is `close_range from `%d``.
    libcrun_sys::mark_or_close_fds_ge(n, close_now).map_err(|e| {
        ExecError::Message(format!(
            "close_range from `{n}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(target_os = "linux"))]
pub fn close_preserved_fds(_preserve_fds: u32, _close_now: bool) -> Result<(), ExecError> {
    Ok(())
}
