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
    map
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
    let args = process
        .args
        .as_ref()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| ExecError::Message("process.args is empty".into()))?;

    if let Some(ref rlimits) = process.rlimits {
        crate::rlimits::set_rlimits(rlimits).map_err(|e| ExecError::Message(e.to_string()))?;
    }
    if let Some(score) = process.oom_score_adj {
        crate::sysctl::set_oom_score_adj(score).map_err(|e| ExecError::Message(e.to_string()))?;
    }
    crate::caps::apply_process_security(process).map_err(|e| ExecError::Message(e.to_string()))?;
    crate::groups::set_container_groups(process, annotations)
        .map_err(|e| ExecError::Message(e.to_string()))?;
    crate::scheduler::set_scheduler(0, process).map_err(|e| ExecError::Message(e.to_string()))?;
    crate::io_priority::set_io_priority(0, process)
        .map_err(|e| ExecError::Message(e.to_string()))?;
    crate::scheduler::apply_exec_cpu_affinity_final(process)
        .map_err(|e| ExecError::Message(e.to_string()))?;

    let cwd = process.cwd.as_deref().unwrap_or("/");
    crate::chdir::safe_chdir(cwd).map_err(|e| ExecError::Message(e.to_string()))?;

    let mut cmd = Command::new(OsStr::new(&args[0]));
    if args.len() > 1 {
        cmd.args(&args[1..]);
    }
    cmd.env_clear();
    for (k, v) in env_map(process) {
        cmd.env(k, v);
    }
    // cwd already applied via safe_chdir; keep Command consistent.
    cmd.current_dir(".");

    let err = cmd.exec();
    Err(ExecError::Message(format!("exec `{}`: {err}", args[0])))
}

/// Close fds ≥ `preserve_fds + 3` before exec (C `mark_or_close_fds_ge_than`).
#[cfg(target_os = "linux")]
pub fn close_preserved_fds(preserve_fds: u32, close_now: bool) -> Result<(), ExecError> {
    let n = (preserve_fds as i32).saturating_add(3);
    libcrun_sys::mark_or_close_fds_ge(n, close_now)
        .map_err(|e| ExecError::Message(format!("close fds ≥ {n}: {e}")))
}

#[cfg(not(target_os = "linux"))]
pub fn close_preserved_fds(_preserve_fds: u32, _close_now: bool) -> Result<(), ExecError> {
    Ok(())
}
