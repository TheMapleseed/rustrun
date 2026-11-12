//! Move a process into a cgroup (`cgroup.procs` write).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::freezer::ensure_not_frozen;
use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};

fn procs_path(cgroup_path: &str, subsystem: Option<&str>, mode: CgroupMode) -> PathBuf {
    let trimmed = cgroup_path.trim_start_matches('/');
    match mode {
        CgroupMode::Unified => Path::new(CGROUP_ROOT).join(trimmed).join("cgroup.procs"),
        CgroupMode::Legacy | CgroupMode::Hybrid => {
            let sub = subsystem.unwrap_or("memory");
            Path::new(CGROUP_ROOT)
                .join(sub)
                .join(trimmed)
                .join("cgroup.procs")
        }
    }
}

fn read_unified_cgroup_pid(pid: i32) -> Option<String> {
    let content = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

enum ProcsErr {
    Open(std::io::Error),
    Write(std::io::Error),
}

impl ProcsErr {
    fn errno(&self) -> Option<i32> {
        match self {
            Self::Open(e) | Self::Write(e) => e.raw_os_error(),
        }
    }

    fn into_cgroup(self, path: &Path) -> CgroupError {
        match self {
            Self::Open(e) => CgroupError::Message(format!(
                "open `{}` for writing: {}",
                path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )),
            Self::Write(e) => CgroupError::Message(format!(
                "write to `{}`: {}",
                path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )),
        }
    }
}

fn write_pid_to_procs(procs: &Path, pid: i32) -> Result<(), ProcsErr> {
    // C `write_cgroup_file` → `write_file_at_with_flags`.
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(procs)
        .map_err(ProcsErr::Open)?;
    write!(f, "{pid}").map_err(ProcsErr::Write)?;
    Ok(())
}

/// Write `pid` into the target cgroup's `cgroup.procs`.
pub fn move_process_to_cgroup(
    pid: i32,
    cgroup_path: &str,
    subsystem: Option<&str>,
) -> Result<(), CgroupError> {
    if cgroup_path.is_empty() {
        return Err(CgroupError::Message(
            "cannot move process without a cgroup path".into(),
        ));
    }
    let mode = cgroup_mode()?;
    let path = procs_path(cgroup_path, subsystem, mode);
    match write_pid_to_procs(&path, pid) {
        Ok(()) => Ok(()),
        Err(e) if e.errno() == Some(95) /* EOPNOTSUPP */ && mode == CgroupMode::Unified => {
            // C `move_process_to_cgroup`: convert to threaded and retry.
            crate::enter::maybe_make_cgroup_threaded(cgroup_path)?;
            write_pid_to_procs(&path, pid).map_err(|e| e.into_cgroup(&path))
        }
        Err(e) => Err(e.into_cgroup(&path)),
    }
}

/// Join `pid` to `cgroup_path` for exec (C `libcrun_move_process_to_cgroup` /
/// `enter_cgroup_v2` with `create_if_missing=false`).
///
/// On unified EBUSY (non-leaf destination), fall back to the init process's
/// current cgroup when it is under `cgroup_path`, else `{path}/crun-exec`.
pub fn join_process_to_cgroup(
    pid: i32,
    init_pid: i32,
    cgroup_path: &str,
) -> Result<(), CgroupError> {
    if cgroup_path.is_empty() {
        return Ok(());
    }
    let mode = cgroup_mode()?;
    if mode != CgroupMode::Unified {
        return move_process_to_cgroup(pid, cgroup_path, None);
    }

    let procs = procs_path(cgroup_path, None, mode);
    match write_pid_to_procs(&procs, pid) {
        Ok(()) => return Ok(()),
        Err(e) if e.errno() == Some(16) /* EBUSY */ => {}
        Err(e) => return Err(e.into_cgroup(&procs)),
    }

    for _ in 0..20 {
        let fallback = if init_pid > 0 {
            read_unified_cgroup_pid(init_pid).and_then(|init_cg| {
                let prefix = cgroup_path.trim_end_matches('/');
                let init_trim = init_cg.trim_end_matches('/');
                if init_trim == prefix || init_trim.starts_with(&(prefix.to_string() + "/")) {
                    Some(init_cg)
                } else {
                    None
                }
            })
        } else {
            None
        };
        let dest =
            fallback.unwrap_or_else(|| format!("{}/crun-exec", cgroup_path.trim_end_matches('/')));
        ensure_not_frozen(&dest)?;
        let dest_procs = procs_path(&dest, None, mode);
        match write_pid_to_procs(&dest_procs, pid) {
            Ok(()) => {
                // C `copy_owner(cgroup_path_procs, cgroup_crun_exec_path)`.
                crate::chown::copy_owner(&procs, &dest)?;
                return Ok(());
            }
            Err(e) if e.errno() == Some(16) /* EBUSY */ && init_pid > 0 => continue,
            Err(e) => return Err(e.into_cgroup(&dest_procs)),
        }
    }
    Err(CgroupError::Message(format!(
        "cannot move pid {pid} into cgroup `{cgroup_path}`: still busy"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_path_errors() {
        assert!(move_process_to_cgroup(1, "", None).is_err());
    }
}
