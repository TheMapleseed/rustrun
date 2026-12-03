//! Cgroup freezer (pause / resume) for v1 and v2.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};

fn freeze_control_path(cgroup_path: &str, mode: CgroupMode) -> PathBuf {
    let trimmed = cgroup_path.trim_start_matches('/');
    match mode {
        CgroupMode::Unified => Path::new(CGROUP_ROOT).join(trimmed).join("cgroup.freeze"),
        CgroupMode::Legacy | CgroupMode::Hybrid => Path::new(CGROUP_ROOT)
            .join("freezer")
            .join(trimmed)
            .join("freezer.state"),
    }
}

fn freeze_payload(mode: CgroupMode, pause: bool) -> &'static str {
    match mode {
        CgroupMode::Unified => {
            if pause {
                "1"
            } else {
                "0"
            }
        }
        CgroupMode::Legacy | CgroupMode::Hybrid => {
            if pause {
                "FROZEN"
            } else {
                "THAWED"
            }
        }
    }
}

fn frozen_marker(mode: CgroupMode) -> &'static str {
    match mode {
        CgroupMode::Unified => "1",
        CgroupMode::Legacy | CgroupMode::Hybrid => "FROZEN",
    }
}

/// Write freezer state for `cgroup_path` (relative, as stored in status).
pub fn pause_unpause(cgroup_path: &str, pause: bool) -> Result<(), CgroupError> {
    if cgroup_path.is_empty() {
        return Err(CgroupError::Message(format!(
            "cannot {} the container without a cgroup",
            if pause { "pause" } else { "resume" }
        )));
    }
    let mode = cgroup_mode()?;
    let path = freeze_control_path(cgroup_path, mode);
    let payload = freeze_payload(mode, pause);
    // C `write_cgroup_file` → `open `path` for writing` / `write to `path``.
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| {
            CgroupError::Message(format!(
                "open `{}` for writing: {}",
                path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    f.write_all(payload.as_bytes()).map_err(|e| {
        CgroupError::Message(format!(
            "write to `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok(())
}

pub fn pause(cgroup_path: &str) -> Result<(), CgroupError> {
    pause_unpause(cgroup_path, true)
}

pub fn unpause(cgroup_path: &str) -> Result<(), CgroupError> {
    pause_unpause(cgroup_path, false)
}

/// True if the cgroup is currently frozen. A missing freeze file (the cgroup
/// does not exist yet, or there is no freezer) means not frozen (C ENOENT);
/// any other failure is an error.
pub fn is_frozen(cgroup_path: &str) -> Result<bool, CgroupError> {
    if cgroup_path.is_empty() {
        return Ok(false);
    }
    let mode = cgroup_mode()?;
    let path = freeze_control_path(cgroup_path, mode);
    match fs::read_to_string(&path) {
        Ok(data) => Ok(data.contains(frozen_marker(mode))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CgroupError::Message(format!(
            "read from file `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))),
    }
}

/// C `libcrun_cgroup_ensure_not_frozen`: error if the cgroup exists and is frozen.
pub fn ensure_not_frozen(cgroup_path: &str) -> Result<(), CgroupError> {
    if is_frozen(cgroup_path)? {
        return Err(CgroupError::Message(
            "container's cgroup unexpectedly frozen".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_path_errors() {
        assert!(pause("").is_err());
        assert!(unpause("").is_err());
        assert!(!is_frozen("").unwrap());
    }
}
