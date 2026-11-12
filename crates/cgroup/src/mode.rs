//! Cgroup hierarchy mode detection (v1 / v2 / hybrid).

use std::path::Path;
use std::sync::OnceLock;

/// Matches C `CGROUP_MODE_*` in `cgroup.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupMode {
    Unified = 1,
    Legacy = 2,
    Hybrid = 3,
}

#[derive(Debug)]
pub enum CgroupError {
    Io(std::io::Error),
    Message(String),
}

impl std::fmt::Display for CgroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CgroupError::Io(e) => write!(
                f,
                "{}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ),
            CgroupError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CgroupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CgroupError::Io(e) => Some(e),
            CgroupError::Message(_) => None,
        }
    }
}

impl From<std::io::Error> for CgroupError {
    fn from(value: std::io::Error) -> Self {
        CgroupError::Io(value)
    }
}

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Detect cgroup mode via layout under `/sys/fs/cgroup` (safe stand-in for C `statfs`).
pub fn detect_cgroup_mode() -> Result<CgroupMode, CgroupError> {
    let root = Path::new(CGROUP_ROOT);
    if !root.exists() {
        return Err(CgroupError::Message(format!(
            "statfs `{CGROUP_ROOT}`: no such file or directory"
        )));
    }
    // Unified: controllers file at the mount root.
    if root.join("cgroup.controllers").is_file() {
        return Ok(CgroupMode::Unified);
    }
    // Hybrid: unified subtree under tmpfs.
    if root.join("unified").join("cgroup.controllers").is_file() {
        return Ok(CgroupMode::Hybrid);
    }
    if root.is_dir() {
        return Ok(CgroupMode::Legacy);
    }
    Err(CgroupError::Message(format!(
        "invalid file system type on `{CGROUP_ROOT}`"
    )))
}

/// Cached mode (same idea as C `libcrun_get_cgroup_mode` static).
pub fn cgroup_mode() -> Result<CgroupMode, CgroupError> {
    static MODE: OnceLock<Result<CgroupMode, String>> = OnceLock::new();
    match MODE.get_or_init(|| detect_cgroup_mode().map_err(|e| e.to_string())) {
        Ok(m) => Ok(*m),
        Err(msg) => Err(CgroupError::Message(msg.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_does_not_panic() {
        // On macOS / without cgroupfs this is an error; on Linux a mode.
        let _ = detect_cgroup_mode();
    }
}
