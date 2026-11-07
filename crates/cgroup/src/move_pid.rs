//! Move a process into a cgroup (`cgroup.procs` write).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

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
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| CgroupError::Message(format!("open `{}`: {e}", path.display())))?;
    write!(f, "{pid}")
        .map_err(|e| CgroupError::Message(format!("write `{}`: {e}", path.display())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_path_errors() {
        assert!(move_process_to_cgroup(1, "", None).is_err());
    }
}
