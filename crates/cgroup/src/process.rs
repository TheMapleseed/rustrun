//! Read a process's cgroup path (C `libcrun_get_cgroup_process`).

use std::fs;

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};
use crun_utils::append_paths;

/// C `libcrun_get_cgroup_process` / `get_cgroup_process_from_content`.
///
/// `pid` of `None` reads `/proc/self/cgroup`. When `absolute`, joins
/// [`CGROUP_ROOT`] (unified) or the controller mount (legacy/hybrid memory).
pub fn get_cgroup_process(pid: Option<i32>, absolute: bool) -> Result<String, CgroupError> {
    let mode = cgroup_mode()?;
    let path = match pid {
        None | Some(0) => "/proc/self/cgroup".to_string(),
        Some(p) => format!("/proc/{p}/cgroup"),
    };
    // C `read_all_file` → `open `%s`` (description is the path).
    let content = fs::read_to_string(&path).map_err(|e| {
        CgroupError::Message(format!(
            "open `{path}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    get_cgroup_process_from_content(&content, mode, absolute)
}

fn get_cgroup_process_from_content(
    content: &str,
    mode: CgroupMode,
    absolute: bool,
) -> Result<String, CgroupError> {
    for line in content.lines() {
        let Some((_id, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((controller, cg_path)) = rest.split_once(':') else {
            continue;
        };
        let found = match mode {
            CgroupMode::Unified => controller.is_empty() && !cg_path.is_empty(),
            CgroupMode::Legacy | CgroupMode::Hybrid => controller == "memory",
        };
        if !found {
            continue;
        }
        if !absolute {
            return Ok(cg_path.to_string());
        }
        // C always joins `CGROUP_ROOT` + `cg_path` (same for legacy memory).
        let joined = append_paths(&[CGROUP_ROOT, cg_path]).map_err(CgroupError::Message)?;
        return Ok(joined);
    }
    Err(CgroupError::Message(
        "cannot find cgroup for the process".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn unified_relative_and_absolute() {
        let content = "0::/user.slice/user-1000.slice/session-1.scope\n";
        let rel = get_cgroup_process_from_content(content, CgroupMode::Unified, false).unwrap();
        assert_eq!(rel, "/user.slice/user-1000.slice/session-1.scope");
        let abs = get_cgroup_process_from_content(content, CgroupMode::Unified, true).unwrap();
        assert_eq!(
            abs,
            "/sys/fs/cgroup/user.slice/user-1000.slice/session-1.scope"
        );
        assert!(Path::new(&abs).starts_with(CGROUP_ROOT));
    }

    #[test]
    fn unified_root_path() {
        let content = "0::/\n";
        let abs = get_cgroup_process_from_content(content, CgroupMode::Unified, true).unwrap();
        assert_eq!(abs, CGROUP_ROOT);
    }

    #[test]
    fn legacy_memory_controller() {
        let content = "2:cpu,cpuacct:/\n3:memory:/foo\n";
        let rel = get_cgroup_process_from_content(content, CgroupMode::Legacy, false).unwrap();
        assert_eq!(rel, "/foo");
        let abs = get_cgroup_process_from_content(content, CgroupMode::Legacy, true).unwrap();
        // C `append_paths(CGROUP_ROOT, cg_path)` — no controller infix.
        assert_eq!(abs, "/sys/fs/cgroup/foo");
    }
}
