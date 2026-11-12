//! `run.oci.delegate-cgroup` finalize (C `libcrun_cgroup_enter_finalize`).

use std::fs;
use std::path::{Component, Path};

use crate::enter::enable_controllers;
use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};
use crate::move_pid::move_process_to_cgroup;

/// True when `path` contains a `..` component.
pub fn path_has_dot_dot_component(path: &str) -> bool {
    Path::new(path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

/// After the process is in its primary cgroup, optionally move it into a
/// delegated subdirectory named by `run.oci.delegate-cgroup`.
///
/// Requires cgroup v2. Returns the updated relative cgroup path when applied,
/// or `Ok(None)` when the annotation is absent.
pub fn apply_delegate_cgroup(
    pid: i32,
    current_cgroup: &str,
    delegate: Option<&str>,
) -> Result<Option<String>, CgroupError> {
    let Some(delegate) = delegate.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if path_has_dot_dot_component(delegate) {
        return Err(CgroupError::Message(format!(
            "invalid `..` component in delegate-cgroup `{delegate}`"
        )));
    }
    let mode = cgroup_mode()?;
    if mode != CgroupMode::Unified {
        return Err(CgroupError::Message(
            "delegate-cgroup not supported on cgroup v1".into(),
        ));
    }

    let current = if current_cgroup.is_empty() {
        read_unified_cgroup_for_pid(pid).unwrap_or_default()
    } else {
        current_cgroup.to_string()
    };
    let target = format!(
        "{}/{}",
        current.trim_end_matches('/'),
        delegate.trim_matches('/')
    );
    let abs = Path::new(CGROUP_ROOT).join(target.trim_start_matches('/'));
    // C `crun_ensure_directory` → `create directory `%s``.
    fs::create_dir_all(&abs).map_err(|e| {
        CgroupError::Message(format!(
            "create directory `{}`: {}",
            abs.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    move_process_to_cgroup(pid, &target, None)?;
    enable_controllers(&target)?;
    Ok(Some(target))
}

fn read_unified_cgroup_for_pid(pid: i32) -> Option<String> {
    let content = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dotdot() {
        assert!(path_has_dot_dot_component(".."));
        assert!(path_has_dot_dot_component("a/../b"));
        assert!(path_has_dot_dot_component("../escape"));
        assert!(!path_has_dot_dot_component("mydelegated"));
        assert!(!path_has_dot_dot_component("a/b/c"));
    }

    #[test]
    fn absent_is_noop() {
        assert!(apply_delegate_cgroup(1, "/foo", None).unwrap().is_none());
        assert!(
            apply_delegate_cgroup(1, "/foo", Some(""))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_dotdot() {
        let err = apply_delegate_cgroup(1, "/foo", Some("a/../b")).unwrap_err();
        assert!(err.to_string().contains("delegate-cgroup"));
    }
}
