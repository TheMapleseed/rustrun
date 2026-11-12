//! C `libcrun_cgroup_has_oom` / static memory-limit heuristic.

use std::fs;
use std::path::Path;

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};
use crun_oci_spec::LinuxResources;
use crun_utils::has_prefix;

/// Threshold used by C `is_memory_limit_too_low` (1 MiB).
pub const MEMORY_LIMIT_TOO_LOW: i64 = 1024 * 1024;

/// C `libcrun_cgroup_has_oom` — true when cgroup memory events show a non-zero
/// `oom` (v2) or `oom_kill` (v1) counter.
pub fn cgroup_has_oom(cgroup_path: &str) -> Result<bool, CgroupError> {
    if cgroup_path.is_empty() {
        return Ok(false);
    }
    let mode = cgroup_mode()?;
    let (path, prefix) = match mode {
        CgroupMode::Unified => {
            let p = Path::new(CGROUP_ROOT)
                .join(cgroup_path.trim_start_matches('/'))
                .join("memory.events");
            (p, "oom ")
        }
        CgroupMode::Legacy | CgroupMode::Hybrid => {
            let p = Path::new(CGROUP_ROOT)
                .join("memory")
                .join(cgroup_path.trim_start_matches('/'))
                .join("memory.oom_control");
            (p, "oom_kill ")
        }
    };
    let content = fs::read_to_string(&path).map_err(|e| {
        CgroupError::Message(format!(
            "open `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    for line in content.lines() {
        if has_prefix(line, prefix) {
            let rest = line[prefix.len()..].trim_start();
            return Ok(!rest.starts_with('0'));
        }
    }
    Ok(false)
}

/// C `is_memory_limit_too_low` — static config check when OOM was not observed.
pub fn is_memory_limit_too_low(resources: Option<&LinuxResources>) -> bool {
    let Some(resources) = resources else {
        return false;
    };
    if let Some(limit) = resources.memory.as_ref().and_then(|m| m.limit)
        && limit < MEMORY_LIMIT_TOO_LOW
    {
        return true;
    }
    if let Some(unified) = resources.unified.as_ref()
        && let Some(raw) = unified.get("memory.max")
    {
        let trimmed = raw.trim();
        if trimmed == "max" {
            return false;
        }
        if let Ok(limit) = trimmed.parse::<i64>() {
            return limit < MEMORY_LIMIT_TOO_LOW;
        }
    }
    false
}

/// Build the OOM hint message used by C `cleanup_watch`.
///
/// Prefer live cgroup counters; fall back to a static limit check.
pub fn oom_cleanup_message(
    cgroup_path: &str,
    resources: Option<&LinuxResources>,
) -> Option<&'static str> {
    match cgroup_has_oom(cgroup_path) {
        Ok(true) => Some("OOM: the memory limit could be too low"),
        Ok(false) | Err(_) => {
            // C ignores has_oom failures (cgroup may already be gone).
            if is_memory_limit_too_low(resources) {
                Some("the memory limit could be too low")
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crun_oci_spec::LinuxMemory;
    use std::collections::HashMap;

    #[test]
    fn empty_path_not_oom() {
        assert_eq!(cgroup_has_oom("").ok(), Some(false));
    }

    #[test]
    fn memory_limit_threshold() {
        assert!(!is_memory_limit_too_low(None));
        let high = LinuxResources {
            memory: Some(LinuxMemory {
                limit: Some(MEMORY_LIMIT_TOO_LOW),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!is_memory_limit_too_low(Some(&high)));
        let low = LinuxResources {
            memory: Some(LinuxMemory {
                limit: Some(MEMORY_LIMIT_TOO_LOW - 1),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(is_memory_limit_too_low(Some(&low)));
        let mut unified = HashMap::new();
        unified.insert("memory.max".into(), "512".into());
        let u = LinuxResources {
            unified: Some(unified),
            ..Default::default()
        };
        assert!(is_memory_limit_too_low(Some(&u)));
    }
}
