//! Create a cgroup and move a process into it (cgroupfs manager, v2-first).

use std::fs;
use std::path::{Path, PathBuf};

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};
use crate::move_pid::move_process_to_cgroup;
use crate::resources::update_cgroup_resources;
use crun_oci_spec::LinuxResources;

/// Resolve status `cgroup-path` from OCI `linux.cgroupsPath` and container id.
///
/// Matches C `make_cgroup_path` (default `/{id}`).
pub fn make_cgroup_path(cgroups_path: Option<&str>, id: &str) -> String {
    match cgroups_path {
        None | Some("") => format!("/{id}"),
        Some(p) if p.starts_with('/') => p.to_string(),
        Some(p) => format!("/{p}"),
    }
}

/// Read the unified cgroup path for this process (`/proc/self/cgroup`).
fn read_self_cgroup_rel() -> Option<String> {
    let content = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in content.lines() {
        // v2: `0::/path`
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

/// True when this process is already under a non-root cgroup (nested runtime).
pub fn is_nested_cgroup() -> bool {
    match read_self_cgroup_rel().as_deref() {
        None | Some("/") | Some("") => false,
        Some(_) => true,
    }
}

/// Sibling of the current cgroup: `dirname(current)/{id}` (C `make_new_sibling_cgroup`).
fn sibling_of_current_cgroup(id: &str) -> Option<String> {
    let current = read_self_cgroup_rel()?;
    let current = current.trim_end_matches('/');
    if current.is_empty() || current == "/" {
        return None;
    }
    match current.rsplit_once('/') {
        Some(("", _)) => Some(format!("/{id}")),
        Some((parent, _)) => Some(format!("{parent}/{id}")),
        None => Some(format!("/{id}")),
    }
}

fn absolute_cgroup(rel: &str) -> PathBuf {
    Path::new(CGROUP_ROOT).join(rel.trim_start_matches('/'))
}

fn read_root_controllers() -> Result<Vec<String>, CgroupError> {
    let raw = fs::read_to_string(Path::new(CGROUP_ROOT).join("cgroup.controllers"))
        .map_err(|e| CgroupError::Message(format!("read cgroup.controllers: {e}")))?;
    Ok(raw
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect())
}

fn write_cgroup_file(path: &Path, data: &str) -> std::io::Result<()> {
    // Match C `write_cgroup_file`: O_WRONLY|O_CLOEXEC only — never O_TRUNC/O_CREAT
    // on cgroupfs (truncating `cgroup.subtree_control` breaks the hierarchy).
    use std::io::Write;
    let mut f = fs::OpenOptions::new().write(true).open(path)?;
    f.write_all(data.as_bytes())?;
    Ok(())
}

fn write_subtree_control(rel: &str, controllers: &[String]) -> Result<(), CgroupError> {
    if controllers.is_empty() {
        return Ok(());
    }
    let path = absolute_cgroup(rel).join("cgroup.subtree_control");
    // Prefer one write; fall back to per-controller.
    let batch: String = controllers
        .iter()
        .map(|c| format!("+{c}"))
        .collect::<Vec<_>>()
        .join(" ");
    if write_cgroup_file(&path, &batch).is_ok() {
        return Ok(());
    }
    for c in controllers {
        let _ = write_cgroup_file(&path, &format!("+{c}"));
    }
    Ok(())
}

/// Ensure each path component exists and enable controllers on parents (v2).
pub fn enable_controllers(rel_path: &str) -> Result<(), CgroupError> {
    let mode = cgroup_mode()?;
    if mode != CgroupMode::Unified {
        // Legacy/hybrid: mkdir under common subsystems is handled by move.
        return Ok(());
    }
    let controllers = read_root_controllers()?;
    let _ = write_subtree_control("", &controllers);

    let trimmed = rel_path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }
    let mut built = String::new();
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        if !built.is_empty() {
            built.push('/');
        }
        built.push_str(part);
        let abs = absolute_cgroup(&built);
        match fs::create_dir(&abs) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(CgroupError::Message(format!(
                    "create `{}`: {e}",
                    abs.display()
                )));
            }
        }
        // Enable controllers on every parent so the leaf can use them.
        if i + 1 < parts.len() {
            write_subtree_control(&built, &controllers)?;
        }
    }
    Ok(())
}

fn ensure_cgroup_dir(rel_path: &str, mode: CgroupMode) -> Result<(), CgroupError> {
    match mode {
        CgroupMode::Unified => {
            enable_controllers(rel_path)?;
        }
        CgroupMode::Legacy | CgroupMode::Hybrid => {
            let trimmed = rel_path.trim_start_matches('/');
            for sub in [
                "memory", "cpu", "pids", "cpuset", "blkio", "devices", "freezer",
            ] {
                let dir = Path::new(CGROUP_ROOT).join(sub).join(trimmed);
                if Path::new(CGROUP_ROOT).join(sub).is_dir() {
                    fs::create_dir_all(&dir).map_err(|e| {
                        CgroupError::Message(format!("create `{}`: {e}", dir.display()))
                    })?;
                }
            }
        }
    }
    Ok(())
}

/// Precreate the cgroup directory tree (for `CLONE_INTO_CGROUP`).
///
/// Returns `(relative_path, absolute_path, newly_created)`.
/// `newly_created` is true when this call created the leaf directory (C
/// `args->precreated_path`): on create failure that path must be removed, while
/// a pre-existing cgroup is left alone.
pub fn precreate_cgroup(
    id: &str,
    cgroups_path: Option<&str>,
) -> Result<(String, PathBuf, bool), CgroupError> {
    let path = make_cgroup_path(cgroups_path, id);
    let mode = cgroup_mode()?;
    if crate::freezer::is_frozen(&path) {
        return Err(CgroupError::Message(format!("cgroup `{path}` is frozen")));
    }
    let abs = match mode {
        CgroupMode::Unified => absolute_cgroup(&path),
        CgroupMode::Legacy | CgroupMode::Hybrid => Path::new(CGROUP_ROOT)
            .join("memory")
            .join(path.trim_start_matches('/')),
    };

    // C: ensure parent, mkdir leaf, remember only on successful mkdir.
    let newly_created = if mode == CgroupMode::Unified {
        if let Some(parent) = abs.parent() {
            if parent != Path::new(CGROUP_ROOT) {
                let parent_rel = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
                if !parent_rel.is_empty() && parent_rel != "/" {
                    let _ = enable_controllers(parent_rel);
                }
                let _ = fs::create_dir_all(parent);
            }
        }
        match fs::create_dir(&abs) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(_) => false,
        }
    } else {
        let before = abs.exists();
        ensure_cgroup_dir(&path, mode)?;
        !before && abs.exists()
    };

    // Enable controllers along the path (C after mkdir).
    if mode == CgroupMode::Unified {
        enable_controllers(&path)?;
    }
    if crate::freezer::is_frozen(&path) {
        return Err(CgroupError::Message(format!("cgroup `{path}` is frozen")));
    }
    Ok((path, abs, newly_created))
}

/// Create the cgroup (if needed), move `pid` into it, optionally apply resources.
///
/// When `already_joined`, skip the `cgroup.procs` write (e.g. after `CLONE_INTO_CGROUP`).
///
/// Returns the relative cgroup path stored in status.
pub fn enter_cgroup(
    id: &str,
    cgroups_path: Option<&str>,
    pid: i32,
    resources: Option<&LinuxResources>,
) -> Result<String, CgroupError> {
    enter_cgroup_ex(id, cgroups_path, pid, resources, false)
}

/// Like [`enter_cgroup`] with an `already_joined` flag.
///
/// Matches C `libcrun_cgroup_enter_cgroupfs`: try `make_cgroup_path`; on unified
/// when the default path cannot be enabled and no explicit `cgroupsPath` was
/// set, fall back to a sibling of the current cgroup.
pub fn enter_cgroup_ex(
    id: &str,
    cgroups_path: Option<&str>,
    pid: i32,
    resources: Option<&LinuxResources>,
    already_joined: bool,
) -> Result<String, CgroupError> {
    let mut path = make_cgroup_path(cgroups_path, id);
    let mode = cgroup_mode()?;

    // C: after CLONE_INTO_CGROUP, controllers were enabled by precreate — return.
    if already_joined {
        if let Some(res) = resources {
            update_cgroup_resources(&path, res)?;
        }
        return Ok(path);
    }

    if mode == CgroupMode::Unified {
        if let Err(first) = enable_controllers(&path) {
            // C: only sibling-fallback when the OCI path was unset.
            if cgroups_path.is_none() || cgroups_path == Some("") {
                if let Some(sibling) = sibling_of_current_cgroup(id) {
                    match enable_controllers(&sibling) {
                        Ok(()) => path = sibling,
                        Err(_) => return Err(first),
                    }
                } else {
                    return Err(first);
                }
            } else {
                return Err(first);
            }
        }
    } else {
        ensure_cgroup_dir(&path, mode)?;
    }

    if crate::freezer::is_frozen(&path) {
        return Err(CgroupError::Message(format!("cgroup `{path}` is frozen")));
    }

    move_process_to_cgroup(pid, &path, None)?;

    if let Some(res) = resources {
        update_cgroup_resources(&path, res)?;
    }
    Ok(path)
}

/// Best-effort enter: empty path on missing cgroupfs when no resources required.
pub fn enter_cgroup_optional(
    id: &str,
    cgroups_path: Option<&str>,
    pid: i32,
    resources: Option<&LinuxResources>,
) -> Result<String, CgroupError> {
    enter_cgroup_optional_ex(id, cgroups_path, pid, resources, false)
}

/// Like [`enter_cgroup_optional`] with `already_joined`.
pub fn enter_cgroup_optional_ex(
    id: &str,
    cgroups_path: Option<&str>,
    pid: i32,
    resources: Option<&LinuxResources>,
    already_joined: bool,
) -> Result<String, CgroupError> {
    match enter_cgroup_ex(id, cgroups_path, pid, resources, already_joined) {
        Ok(p) => Ok(p),
        Err(e) => {
            let needs = resources.is_some_and(|r| {
                r.memory.is_some()
                    || r.cpu.is_some()
                    || r.pids.is_some()
                    || r.block_io.is_some()
                    || r.unified.is_some()
                    || r.devices.is_some()
                    || r.hugepage_limits.is_some()
            });
            if needs { Err(e) } else { Ok(String::new()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_from_id() {
        assert_eq!(make_cgroup_path(None, "ctr"), "/ctr");
        assert_eq!(make_cgroup_path(Some("/a/b"), "ctr"), "/a/b");
        assert_eq!(make_cgroup_path(Some("rel"), "ctr"), "/rel");
    }
}
