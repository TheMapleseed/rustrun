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

fn read_controllers_at(rel: &str) -> Result<Vec<String>, CgroupError> {
    let path = absolute_cgroup(rel).join("cgroup.controllers");
    let raw = fs::read_to_string(&path).map_err(|e| {
        CgroupError::Message(format!(
            "open `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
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

fn write_cgroup_err(path: &Path, e: &std::io::Error) -> CgroupError {
    // Prefer `write to` (post-open); open failures still use C open-for-writing text.
    let msg = crun_utils::errno_message(e.raw_os_error().unwrap_or(0));
    match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => {
            CgroupError::Message(format!("open `{}` for writing: {msg}", path.display()))
        }
        _ => CgroupError::Message(format!("write to `{}`: {msg}", path.display())),
    }
}

/// C `maybe_make_cgroup_threaded` — convert domain→threaded up the parents.
pub fn maybe_make_cgroup_threaded(rel: &str) -> Result<(), CgroupError> {
    let path = rel.trim_matches('/');
    if path.is_empty() {
        return Ok(());
    }
    let type_path = absolute_cgroup(path).join("cgroup.type");
    let content = match fs::read_to_string(&type_path) {
        Ok(c) => c.trim().to_string(),
        Err(e) => {
            return Err(CgroupError::Message(format!(
                "open `{}`: {}",
                type_path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )));
        }
    };
    if content == "domain" || content == "domain threaded" {
        return Ok(());
    }
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        maybe_make_cgroup_threaded(parent)?;
    }
    write_cgroup_file(&type_path, "threaded").map_err(|e| write_cgroup_err(&type_path, &e))?;
    Ok(())
}

/// Linux errno constants used by cgroup writes (avoid hard `libc` dep).
const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

fn write_subtree_control(rel: &str, controllers: &[String]) -> Result<(), CgroupError> {
    if controllers.is_empty() {
        return Ok(());
    }
    let path = absolute_cgroup(rel).join("cgroup.subtree_control");
    let batch: String = controllers
        .iter()
        .map(|c| format!("+{c}"))
        .collect::<Vec<_>>()
        .join(" ");

    match write_cgroup_file(&path, &batch) {
        Ok(()) => return Ok(()),
        Err(e) => {
            let errno = e.raw_os_error();
            // Unexpected errors propagate (C `write_controller_file`).
            match errno {
                Some(EPERM) | Some(EACCES) | Some(EBUSY) | Some(ENOENT) | Some(EOPNOTSUPP) => {}
                _ => {
                    // C `crun_error_wrap(..., "enable controllers `%s`")`.
                    return Err(CgroupError::Message(format!(
                        "enable controllers `{batch}`: {}",
                        write_cgroup_err(&path, &e)
                    )));
                }
            }
            if errno == Some(ENOENT) && !path.exists() {
                return Err(CgroupError::Message(format!(
                    "enable controllers `{batch}`: {}",
                    write_cgroup_err(&path, &e)
                )));
            }
            if errno == Some(EOPNOTSUPP) {
                maybe_make_cgroup_threaded(rel)
                    .map_err(|err| CgroupError::Message(format!("make cgroup threaded: {err}")))?;
            }
        }
    }

    // Fallback: write each controller, retrying on EBUSY (C).
    let tokens: Vec<String> = controllers.iter().map(|c| format!("+{c}")).collect();
    let mut attempts_left = 1000i32;
    while attempts_left >= 0 {
        let mut repeat = false;
        let mut written = 0usize;
        for token in &tokens {
            match write_cgroup_file(&path, token) {
                Ok(()) => written += 1,
                Err(e) if e.raw_os_error() == Some(EBUSY) => repeat = true,
                Err(_) => {}
            }
        }
        if !repeat {
            break;
        }
        if written > 0 && attempts_left > 2 {
            attempts_left = 1;
            continue;
        }
        if attempts_left > 0 {
            std::thread::sleep(std::time::Duration::from_micros(1000));
        }
        attempts_left -= 1;
    }
    Ok(())
}

fn write_subtree_control_root(controllers: &mut Vec<String>) -> Result<(), CgroupError> {
    let path = absolute_cgroup("").join("cgroup.subtree_control");
    let batch: String = controllers
        .iter()
        .map(|c| format!("+{c}"))
        .collect::<Vec<_>>()
        .join(" ");
    match write_cgroup_file(&path, &batch) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(EINVAL) && controllers.iter().any(|c| c == "cpu") => {
            // Enabling +cpu with realtime processes fails with EINVAL (C).
            controllers.retain(|c| c != "cpu");
            write_subtree_control("", controllers)
        }
        Err(_) => write_subtree_control("", controllers),
    }
}

/// Ensure each path component exists and enable controllers on parents (v2).
///
/// C `enable_controllers`: root enable (drop `+cpu` on EINVAL), mkdir along
/// `path`, and `cgroup.subtree_control` on each parent.
pub fn enable_controllers(rel_path: &str) -> Result<(), CgroupError> {
    let mode = cgroup_mode()?;
    if mode != CgroupMode::Unified {
        // Legacy/hybrid: mkdir under common subsystems is handled by move.
        return Ok(());
    }
    // C `read_available_controllers` + `write_controller_file`: only the
    // controllers crun manages, in its fixed order.
    const MANAGED: [&str; 7] = ["cpu", "io", "memory", "pids", "cpuset", "hugetlb", "misc"];
    let available = read_controllers_at("")?;
    let mut controllers: Vec<String> = MANAGED
        .iter()
        .filter(|c| available.iter().any(|a| a == *c))
        .map(|c| (*c).to_string())
        .collect();
    write_subtree_control_root(&mut controllers)?;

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
                    "create directory `{}`: {}",
                    abs.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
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

/// Precreate the cgroup directory tree (for `CLONE_INTO_CGROUP`).
///
/// Returns `(relative_path, absolute_path, newly_created)`.
/// `newly_created` is true when this call created the leaf directory (C
/// `args->precreated_path`): on create failure that path must be removed, while
/// a pre-existing cgroup is left alone.
///
/// C `libcrun_precreate_cgroup_cgroupfs`: only on cgroup v2. `Ok(None)` means
/// "no precreated cgroup" (legacy mode, or the parent / leaf directory cannot
/// be created) and the regular enter path handles the container instead.
pub fn precreate_cgroup(
    id: &str,
    cgroups_path: Option<&str>,
) -> Result<Option<(String, PathBuf, bool)>, CgroupError> {
    if cgroup_mode()? != CgroupMode::Unified {
        return Ok(None);
    }
    let path = make_cgroup_path(cgroups_path, id);
    // The container process is created directly in the cgroup, so check it
    // now: once it is there, it is too late.
    crate::freezer::ensure_not_frozen(&path)?;
    let abs = absolute_cgroup(&path);

    if let Some(parent) = abs.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return Ok(None);
    }
    // Remember only a cgroup created here; a pre-existing one is left alone.
    let newly_created = match fs::create_dir(&abs) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(_) => return Ok(None),
    };

    enable_controllers(&path)?;
    Ok(Some((path, abs, newly_created)))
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

    if mode == CgroupMode::Unified
        && let Err(first) = enable_controllers(&path)
    {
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

    crate::freezer::ensure_not_frozen(&path)?;

    if mode == CgroupMode::Unified {
        move_process_to_cgroup(pid, &path, None)?;
    } else {
        // C `enter_cgroup_v1`: create and join every hierarchy of this process.
        crate::move_pid::enter_cgroup_v1(Some(pid), &path, true)?;
    }

    if let Some(res) = resources {
        update_cgroup_resources(&path, res)?;
    }
    Ok(path)
}

/// Enter the cgroup; an empty path means "no cgroup" (C
/// `can_ignore_cgroup_enter_errors`).
///
/// `rootless` is C `is_rootless`: not euid 0, or running in a user namespace.
pub fn enter_cgroup_optional(
    id: &str,
    cgroups_path: Option<&str>,
    pid: i32,
    resources: Option<&LinuxResources>,
    rootless: bool,
) -> Result<String, CgroupError> {
    enter_cgroup_optional_ex(id, cgroups_path, pid, resources, false, rootless)
}

/// Like [`enter_cgroup_optional`] with `already_joined`.
pub fn enter_cgroup_optional_ex(
    id: &str,
    cgroups_path: Option<&str>,
    pid: i32,
    resources: Option<&LinuxResources>,
    already_joined: bool,
    rootless: bool,
) -> Result<String, CgroupError> {
    match enter_cgroup_ex(id, cgroups_path, pid, resources, already_joined) {
        Ok(p) => Ok(p),
        // Only a rootless container without an explicit `cgroupsPath` carries
        // on without a cgroup; any other failure is fatal.
        Err(_) if rootless && cgroups_path.is_none_or(str::is_empty) => Ok(String::new()),
        Err(e) => Err(e),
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
