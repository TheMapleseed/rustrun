//! Destroy a container cgroup path after kill.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};

const EBUSY: i32 = 16;

/// C `rmdir_all`: remove the empty descendant cgroups of `path`, then `path`.
///
/// Walks iteratively (post-order) so depth does not hold one fd per level. A
/// child that vanished meanwhile is skipped; other traversal errors and the
/// final `rmdir` of `path` are reported, so the caller can retry.
fn rmdir_all(path: &Path) -> Result<(), std::io::Error> {
    let mut stack: Vec<(PathBuf, bool)> = vec![(path.to_path_buf(), false)];
    while let Some((cur, visited)) = stack.pop() {
        if !visited {
            stack.push((cur.clone(), true));
            let entries = match fs::read_dir(&cur) {
                Ok(e) => e,
                Err(e) if e.kind() == ErrorKind::NotFound && cur != path => continue,
                Err(e) => return Err(e),
            };
            let mut kids = Vec::new();
            for entry in entries {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    kids.push(entry.path());
                }
            }
            for kid in kids {
                stack.push((kid, false));
            }
            continue;
        }
        if cur == path {
            return fs::remove_dir(path);
        }
        // A child that cannot be removed keeps `path` non-empty, so the final
        // rmdir of `path` reports it (C `rmdir_all_fd`).
        let _ = fs::remove_dir(&cur);
    }
    Ok(())
}

/// One C `destroy_cgroup_path` removal attempt at `target`; an error means the
/// cgroup is still busy after removing its children and needs a retry.
fn remove_cgroup_dir(target: &Path) -> std::io::Result<()> {
    match fs::remove_dir(target) {
        Err(e) if e.raw_os_error() == Some(EBUSY) => rmdir_all(target),
        // C: any other rmdir outcome (done, already gone, ...) ends the attempt.
        _ => Ok(()),
    }
}

/// C legacy/hybrid destroy: controllers listed in `/proc/self/cgroup`.
///
/// Returns the first subsystem path that is still busy, if any.
fn destroy_legacy_controllers(
    cgroup_path: &str,
    mode: CgroupMode,
) -> Result<Option<(String, PathBuf, std::io::Error)>, CgroupError> {
    let trimmed = cgroup_path.trim_start_matches('/');
    let content = match fs::read_to_string("/proc/self/cgroup") {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CgroupError::Message(format!(
                "read from file `/proc/self/cgroup`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )));
        }
    };
    let mut busy = None;
    for line in content.lines() {
        // `id:controllers:path` — controllers may be `name=systemd` or empty (unified).
        let Some((_id, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((controllers, _path)) = rest.split_once(':') else {
            continue;
        };
        let controller = controllers.strip_prefix("name=").unwrap_or(controllers);
        let subsystem = if controller.is_empty() {
            "unified"
        } else {
            controller
        };
        if mode == CgroupMode::Legacy && subsystem == "unified" {
            continue;
        }
        let target = Path::new(CGROUP_ROOT).join(subsystem).join(trimmed);
        if let Err(e) = remove_cgroup_dir(&target)
            && busy.is_none()
        {
            busy = Some((subsystem.to_string(), target, e));
        }
    }
    Ok(busy)
}

fn kill_all_in_cgroup(cgroup_path: &str) {
    #[cfg(target_os = "linux")]
    {
        use libcrun_sys::rustix::process::Signal;
        // C: the kill between attempts is best-effort; the next rmdir reports.
        let _ = crate::cgroup_killall_path(cgroup_path, Signal::KILL);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cgroup_path;
}

/// Destroy the cgroup at `cgroup_path` (status path). Empty path is a no-op.
///
/// C `destroy_cgroup_path`: up to 500 attempts, 10ms apart, SIGKILL-ing the
/// cgroup between them.
pub fn destroy_cgroup_path(cgroup_path: &str) -> Result<(), CgroupError> {
    if cgroup_path.is_empty() {
        return Ok(());
    }
    let mode = cgroup_mode()?;

    let max_attempts = 500;
    let mut retry_count = 0;
    loop {
        match mode {
            CgroupMode::Unified => {
                let abs = Path::new(CGROUP_ROOT).join(cgroup_path.trim_start_matches('/'));
                match remove_cgroup_dir(&abs) {
                    Ok(()) => return Ok(()),
                    Err(e) if retry_count >= max_attempts => {
                        return Err(CgroupError::Message(format!(
                            "cannot delete path `{}`: {}",
                            abs.display(),
                            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                        )));
                    }
                    Err(_) => {}
                }
            }
            CgroupMode::Legacy | CgroupMode::Hybrid => {
                match destroy_legacy_controllers(cgroup_path, mode)? {
                    None => return Ok(()),
                    Some((subsystem, target, e)) if retry_count >= max_attempts => {
                        return Err(CgroupError::Message(format!(
                            "cannot destroy subsystem `{subsystem}` at path `{}`: {}",
                            target.display(),
                            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                        )));
                    }
                    Some(_) => {}
                }
            }
        }
        retry_count += 1;
        thread::sleep(Duration::from_millis(10));
        kill_all_in_cgroup(cgroup_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_ok() {
        assert!(destroy_cgroup_path("").is_ok());
    }

    #[test]
    fn rmdir_all_removes_nested_empty_dirs() {
        let base = std::env::temp_dir().join(format!("crun-rmdir-all-{}", std::process::id()));
        fs::create_dir_all(base.join("a/b/c")).unwrap();
        fs::create_dir_all(base.join("d")).unwrap();
        rmdir_all(&base).unwrap();
        assert!(!base.exists());
    }

    #[test]
    fn rmdir_all_reports_a_non_empty_root() {
        let base = std::env::temp_dir().join(format!("crun-rmdir-keep-{}", std::process::id()));
        fs::create_dir_all(base.join("a")).unwrap();
        fs::write(base.join("a/file"), b"x").unwrap();
        assert!(rmdir_all(&base).is_err());
        fs::remove_dir_all(&base).unwrap();
    }
}
