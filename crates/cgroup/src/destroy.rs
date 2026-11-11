//! Destroy a container cgroup path after kill.

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};
use crate::pids::read_pids_from_path;

fn absolute_unified(rel: &str) -> PathBuf {
    Path::new(CGROUP_ROOT).join(rel.trim_start_matches('/'))
}

fn rmdir_try(path: &Path) -> Result<(), std::io::Error> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Best-effort recursive remove of empty descendant dirs then `path` itself.
///
/// Walks iteratively (post-order) so depth does not hold one fd per level.
fn rmdir_all(path: &Path) -> Result<(), std::io::Error> {
    let mut stack: Vec<(PathBuf, bool)> = vec![(path.to_path_buf(), false)];
    while let Some((cur, visited)) = stack.pop() {
        if !visited {
            stack.push((cur.clone(), true));
            let entries = match fs::read_dir(&cur) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => continue,
            };
            let mut kids = Vec::new();
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    kids.push(p);
                }
            }
            // `entries` dropped with the for-loop — directory fd closed.
            for kid in kids {
                stack.push((kid, false));
            }
            continue;
        }
        let _ = rmdir_try(&cur);
    }
    Ok(())
}

/// C legacy/hybrid destroy: controllers listed in `/proc/self/cgroup`.
fn destroy_legacy_controllers(cgroup_path: &str, mode: CgroupMode) -> Result<bool, CgroupError> {
    let trimmed = cgroup_path.trim_start_matches('/');
    let content = match fs::read_to_string("/proc/self/cgroup") {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(CgroupError::Message(format!(
                "read `/proc/self/cgroup`: {e}"
            )));
        }
    };
    let mut any_busy = false;
    for line in content.lines() {
        // `id:controllers:path` — controllers may be `name=systemd` or empty (unified).
        let Some((_id, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((controllers, _path)) = rest.split_once(':') else {
            continue;
        };
        let mut controller = controllers;
        if let Some(stripped) = controller.strip_prefix("name=") {
            controller = stripped;
        }
        let subsystem = if controller.is_empty() {
            "unified"
        } else {
            controller
        };
        if mode == CgroupMode::Legacy && subsystem == "unified" {
            continue;
        }
        let target = Path::new(CGROUP_ROOT).join(subsystem).join(trimmed);
        if !target.exists() {
            continue;
        }
        match rmdir_try(&target) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(16) => {
                let _ = rmdir_all(&target);
                any_busy = true;
            }
            Err(_) => {}
        }
    }
    Ok(any_busy)
}

fn kill_all_in_cgroup(cgroup_path: &str) {
    if let Ok(pids) = read_pids_from_path(cgroup_path, true) {
        for pid in pids {
            #[cfg(target_os = "linux")]
            {
                use libcrun_sys::rustix::process::{Pid, Signal, kill_process};
                if let Some(p) = Pid::from_raw(pid) {
                    let _ = kill_process(p, Signal::KILL);
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = pid;
        }
    }
}

/// Destroy the cgroup at `cgroup_path` (status path). Empty path is a no-op.
pub fn destroy_cgroup_path(cgroup_path: &str) -> Result<(), CgroupError> {
    if cgroup_path.is_empty() {
        return Ok(());
    }
    let mode = match cgroup_mode() {
        Ok(m) => m,
        Err(_) => return Ok(()),
    };

    // C `destroy_cgroup_path` uses 500 attempts with 10ms sleeps + SIGKILL.
    let max_attempts = 500;
    for attempt in 0..max_attempts {
        let busy = match mode {
            CgroupMode::Unified => {
                let abs = absolute_unified(cgroup_path);
                match rmdir_try(&abs) {
                    Ok(()) => false,
                    Err(e) if e.raw_os_error() == Some(16) => {
                        let _ = rmdir_all(&abs);
                        true
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Err(CgroupError::Message(format!(
                            "cannot delete path `{}`: {e}",
                            abs.display()
                        )));
                    }
                    Err(_) => false,
                }
            }
            CgroupMode::Legacy | CgroupMode::Hybrid => {
                // C iterates controllers from `/proc/self/cgroup`, not every
                // directory under CGROUP_ROOT (skips unified on legacy).
                destroy_legacy_controllers(cgroup_path, mode)?
            }
        };

        if !busy {
            return Ok(());
        }
        if attempt + 1 >= max_attempts {
            return Err(CgroupError::Message(format!(
                "cannot delete cgroup `{cgroup_path}`"
            )));
        }
        thread::sleep(Duration::from_millis(10));
        kill_all_in_cgroup(cgroup_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_ok() {
        assert!(destroy_cgroup_path("").is_ok());
    }
}
