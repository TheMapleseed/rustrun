//! C `chown_cgroups` / `copy_owner` — hand cgroupfs control files to mapped root.

use std::fs;
use std::os::unix::fs::{MetadataExt, chown};
use std::path::{Path, PathBuf};

use crate::mode::{CGROUP_ROOT, CgroupError};

fn absolute_unified(rel: &str) -> PathBuf {
    Path::new(CGROUP_ROOT).join(rel.trim_start_matches('/'))
}

/// C `get_file_owner` — `stat` uid/gid of `path`.
pub fn get_file_owner(path: &Path) -> Result<(u32, u32), CgroupError> {
    let meta = fs::metadata(path).map_err(|e| {
        CgroupError::Message(format!(
            "cannot get file owner for `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok((meta.uid(), meta.gid()))
}

/// C `copy_owner` — if `from` is not owned by root:root, `chown_cgroups` `to`.
pub fn copy_owner(from: &Path, to_cgroup: &str) -> Result<(), CgroupError> {
    let (uid, gid) = get_file_owner(from)?;
    if uid == 0 && gid == 0 {
        return Ok(());
    }
    chown_cgroups(to_cgroup, uid, gid)
}

/// C `chown_cgroups` — `fchown` the cgroup dir and `/sys/kernel/cgroup/delegate`
/// entries so a userns-mapped root can manage the subtree.
///
/// Missing delegate file is a silent no-op (kernel without the feature).
pub fn chown_cgroups(cgroup_path: &str, uid: u32, gid: u32) -> Result<(), CgroupError> {
    if cgroup_path.is_empty() {
        return Ok(());
    }
    let abs = absolute_unified(cgroup_path);
    if !abs.exists() {
        return Ok(());
    }

    let delegate = match fs::read_to_string("/sys/kernel/cgroup/delegate") {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CgroupError::Message(format!(
                "open `/sys/kernel/cgroup/delegate`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )));
        }
    };

    chown(&abs, Some(uid), Some(gid)).map_err(|e| {
        CgroupError::Message(format!(
            "cannot chown `{}`: {}",
            abs.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;

    for name in delegate.lines().filter(|l| !l.is_empty()) {
        let path = abs.join(name);
        match chown(&path, Some(uid), Some(gid)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(CgroupError::Message(format!(
                    "cannot chown `{}/{name}`: {}",
                    abs.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_path_ok() {
        assert!(chown_cgroups("", 0, 0).is_ok());
    }
}
