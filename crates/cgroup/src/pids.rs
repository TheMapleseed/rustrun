//! Read process IDs from a cgroup hierarchy.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};

fn cgroup_dir(cgroup_path: &str, mode: CgroupMode) -> PathBuf {
    let trimmed = cgroup_path.trim_start_matches('/');
    match mode {
        CgroupMode::Unified => Path::new(CGROUP_ROOT).join(trimmed),
        CgroupMode::Legacy | CgroupMode::Hybrid => {
            Path::new(CGROUP_ROOT).join("memory").join(trimmed)
        }
    }
}

fn read_pid_file(path: &Path, into: &mut BTreeSet<i32>) -> Result<(), CgroupError> {
    let data = match fs::read_to_string(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.raw_os_error() == Some(19) /* ENODEV */ => return Ok(()),
        Err(e) if e.raw_os_error() == Some(95) /* EOPNOTSUPP */ => return Ok(()),
        Err(e) => {
            return Err(CgroupError::Message(format!(
                "open `{}`: {e}",
                path.display()
            )));
        }
    };
    for line in data.lines() {
        if let Ok(pid) = line.trim().parse::<i32>()
            && pid > 0
        {
            into.insert(pid);
        }
    }
    Ok(())
}

fn read_pids_at_dir(
    dir: &Path,
    threads_only: bool,
    into: &mut BTreeSet<i32>,
) -> Result<(), CgroupError> {
    if threads_only {
        return read_pid_file(&dir.join("cgroup.threads"), into);
    }
    let procs = dir.join("cgroup.procs");
    let before = into.len();
    read_pid_file(&procs, into)?;
    if into.len() == before {
        // Threaded cgroup: fall back to cgroup.threads.
        read_pid_file(&dir.join("cgroup.threads"), into)?;
    }
    Ok(())
}

/// Collect child directory names under `dir`, then drop the `read_dir` fd
/// before the caller opens any child (C `cgroup_walk`: O(1) open fds).
fn list_subdir_names(dir: &Path) -> Result<Vec<PathBuf>, CgroupError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(CgroupError::Message(format!(
                "open `{}`: {e}",
                dir.display()
            )));
        }
    };
    let mut kids = Vec::new();
    for entry in entries {
        let entry = entry?;
        let ft = entry.file_type()?;
        if !ft.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        kids.push(entry.path());
    }
    // `entries` dropped here — directory fd closed before further opens.
    Ok(kids)
}

fn read_pids_at(
    dir: &Path,
    recurse: bool,
    threads_only: bool,
    into: &mut BTreeSet<i32>,
) -> Result<(), CgroupError> {
    if !recurse {
        return read_pids_at_dir(dir, threads_only, into);
    }
    // Iterative DFS / BFS so depth does not consume one fd per level.
    let mut queue = VecDeque::new();
    queue.push_back(dir.to_path_buf());
    while let Some(cur) = queue.pop_front() {
        read_pids_at_dir(&cur, threads_only, into)?;
        for kid in list_subdir_names(&cur)? {
            queue.push_back(kid);
        }
    }
    Ok(())
}

/// Collect PIDs under `cgroup_path` (status `cgroup-path`), optionally recursing.
pub fn read_pids_from_path(cgroup_path: &str, recurse: bool) -> Result<Vec<i32>, CgroupError> {
    read_pids_from_path_ex(cgroup_path, recurse, false)
}

/// C `read_pids_from_path` — when `threads` is set on unified, read
/// `cgroup.threads` so orphaned threads (leader already exited) are listed.
pub fn read_pids_from_path_ex(
    cgroup_path: &str,
    recurse: bool,
    threads: bool,
) -> Result<Vec<i32>, CgroupError> {
    if cgroup_path.is_empty() {
        return Ok(Vec::new());
    }
    let mode = cgroup_mode()?;
    let dir = cgroup_dir(cgroup_path, mode);
    if !dir.is_dir() {
        return Err(CgroupError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("open `{}`", dir.display()),
        )));
    }
    let threads_only = threads && matches!(mode, CgroupMode::Unified);
    let mut set = BTreeSet::new();
    read_pids_at(&dir, recurse, threads_only, &mut set)?;
    Ok(set.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_path_ok() {
        assert!(read_pids_from_path("", true).unwrap().is_empty());
    }
}
