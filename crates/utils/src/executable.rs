//! Executable lookup (C `find_executable` / `check_access`).

use std::path::PathBuf;

use crate::paths::append_paths;

#[derive(Debug)]
pub enum ExecutableError {
    Message(String),
    /// Underlying errno when available (`ENOENT`, `EPERM`, …).
    Io {
        message: String,
        errno: i32,
    },
}

impl std::fmt::Display for ExecutableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecutableError::Message(m) => write!(f, "{m}"),
            // C `write_log` / `libcrun_fail_with_error`: `msg: strerror(errno)`.
            // Podman regexes expect C strerror text (no `(os error N)`).
            ExecutableError::Io { message, errno } if *errno != 0 => {
                write!(f, "{message}: {}", crate::errno_message(*errno))
            }
            ExecutableError::Io { message, .. } => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ExecutableError {}

impl ExecutableError {
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            ExecutableError::Io { errno, .. } => Some(*errno),
            ExecutableError::Message(_) => None,
        }
    }
}

const CHECK_ACCESS_NOT_EXECUTABLE: i32 = 1;
const CHECK_ACCESS_NOT_REGULAR: i32 = 2;

/// C `check_access` — `0` on success; positive sentinel or negative errno.
fn check_access(path: &str) -> i32 {
    use libcrun_sys::rustix::fs::{Access, FileType, access, stat};
    use libcrun_sys::rustix::io::Errno;

    match access(path, Access::EXEC_OK) {
        Ok(()) => {}
        Err(e) if e == Errno::ACCESS => {
            if access(path, Access::EXISTS).is_ok() {
                return CHECK_ACCESS_NOT_EXECUTABLE;
            }
            return -e.raw_os_error();
        }
        Err(e) => return -e.raw_os_error(),
    }

    match stat(path) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                CHECK_ACCESS_NOT_REGULAR
            } else {
                0
            }
        }
        Err(e) => -e.raw_os_error(),
    }
}

fn fail_lookup(executable_path: &str, last_error: i32) -> ExecutableError {
    use libcrun_sys::rustix::io::Errno;

    match last_error {
        CHECK_ACCESS_NOT_EXECUTABLE => ExecutableError::Io {
            message: format!("the path `{executable_path}` exists but it is not executable"),
            errno: Errno::PERM.raw_os_error(),
        },
        CHECK_ACCESS_NOT_REGULAR => ExecutableError::Io {
            message: format!("the path `{executable_path}` is not a regular file"),
            errno: Errno::PERM.raw_os_error(),
        },
        neg if neg < 0 => {
            let errno = -neg;
            if errno == Errno::NOENT.raw_os_error() {
                let suffix = if executable_path.starts_with('/') {
                    ""
                } else {
                    " in $PATH"
                };
                ExecutableError::Io {
                    message: format!("executable file `{executable_path}` not found{suffix}"),
                    errno,
                }
            } else {
                ExecutableError::Io {
                    message: format!("open `{executable_path}`"),
                    errno,
                }
            }
        }
        _ => ExecutableError::Message(format!("open `{executable_path}`")),
    }
}

/// C `find_executable` — resolve `executable_path` via `cwd` / `$PATH`.
///
/// `path_env` is the `PATH` value to search (typically from the container
/// process env); `None` reads the current process environment.
pub fn find_executable(
    executable_path: &str,
    cwd: Option<&str>,
    path_env: Option<&str>,
) -> Result<String, ExecutableError> {
    use libcrun_sys::rustix::io::Errno;

    if executable_path.is_empty() {
        return Err(ExecutableError::Io {
            message: "cannot find `` in $PATH".into(),
            errno: Errno::NOENT.raw_os_error(),
        });
    }

    // Relative path containing `/`: make absolute under cwd so PATH is skipped.
    let resolved_rel = if !executable_path.starts_with('/') && executable_path.contains('/') {
        let cwd = match cwd {
            Some(c) => c.to_string(),
            None => std::env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".into()),
        };
        Some(append_paths(&["/", &cwd, executable_path]).map_err(ExecutableError::Message)?)
    } else {
        None
    };
    let executable = resolved_rel.as_deref().unwrap_or(executable_path);

    let mut last_error = -Errno::NOENT.raw_os_error();

    if executable.starts_with('/') {
        let ret = check_access(executable);
        if ret == 0 {
            return Ok(executable.to_string());
        }
        return Err(fail_lookup(executable_path, ret));
    }

    let path_owned;
    let path_str = match path_env {
        Some(p) => p,
        None => {
            path_owned = std::env::var("PATH").unwrap_or_default();
            path_owned.as_str()
        }
    };

    // Empty PATH components become `.` (C / POSIX PATH rules).
    for component in path_str.split(':') {
        let dir = if component.is_empty() { "." } else { component };
        let Ok(candidate) = append_paths(&[dir, executable]) else {
            continue;
        };
        let ret = check_access(&candidate);
        if ret == 0 {
            return Ok(candidate);
        }
        if ret != -Errno::NOENT.raw_os_error() {
            last_error = ret;
        }
    }

    Err(fail_lookup(executable_path, last_error))
}

/// Resolve `name` by searching `dirs` as a synthetic `$PATH`.
pub fn find_executable_in_dirs(name: &str, dirs: &[&str]) -> Result<PathBuf, ExecutableError> {
    let path = dirs.join(":");
    find_executable(name, None, Some(&path)).map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn finds_absolute_executable() {
        let dir = std::env::temp_dir().join(format!(
            "crun-find-exec-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("tool");
        fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let mut perms = fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&bin, perms).unwrap();
        let path = bin.to_string_lossy().into_owned();
        assert_eq!(find_executable(&path, None, Some("")).unwrap(), path);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_via_path_env() {
        let dir = std::env::temp_dir().join(format!(
            "crun-find-path-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("crun-test-bin");
        fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let mut perms = fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&bin, perms).unwrap();
        let dir_s = dir.to_string_lossy();
        let got = find_executable("crun-test-bin", None, Some(dir_s.as_ref())).unwrap();
        assert_eq!(Path::new(&got), bin.as_path());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_non_executable() {
        let dir = std::env::temp_dir().join(format!(
            "crun-find-nx-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("noexec");
        fs::write(&bin, b"data").unwrap();
        let mut perms = fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&bin, perms).unwrap();
        let path = bin.to_string_lossy().into_owned();
        let err = find_executable(&path, None, Some("")).unwrap_err();
        assert!(
            err.to_string().contains("not executable"),
            "unexpected: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn relative_with_slash_uses_cwd() {
        let dir = std::env::temp_dir().join(format!(
            "crun-find-rel-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        let bin = dir.join("bin").join("tool");
        fs::write(&bin, b"#!/bin/sh\n").unwrap();
        let mut perms = fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&bin, perms).unwrap();
        let cwd = dir.to_string_lossy();
        let got = find_executable("bin/tool", Some(cwd.as_ref()), Some("")).unwrap();
        assert!(got.ends_with("/bin/tool"), "got={got}");
        let _ = fs::remove_dir_all(&dir);
    }
}
