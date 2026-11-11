//! Filesystem helpers (C `crun_path_exists` / `crun_dir_p`).

use std::io;
use std::path::Path;

use crate::path::PathError;

/// C `crun_path_exists` — `Ok(false)` on `ENOENT`, other errors propagate.
pub fn path_exists(path: impl AsRef<Path>) -> Result<bool, PathError> {
    match std::fs::metadata(path.as_ref()) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(PathError::Message(format!(
            "access `{}`: {e}",
            path.as_ref().display()
        ))),
    }
}

/// C `crun_dir_p` — whether `path` is a directory.
///
/// Missing paths return `Err` (matching C `get_file_type` failure), not
/// `Ok(false)`.
pub fn dir_p(path: impl AsRef<Path>, nofollow: bool) -> Result<bool, PathError> {
    let meta = if nofollow {
        std::fs::symlink_metadata(path.as_ref())
    } else {
        std::fs::metadata(path.as_ref())
    }
    .map_err(|e| PathError::Message(format!("stat `{}`: {e}", path.as_ref().display())))?;
    Ok(meta.is_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_exists_cases() {
        assert_eq!(path_exists("/dev/null").ok(), Some(true));
        assert_eq!(path_exists("/usr/foo/bin/ls").ok(), Some(false));
        // `/proc/sysrq-trigger` exists on Linux; skip-ish on Darwin.
        match path_exists("/proc/sysrq-trigger") {
            Ok(v) => assert!(v || cfg!(not(target_os = "linux"))),
            Err(_) if cfg!(not(target_os = "linux")) => {}
            Err(e) => panic!("unexpected: {e}"),
        }
    }

    #[test]
    fn dir_p_cases() {
        assert_eq!(dir_p("/usr", false).ok(), Some(true));
        // `/dev/null` is not a directory when present.
        if path_exists("/dev/null").unwrap_or(false) {
            assert_eq!(dir_p("/dev/null", false).ok(), Some(false));
        }
        assert!(dir_p("/hopefully/does/not/really/exist", false).is_err());
    }
}
