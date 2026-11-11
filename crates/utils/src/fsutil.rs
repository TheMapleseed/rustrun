//! Filesystem helpers (C `crun_path_exists` / `crun_dir_p` / `create_file_if_missing_at`).

use std::io;
use std::os::fd::AsFd;
use std::path::Path;

use libcrun_sys::rustix::fs::{AtFlags, FileType, Mode, OFlags, RawMode, openat, statat};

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

/// C `get_file_type_at` — `statat` mode bits; `nofollow` uses `AT_SYMLINK_NOFOLLOW`.
pub fn get_file_type_at(
    dirfd: impl AsFd,
    nofollow: bool,
    path: &str,
) -> Result<RawMode, PathError> {
    let flags = if nofollow {
        AtFlags::SYMLINK_NOFOLLOW
    } else {
        AtFlags::empty()
    };
    let st = statat(dirfd.as_fd(), path, flags)
        .map_err(|e| PathError::Message(format!("stat `{path}`: {e}")))?;
    Ok(st.st_mode)
}

/// C `create_file_if_missing_at` — create with `O_NOFOLLOW|O_NONBLOCK`; existing
/// regular files succeed, FIFOs/symlinks/etc. fail with the create errno.
pub fn create_file_if_missing_at(
    dirfd: impl AsFd,
    file: &str,
    mode: Mode,
) -> Result<(), PathError> {
    match openat(
        dirfd.as_fd(),
        file,
        OFlags::CLOEXEC | OFlags::CREATE | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        mode,
    ) {
        Ok(_fd) => Ok(()),
        Err(e) => {
            // On errors, check if the file already exists as a regular file.
            match get_file_type_at(dirfd.as_fd(), true, file) {
                Ok(mode_bits) if FileType::from_raw_mode(mode_bits) == FileType::RegularFile => {
                    Ok(())
                }
                _ => Err(PathError::Message(format!("create file `{file}`: {e}"))),
            }
        }
    }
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

    #[test]
    fn create_file_if_missing_creates_and_is_idempotent() {
        use libcrun_sys::rustix::fs::{Mode, OFlags, open};
        use std::fs;

        let dir = std::env::temp_dir().join(format!(
            "crun-create-missing-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dirfd =
            open(&dir, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
                .unwrap();
        let mode = Mode::from_bits_truncate(0o600);
        create_file_if_missing_at(&dirfd, "f", mode).unwrap();
        create_file_if_missing_at(&dirfd, "f", mode).unwrap();
        assert!(dir.join("f").is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn create_file_if_missing_rejects_fifo() {
        use libcrun_sys::rustix::fs::{FileType, Mode, OFlags, mknodat, open};
        use std::fs;

        let dir = std::env::temp_dir().join(format!(
            "crun-create-missing-fifo-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dirfd =
            open(&dir, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
                .unwrap();
        mknodat(
            &dirfd,
            "fifo",
            FileType::Fifo,
            Mode::from_bits_truncate(0o700),
            0,
        )
        .unwrap();
        let err = create_file_if_missing_at(&dirfd, "fifo", Mode::from_bits_truncate(0o700))
            .unwrap_err();
        assert!(
            err.to_string().contains("create file `fifo`"),
            "unexpected: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
