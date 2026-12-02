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
            "access `{}`: {}",
            path.as_ref().display(),
            crate::errno_message(e.raw_os_error().unwrap_or(0))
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
    .map_err(|e| {
        PathError::Message(format!(
            "stat `{}`: {}",
            path.as_ref().display(),
            crate::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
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
    let st = statat(dirfd.as_fd(), path, flags).map_err(|e| {
        PathError::Message(format!(
            "stat `{path}`: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(st.st_mode)
}

/// C `get_file_type` — `get_file_type_at(AT_FDCWD, ...)`.
pub fn get_file_type(nofollow: bool, path: &str) -> Result<RawMode, PathError> {
    use libcrun_sys::rustix::fs::CWD;
    get_file_type_at(CWD, nofollow, path)
}

/// C `get_file_type_fd` — `fstat` mode bits.
pub fn get_file_type_fd(fd: impl AsFd) -> Result<RawMode, PathError> {
    use libcrun_sys::rustix::fs::fstat;
    let st = fstat(fd.as_fd()).map_err(|e| {
        PathError::Message(format!("fstat: {}", crate::errno_message(e.raw_os_error())))
    })?;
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
                _ => Err(PathError::Message(format!(
                    "create file `{file}`: {}",
                    crate::errno_message(e.raw_os_error())
                ))),
            }
        }
    }
}

/// C `crun_dir_p_at`.
pub fn dir_p_at(dirfd: impl AsFd, path: &str, nofollow: bool) -> Result<bool, PathError> {
    let mode = get_file_type_at(dirfd.as_fd(), nofollow, path)?;
    Ok(FileType::from_raw_mode(mode) == FileType::Directory)
}

/// C `ensure_directory_internal_at` — create `path` and parents under `dirfd`.
fn ensure_directory_internal_at(
    dirfd: std::os::fd::BorrowedFd<'_>,
    path: &str,
    mode: Mode,
) -> Result<(), PathError> {
    use libcrun_sys::rustix::fs::mkdirat;
    use libcrun_sys::rustix::io::Errno;

    if path.is_empty() || path == "." {
        return Ok(());
    }

    match mkdirat(dirfd, path, mode) {
        Ok(()) => return Ok(()),
        Err(e) if e == Errno::EXIST => return Ok(()),
        Err(e) if e == Errno::NOENT => {}
        Err(e) => {
            // Already exists as a directory?
            match dir_p_at(dirfd, path, false) {
                Ok(true) => return Ok(()),
                _ => {
                    return Err(PathError::Message(format!(
                        "create directory `{path}`: {}",
                        crate::errno_message(e.raw_os_error())
                    )));
                }
            }
        }
    }

    // Create parent, then retry.
    let Some((parent, _)) = path.rsplit_once('/') else {
        return Ok(());
    };
    if parent.is_empty() {
        return Ok(());
    }
    ensure_directory_internal_at(dirfd, parent, mode)?;
    match mkdirat(dirfd, path, mode) {
        Ok(()) => Ok(()),
        Err(e) if e == Errno::EXIST => Ok(()),
        Err(e) => match dir_p_at(dirfd, path, false) {
            Ok(true) => Ok(()),
            _ => Err(PathError::Message(format!(
                "create directory `{path}`: {}",
                crate::errno_message(e.raw_os_error())
            ))),
        },
    }
}

/// C `crun_ensure_directory_at`.
pub fn ensure_directory_at(
    dirfd: impl AsFd,
    path: &str,
    mode: Mode,
    nofollow: bool,
) -> Result<(), PathError> {
    ensure_directory_internal_at(dirfd.as_fd(), path, mode)?;
    match dir_p_at(dirfd.as_fd(), path, nofollow) {
        Ok(true) => Ok(()),
        Ok(false) => Err(PathError::Message(format!(
            "the path `{path}` is not a directory"
        ))),
        Err(e) => Err(e),
    }
}

/// C `crun_ensure_directory`.
pub fn ensure_directory(path: &str, mode: Mode, nofollow: bool) -> Result<(), PathError> {
    use libcrun_sys::rustix::fs::CWD;
    ensure_directory_at(CWD, path, mode, nofollow)
}

/// C `read_dir_entries` — directory entry names excluding `.` / `..`.
pub fn read_dir_entries(path: &str) -> Result<Vec<String>, PathError> {
    let mut entries = Vec::new();
    let rd = std::fs::read_dir(path).map_err(|e| {
        PathError::Message(format!(
            "opendir `{path}`: {}",
            crate::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    for ent in rd {
        let ent = ent.map_err(|e| {
            PathError::Message(format!(
                "readdir `{path}`: {}",
                crate::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        let name = ent.file_name();
        let name = name.to_string_lossy();
        if name == "." || name == ".." {
            continue;
        }
        entries.push(name.into_owned());
    }
    Ok(entries)
}

/// C `get_realpath_to_file` — open `path_name` under `dirfd`, resolve via
/// `/proc/self/fd/N` (Linux).
#[cfg(target_os = "linux")]
pub fn get_realpath_to_file(dirfd: impl AsFd, path_name: &str) -> Result<String, PathError> {
    use std::os::fd::AsRawFd;

    let fd = openat(
        dirfd.as_fd(),
        path_name,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        PathError::Message(format!(
            "open `{path_name}`: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    let proc = format!("/proc/self/fd/{}", fd.as_raw_fd());
    std::fs::read_link(&proc)
        .map_err(|e| {
            PathError::Message(format!(
                "error unable to provide absolute path to file `{path_name}`: {}",
                crate::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(not(target_os = "linux"))]
pub fn get_realpath_to_file(_dirfd: impl AsFd, path_name: &str) -> Result<String, PathError> {
    Err(PathError::Message(format!(
        "get_realpath_to_file `{path_name}` requires Linux"
    )))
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
    fn get_file_type_regular_and_missing() {
        if path_exists("/dev/null").unwrap_or(false) {
            let mode = get_file_type(false, "/dev/null").unwrap();
            assert_eq!(FileType::from_raw_mode(mode), FileType::CharacterDevice);
        }
        assert!(get_file_type(false, "/hopefully/does/not/really/exist").is_err());
    }

    #[test]
    fn create_file_if_missing_creates_and_is_idempotent() {
        use libcrun_sys::rustix::fs::{Mode, OFlags, open};
        use std::fs;

        let dir = std::env::temp_dir().join(format!("crun-create-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dirfd = open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let mode = Mode::from_bits_truncate(0o600);
        create_file_if_missing_at(&dirfd, "f", mode).unwrap();
        create_file_if_missing_at(&dirfd, "f", mode).unwrap();
        assert!(dir.join("f").is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_directory_creates_nested() {
        use libcrun_sys::rustix::fs::Mode;
        use std::fs;

        let dir = std::env::temp_dir().join(format!("crun-ensure-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nested = dir.join("subdir");
        let path = nested.to_string_lossy().into_owned();
        let mode = Mode::from_bits_truncate(0o755);
        ensure_directory(&path, mode, false).unwrap();
        assert!(nested.is_dir());
        ensure_directory(&path, mode, false).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_dir_entries_skips_dot() {
        use std::fs;

        let dir = std::env::temp_dir().join(format!("crun-readdir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a"), b"x").unwrap();
        fs::write(dir.join("b"), b"y").unwrap();
        let mut names = read_dir_entries(&dir.to_string_lossy()).unwrap();
        names.sort();
        assert_eq!(names, vec!["a".to_string(), "b".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn create_file_if_missing_rejects_fifo() {
        use libcrun_sys::rustix::fs::{FileType, Mode, OFlags, mknodat, open};
        use std::fs;

        let dir =
            std::env::temp_dir().join(format!("crun-create-missing-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dirfd = open(
            &dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        mknodat(
            &dirfd,
            "fifo",
            FileType::Fifo,
            Mode::from_bits_truncate(0o700),
            0,
        )
        .unwrap();
        let err =
            create_file_if_missing_at(&dirfd, "fifo", Mode::from_bits_truncate(0o700)).unwrap_err();
        assert!(
            err.to_string().contains("create file `fifo`"),
            "unexpected: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
