//! Path safety helpers for untrusted rootfs names (threat-model: rootfs is hostile).

use std::os::fd::AsFd;
use std::path::{Component, Path, PathBuf};

use libcrun_sys::rustix::fd::OwnedFd;
use libcrun_sys::rustix::fs::{self, CWD, Mode, OFlags};

#[derive(Debug)]
pub enum PathError {
    Message(String),
    Io(libcrun_sys::rustix::io::Errno),
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathError::Message(m) => write!(f, "{m}"),
            PathError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for PathError {}

impl From<libcrun_sys::rustix::io::Errno> for PathError {
    fn from(value: libcrun_sys::rustix::io::Errno) -> Self {
        PathError::Io(value)
    }
}

/// Reject absolute paths and `..` components in untrusted relative names.
pub fn validate_relative_components(path: &Path) -> Result<(), PathError> {
    if path.is_absolute() {
        return Err(PathError::Message(format!(
            "absolute path not allowed: `{}`",
            path.display()
        )));
    }
    for c in path.components() {
        match c {
            Component::ParentDir => {
                return Err(PathError::Message(format!(
                    "path escapes with `..`: `{}`",
                    path.display()
                )));
            }
            Component::Prefix(_) => {
                return Err(PathError::Message(format!(
                    "unsupported path prefix: `{}`",
                    path.display()
                )));
            }
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

/// Join `root` / `rel` after validating `rel` has no absolute/`..` segments.
pub fn join_under(root: &Path, rel: &Path) -> Result<PathBuf, PathError> {
    validate_relative_components(rel)?;
    let mut out = root.to_path_buf();
    for c in rel.components() {
        if let Component::Normal(p) = c {
            out.push(p);
        }
    }
    Ok(out)
}

/// Open `rel` beneath `root_fd` one component at a time with `O_NOFOLLOW`.
///
/// On Linux, prefers `openat2` with `RESOLVE_BENEATH|NO_MAGICLINKS|NO_XDEV`
/// when the relative path has no `..` (already validated). Falls back to the
/// component walk when `openat2` is unavailable.
///
/// Intermediate components are opened as directories. The final open uses `flags`
/// plus `CLOEXEC|NOFOLLOW`. Symlink escapes via intermediate names fail.
pub fn openat_beneath(
    root_fd: impl AsFd,
    rel: &Path,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, PathError> {
    validate_relative_components(rel)?;

    #[cfg(target_os = "linux")]
    {
        if let Some(fd) = try_openat2_beneath(root_fd.as_fd(), rel, flags, mode)? {
            return Ok(fd);
        }
    }

    let comps: Vec<_> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect();
    if comps.is_empty() {
        return fs::openat(root_fd.as_fd(), ".", flags | OFlags::CLOEXEC, mode).map_err(Into::into);
    }

    let mut held: Vec<OwnedFd> = Vec::new();
    for (i, name) in comps.iter().enumerate() {
        let parent = if held.is_empty() {
            root_fd.as_fd()
        } else {
            held[held.len() - 1].as_fd()
        };
        let is_last = i + 1 == comps.len();
        let oflags = if is_last {
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW
        } else {
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW
        };
        let next = fs::openat(
            parent,
            *name,
            oflags,
            if is_last { mode } else { Mode::empty() },
        )?;
        if is_last {
            return Ok(next);
        }
        held.push(next);
    }
    Err(PathError::Message(
        "internal: empty path after filter".into(),
    ))
}

#[cfg(target_os = "linux")]
fn try_openat2_beneath(
    root_fd: std::os::fd::BorrowedFd<'_>,
    rel: &Path,
    flags: OFlags,
    mode: Mode,
) -> Result<Option<OwnedFd>, PathError> {
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::{RESOLVE_BENEATH, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_XDEV, openat2};

    let Some(rel_s) = rel.to_str() else {
        return Ok(None);
    };
    if rel_s.is_empty() {
        return Ok(None);
    }
    // rustix OFlags/Mode are bitflags; convert via bits() for the syscall.
    let oflags =
        u64::from(flags.bits()) | u64::from(libcrun_sys::rustix::fs::OFlags::CLOEXEC.bits());
    let resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    match openat2(
        Some(root_fd),
        rel_s,
        oflags,
        u64::from(mode.as_raw_mode()),
        resolve,
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(e) if e == Errno::NOSYS || e == Errno::INVAL || e == Errno::OPNOTSUPP => Ok(None),
        Err(e) => Err(PathError::Io(e)),
    }
}

/// Open a path relative to the process cwd (trusted paths only).
pub fn open_cwd(path: impl AsRef<Path>, flags: OFlags, mode: Mode) -> Result<OwnedFd, PathError> {
    fs::openat(CWD, path.as_ref(), flags | OFlags::CLOEXEC, mode).map_err(Into::into)
}

/// Strip trailing `/` characters (C `consume_trailing_slashes`).
///
/// An all-slashes input collapses to `"/"`. Empty stays empty.
pub fn consume_trailing_slashes(path: &str) -> &str {
    if path.is_empty() {
        return path;
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

/// Ensure `path` exists as a directory under `root_fd` (C `crun_safe_ensure_directory_at`).
///
/// Walks components with `mkdirat` + `openat(…|NOFOLLOW|DIRECTORY)`. Does **not**
/// follow dangling symlinks (cwd path). `..` is bounded by `root_fd`.
pub fn safe_ensure_directory_at(
    root_fd: impl AsFd,
    path: &str,
    mode: Mode,
) -> Result<(), PathError> {
    safe_ensure_at(root_fd, path, mode, true)
}

/// Ensure `path` exists as a file under `root_fd` (C `crun_safe_ensure_file_at`).
///
/// Intermediate components are created as directories; the final component is created
/// with `O_CREAT|O_NOFOLLOW` when missing.
pub fn safe_ensure_file_at(root_fd: impl AsFd, path: &str, mode: Mode) -> Result<(), PathError> {
    safe_ensure_at(root_fd, path, mode, false)
}

fn safe_ensure_at(
    root_fd: impl AsFd,
    path: &str,
    mode: Mode,
    as_dir: bool,
) -> Result<(), PathError> {
    use libcrun_sys::rustix::io::Errno;

    let path = path.trim_start_matches('/');
    if path.is_empty() {
        return Ok(());
    }

    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let mut stack: Vec<OwnedFd> = Vec::new();

    for (i, part) in parts.iter().enumerate() {
        if *part == "." {
            continue;
        }
        if *part == ".." {
            let _ = stack.pop();
            continue;
        }
        let parent = stack
            .last()
            .map(AsFd::as_fd)
            .unwrap_or_else(|| root_fd.as_fd());
        let is_last = i + 1 == parts.len();

        if is_last && !as_dir {
            match fs::openat(
                parent,
                *part,
                OFlags::CREATE
                    | OFlags::WRONLY
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC
                    | OFlags::NONBLOCK,
                Mode::from_bits_truncate(0o700),
            ) {
                Ok(_fd) => return Ok(()),
                Err(e) if e == Errno::LOOP || e == Errno::EXIST || e == Errno::ISDIR => {
                    // Already present: confirm with NOFOLLOW open.
                    let _ = fs::openat(
                        parent,
                        *part,
                        path_open_flags() | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?;
                    return Ok(());
                }
                Err(e) => {
                    return Err(PathError::Message(format!("open `{path}`: {e}")));
                }
            }
        }

        match fs::mkdirat(parent, *part, mode) {
            Ok(()) => {}
            Err(e) if e == Errno::EXIST => {}
            Err(e) => {
                return Err(PathError::Message(format!("mkdir `{path}`: {e}")));
            }
        }

        let next = fs::openat(
            parent,
            *part,
            path_open_flags() | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| PathError::Message(format!("open dir `{path}`: {e}")))?;
        stack.push(next);
    }
    Ok(())
}

/// `O_PATH` on Linux; plain `RDONLY` elsewhere (no `O_PATH`).
fn path_open_flags() -> OFlags {
    #[cfg(target_os = "linux")]
    {
        OFlags::PATH
    }
    #[cfg(not(target_os = "linux"))]
    {
        OFlags::RDONLY
    }
}

/// Open `root` and ensure a relative directory beneath it (ignore-errors helper).
pub fn safe_ensure_directory_under(root: &Path, rel: &str, mode: Mode) -> Result<(), PathError> {
    let root_fd = fs::open(
        root,
        path_open_flags() | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| PathError::Message(format!("open root `{}`: {e}", root.display())))?;
    safe_ensure_directory_at(root_fd, rel, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_dotdot_and_absolute() {
        assert!(validate_relative_components(Path::new("../x")).is_err());
        assert!(validate_relative_components(Path::new("/etc/passwd")).is_err());
        assert!(validate_relative_components(Path::new("a/b/c")).is_ok());
    }

    #[test]
    fn join_under_ok() {
        let p = join_under(Path::new("/rootfs"), Path::new("etc/passwd")).unwrap();
        assert_eq!(p, PathBuf::from("/rootfs/etc/passwd"));
    }

    #[test]
    fn adversarial_dotdot_variants() {
        for bad in ["..", "../", "a/../b", "foo/../../etc", "./../x"] {
            assert!(
                validate_relative_components(Path::new(bad)).is_err(),
                "expected reject for `{bad}`"
            );
            assert!(
                join_under(Path::new("/rootfs"), Path::new(bad)).is_err(),
                "expected join reject for `{bad}`"
            );
        }
    }

    #[test]
    fn adversarial_absolute_and_empty_ok() {
        assert!(validate_relative_components(Path::new("/abs")).is_err());
        assert!(validate_relative_components(Path::new("")).is_ok());
        assert!(validate_relative_components(Path::new(".")).is_ok());
        assert!(validate_relative_components(Path::new("a/./b")).is_ok());
        let p = join_under(Path::new("/rootfs"), Path::new("a/./b")).unwrap();
        assert_eq!(p, PathBuf::from("/rootfs/a/b"));
    }

    #[test]
    fn trailing_slashes() {
        assert_eq!(consume_trailing_slashes(""), "");
        assert_eq!(consume_trailing_slashes("/"), "/");
        assert_eq!(consume_trailing_slashes("///"), "/");
        assert_eq!(consume_trailing_slashes("/dev///"), "/dev");
        assert_eq!(consume_trailing_slashes("foo/bar/"), "foo/bar");
    }

    #[test]
    fn safe_ensure_directory_creates_nested() {
        let tmp = std::env::temp_dir().join(format!("crun-safe-ensure-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        safe_ensure_directory_under(&tmp, "a/b/c", Mode::from_bits_truncate(0o755)).unwrap();
        assert!(tmp.join("a/b/c").is_dir());
        // Idempotent.
        safe_ensure_directory_under(&tmp, "a/b/c", Mode::from_bits_truncate(0o755)).unwrap();
        // `..` bounded by root.
        safe_ensure_directory_under(&tmp, "a/../d", Mode::from_bits_truncate(0o755)).unwrap();
        assert!(tmp.join("d").is_dir());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
