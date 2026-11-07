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
/// Intermediate components are opened as directories. The final open uses `flags`
/// plus `CLOEXEC|NOFOLLOW`. Symlink escapes via intermediate names fail.
pub fn openat_beneath(
    root_fd: impl AsFd,
    rel: &Path,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, PathError> {
    validate_relative_components(rel)?;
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

/// Open a path relative to the process cwd (trusted paths only).
pub fn open_cwd(path: impl AsRef<Path>, flags: OFlags, mode: Mode) -> Result<OwnedFd, PathError> {
    fs::openat(CWD, path.as_ref(), flags | OFlags::CLOEXEC, mode).map_err(Into::into)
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
}
