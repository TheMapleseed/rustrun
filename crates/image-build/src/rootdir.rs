//! Reading and writing inside directory trees the build does not trust:
//! an image rootfs, a stage snapshot or the build context.
//!
//! A path given to [`RootDir`] is resolved inside the tree (`openat2` with
//! `RESOLVE_IN_ROOT`, or `chroot_realpath` on kernels without it), so a
//! symlink in the tree, absolute or relative, never leads out of it. Below
//! a directory being copied, entries are opened relative to their parent
//! without following links.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crun_utils::{safe_ensure_directory_at, safe_openat};
use libcrun_sys::rustix::fs::{self as rfs, AtFlags, Dir, FileType, Mode, OFlags};
use libcrun_sys::rustix::io::Errno;

use crate::BuildError;

/// Opens a node for `fstat` only, without reading it or blocking on it.
#[cfg(target_os = "linux")]
const STAT_ONLY: OFlags = OFlags::PATH;
#[cfg(not(target_os = "linux"))]
const STAT_ONLY: OFlags = OFlags::RDONLY.union(OFlags::NONBLOCK);

/// One node of a tree, opened for copying or hashing.
pub(crate) enum Node {
    Dir(OwnedFd),
    File {
        file: File,
        mode: u32,
    },
    Link(PathBuf),
    /// Fifos, sockets and devices, which the build does not copy.
    Special,
}

/// A directory tree whose paths are resolved inside it.
pub(crate) struct RootDir {
    fd: OwnedFd,
    path: String,
}

impl RootDir {
    pub(crate) fn open(path: &Path) -> Result<Self, BuildError> {
        let path = utf8(path.as_os_str())?.to_string();
        let fd = rfs::open(
            path.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self { fd, path })
    }

    /// The tree's own directory name.
    pub(crate) fn name(&self) -> Result<&str, BuildError> {
        Path::new(&self.path)
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| BuildError::UnsafePath(self.path.clone()))
    }

    /// The node at `path`. A link at `path` itself is followed (inside the
    /// tree), the way `COPY` treats a source that is a link.
    pub(crate) fn node(&self, path: &str) -> Result<Node, BuildError> {
        let stat = rfs::fstat(self.resolve(path, STAT_ONLY, Mode::empty())?)?;
        Ok(match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                Node::Dir(self.resolve(path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())?)
            }
            FileType::RegularFile => regular_file(self.resolve(
                path,
                OFlags::RDONLY | OFlags::NONBLOCK,
                Mode::empty(),
            )?)?,
            _ => Node::Special,
        })
    }

    /// Create `path` and any missing parents as directories.
    pub(crate) fn create_dir(&self, path: &str) -> Result<(), BuildError> {
        safe_ensure_directory_at(&self.fd, &self.path, path, Mode::from_bits_truncate(0o755))?;
        Ok(())
    }

    /// Create or truncate the file at `path`; its parent must exist.
    pub(crate) fn create_file(&self, path: &str) -> Result<File, BuildError> {
        let fd = self.resolve(
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC,
            Mode::from_bits_truncate(0o600),
        )?;
        Ok(File::from(fd))
    }

    /// Make `path` a link to `target`, replacing a file or link already
    /// there; its parent must exist.
    pub(crate) fn create_link(&self, path: &str, target: &Path) -> Result<(), BuildError> {
        let (parent, name) = split_parent(path)?;
        let dir = self.resolve(parent, STAT_ONLY | OFlags::DIRECTORY, Mode::empty())?;
        match rfs::unlinkat(&dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        rfs::symlinkat(target, &dir, name)?;
        Ok(())
    }

    fn resolve(&self, path: &str, flags: OFlags, mode: Mode) -> Result<OwnedFd, BuildError> {
        Ok(safe_openat(
            &self.fd,
            Some(&self.path),
            path,
            flags | OFlags::CLOEXEC,
            mode,
        )?)
    }
}

/// Names in `dir` in byte order, without `.` and `..`.
pub(crate) fn entries(dir: &OwnedFd) -> Result<Vec<OsString>, BuildError> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir)? {
        let name = OsStr::from_bytes(entry?.file_name().to_bytes()).to_os_string();
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// The entry `name` of `dir`, without following it if it is a link.
pub(crate) fn child(dir: &OwnedFd, name: &OsStr) -> Result<Node, BuildError> {
    let stat = rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(match FileType::from_raw_mode(stat.st_mode) {
        FileType::Directory => Node::Dir(rfs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?),
        FileType::RegularFile => regular_file(rfs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)?,
        FileType::Symlink => {
            let target = rfs::readlinkat(dir, name, Vec::new())?;
            Node::Link(PathBuf::from(OsStr::from_bytes(target.as_bytes())))
        }
        _ => Node::Special,
    })
}

/// `fd` as a file node, or [`Node::Special`] if it was swapped for
/// something else after it was looked at.
fn regular_file(fd: OwnedFd) -> Result<Node, BuildError> {
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(Node::Special);
    }
    Ok(Node::File {
        file,
        mode: meta.permissions().mode() & 0o7777,
    })
}

fn split_parent(path: &str) -> Result<(&str, &str), BuildError> {
    let path = path.trim_end_matches('/');
    match path.rsplit_once('/') {
        Some((parent, name)) if !name.is_empty() && name != "." && name != ".." => {
            Ok((if parent.is_empty() { "/" } else { parent }, name))
        }
        _ => Err(BuildError::UnsafePath(path.to_string())),
    }
}

pub(crate) fn utf8(name: &OsStr) -> Result<&str, BuildError> {
    name.to_str()
        .ok_or_else(|| BuildError::Msg(format!("path is not UTF-8: {}", name.to_string_lossy())))
}
