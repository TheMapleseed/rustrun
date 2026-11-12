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
            // C strerror — never surface Rust `(os error N)`.
            PathError::Io(e) => write!(f, "{}", crate::errno_message(e.raw_os_error())),
        }
    }
}

impl std::error::Error for PathError {}

impl From<libcrun_sys::rustix::io::Errno> for PathError {
    fn from(value: libcrun_sys::rustix::io::Errno) -> Self {
        PathError::Io(value)
    }
}

impl PathError {
    /// Raw errno when this is an I/O failure.
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            PathError::Io(e) => Some(e.raw_os_error()),
            PathError::Message(_) => None,
        }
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

/// C `safe_openat` — open `path` under `dirfd` / `rootfs`.
///
/// Prefers `openat2(RESOLVE_IN_ROOT)` with EAGAIN retries; falls back to
/// `chroot_realpath` + `openat` when the kernel rejects `openat2`.
///
/// Empty `path` opens `rootfs` (or `"/"` when `rootfs` is empty/`None`).
pub fn safe_openat(
    dirfd: impl AsFd,
    rootfs: Option<&str>,
    path: &str,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, PathError> {
    if path.is_empty() {
        let root = match rootfs {
            Some(s) if !s.is_empty() => s,
            _ => "/",
        };
        // C `safe_openat`: preserve errno for soft-skips (ENOENT/EACCES).
        return fs::open(root, flags, mode).map_err(PathError::Io);
    }

    #[cfg(target_os = "linux")]
    {
        use libcrun_sys::rustix::io::Errno;
        use libcrun_sys::{RESOLVE_IN_ROOT, openat2};

        // C `MAX_OPENAT2_EAGAIN_RETRIES`.
        const MAX_OPENAT2_EAGAIN_RETRIES: i32 = 128;

        let oflags = u64::from((flags | OFlags::CLOEXEC).bits());
        let mode_bits = u64::from(mode.as_raw_mode());
        let mut retries = MAX_OPENAT2_EAGAIN_RETRIES;
        loop {
            match openat2(
                Some(dirfd.as_fd()),
                path,
                oflags,
                mode_bits,
                RESOLVE_IN_ROOT,
            ) {
                Ok(fd) => return Ok(fd),
                Err(e) if e == Errno::INTR => continue,
                Err(e) if e == Errno::AGAIN && retries > 0 => {
                    retries -= 1;
                    continue;
                }
                Err(e) if e == Errno::NOSYS || e == Errno::INVAL || e == Errno::PERM => break,
                // C `openat2 \`path\`` — keep errno for soft-skip (ENOENT/EACCES).
                Err(e) => return Err(PathError::Io(e)),
            }
        }
    }

    safe_openat_fallback(dirfd.as_fd(), rootfs.unwrap_or("/"), path, flags, mode)
}

fn safe_openat_fallback(
    dirfd: std::os::fd::BorrowedFd<'_>,
    rootfs: &str,
    path: &str,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, PathError> {
    use crate::chroot_realpath::chroot_realpath;

    let rootfs = if rootfs.is_empty() { "/" } else { rootfs };
    let mut resolve_path = path.to_string();
    let mut last_component: Option<String> = None;

    // With O_NOFOLLOW, resolve only the parent so the final open does not
    // follow a trailing symlink (C `safe_openat_fallback`).
    if flags.contains(OFlags::NOFOLLOW) {
        if let Some((parent, name)) = path.rsplit_once('/') {
            if !name.is_empty() {
                resolve_path = parent.to_string();
                last_component = Some(name.to_string());
            }
        } else {
            resolve_path.clear();
            last_component = Some(path.to_string());
        }
    }

    let host = chroot_realpath(rootfs, &resolve_path).map_err(|e| {
        // Prefer C wrap text; inner PathError already carries strerror when applicable.
        PathError::Message(format!("cannot resolve `{path}` under rootfs: {e}"))
    })?;
    let host_s = host.to_string_lossy();
    let mut under = host_s.as_ref();
    if rootfs != "/" && under.starts_with(rootfs) {
        under = &under[rootfs.len()..];
    }
    under = under.trim_start_matches('/');

    let path_in_chroot = if let Some(name) = last_component {
        if under.is_empty() {
            name
        } else {
            format!("{under}/{name}")
        }
    } else {
        under.to_string()
    };

    if path_in_chroot.is_empty() {
        return libcrun_sys::rustix::io::dup(dirfd).map_err(|e| {
            PathError::Message(format!(
                "dup `{rootfs}`: {}",
                crate::errno_message(e.raw_os_error())
            ))
        });
    }

    // C fallback openat: preserve errno for soft-skip callers.
    fs::openat(
        dirfd,
        path_in_chroot.as_str(),
        flags | OFlags::CLOEXEC,
        mode,
    )
    .map_err(PathError::Io)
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

/// Strip leading `/` characters (C `consume_slashes` macro).
///
/// Unlike [`consume_trailing_slashes`], an all-slashes input becomes `""`
/// (C advances past every `/` to the terminating).
pub fn consume_slashes(path: &str) -> &str {
    path.trim_start_matches('/')
}

/// C `MAX_READLINKS`.
const MAX_READLINKS: i32 = 32;

/// Ensure `path` exists as a directory under `root_fd` (C `crun_safe_ensure_directory_at`).
///
/// Does **not** create through dangling symlinks (cwd path).
pub fn safe_ensure_directory_at(
    root_fd: impl AsFd,
    rootfs: &str,
    path: &str,
    mode: Mode,
) -> Result<(), PathError> {
    safe_ensure_at(
        false,
        true,
        false,
        root_fd.as_fd(),
        rootfs,
        path,
        mode,
        MAX_READLINKS,
    )
    .map(|_| ())
}

/// Ensure `path` exists as a file under `root_fd` (C `crun_safe_ensure_file_at`).
///
/// Does **not** create through dangling symlinks.
pub fn safe_ensure_file_at(
    root_fd: impl AsFd,
    rootfs: &str,
    path: &str,
    mode: Mode,
) -> Result<(), PathError> {
    safe_ensure_at(
        false,
        false,
        false,
        root_fd.as_fd(),
        rootfs,
        path,
        mode,
        MAX_READLINKS,
    )
    .map(|_| ())
}

/// C `crun_safe_create_and_open_ref_at` — open existing, else create following
/// dangling symlinks within the root (mount destinations).
pub fn safe_create_and_open_ref_at(
    root_fd: impl AsFd,
    rootfs: &str,
    path: &str,
    as_dir: bool,
    mode: Mode,
) -> Result<OwnedFd, PathError> {
    if let Ok(fd) = safe_openat(
        root_fd.as_fd(),
        Some(rootfs),
        path,
        path_open_flags() | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        return Ok(fd);
    }
    safe_ensure_at(
        true,
        as_dir,
        true,
        root_fd.as_fd(),
        rootfs,
        path,
        mode,
        MAX_READLINKS,
    )?
    .ok_or_else(|| PathError::Message(format!("create `{path}`: no fd")))
}

fn safe_readlinkat(dirfd: impl AsFd, name: &str) -> Result<String, PathError> {
    let c = fs::readlinkat(dirfd.as_fd(), name, Vec::new()).map_err(|e| {
        PathError::Message(format!(
            "readlink `{name}`: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(c.to_string_lossy().into_owned())
}

fn is_symlink_at(dirfd: impl AsFd, name: &str) -> bool {
    use libcrun_sys::rustix::fs::{AtFlags, FileType, statat};
    match statat(dirfd.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => FileType::from_raw_mode(st.st_mode).is_symlink(),
        Err(_) => false,
    }
}

fn file_type_fd(fd: impl AsFd) -> Result<libcrun_sys::rustix::fs::FileType, PathError> {
    use libcrun_sys::rustix::fs::{FileType, fstat};
    let st = fstat(fd.as_fd()).map_err(PathError::Io)?;
    Ok(FileType::from_raw_mode(st.st_mode))
}

/// C `crun_safe_ensure_at`.
#[allow(clippy::too_many_arguments)] // mirrors C `crun_safe_ensure_at` arity
fn safe_ensure_at(
    do_open: bool,
    as_dir: bool,
    follow_symlinks: bool,
    root_fd: std::os::fd::BorrowedFd<'_>,
    rootfs: &str,
    path: &str,
    mode: Mode,
    max_readlinks: i32,
) -> Result<Option<OwnedFd>, PathError> {
    use libcrun_sys::rustix::io::Errno;

    if max_readlinks <= 0 {
        return Err(PathError::Io(Errno::LOOP));
    }

    let path = path.trim_start_matches('/');
    if path.is_empty() {
        if do_open {
            let fd = fs::open(
                if rootfs.is_empty() { "/" } else { rootfs },
                path_open_flags() | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                PathError::Message(format!(
                    "open `{rootfs}`: {}",
                    crate::errno_message(e.raw_os_error())
                ))
            })?;
            return Ok(Some(fd));
        }
        return Ok(None);
    }

    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let mut prefix = String::new();
    let mut depth: usize = 0;
    let mut held: Option<OwnedFd> = None;

    for (i, part) in parts.iter().enumerate() {
        let is_last = i + 1 == parts.len();
        if *part == "." {
            continue;
        }
        if *part == ".." {
            if depth > 0 {
                depth -= 1;
                if let Some(slash) = prefix.rfind('/') {
                    prefix.truncate(slash);
                } else {
                    prefix.clear();
                }
                held = None;
            } else {
                held = None;
            }
            continue;
        }
        depth += 1;

        let parent = held.as_ref().map(AsFd::as_fd).unwrap_or(root_fd);
        let npath = if prefix.is_empty() {
            (*part).to_string()
        } else {
            format!("{prefix}/{part}")
        };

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
                Ok(fd) => {
                    if do_open {
                        return Ok(Some(fd));
                    }
                    return Ok(None);
                }
                Err(e) if e == Errno::LOOP => {
                    // Final component is a symlink — resolve inside the root.
                    let target = safe_readlinkat(parent, part)?;
                    let new_path = if target.starts_with('/') || prefix.is_empty() {
                        target
                    } else {
                        format!("{prefix}/{target}")
                    };
                    return safe_ensure_at(
                        do_open,
                        as_dir,
                        follow_symlinks,
                        root_fd,
                        rootfs,
                        &new_path,
                        mode,
                        max_readlinks - 1,
                    );
                }
                Err(_) => {
                    // Existing node (incl. FIFO): O_PATH|NOFOLLOW must not block.
                    let fd = fs::openat(
                        parent,
                        *part,
                        path_open_flags() | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        PathError::Message(format!(
                            "open `{rootfs}/{npath}`: {}",
                            crate::errno_message(e.raw_os_error())
                        ))
                    })?;
                    if do_open {
                        return Ok(Some(fd));
                    }
                    return Ok(None);
                }
            }
        }

        match fs::mkdirat(parent, *part, mode) {
            Ok(()) => {}
            Err(e) if e == Errno::EXIST => {
                if follow_symlinks && is_symlink_at(parent, part) {
                    let target = safe_readlinkat(parent, part)?;
                    let rest = if is_last {
                        None
                    } else {
                        Some(parts[i + 1..].join("/"))
                    };
                    let new_path = if target.starts_with('/') {
                        match rest {
                            Some(r) if !r.is_empty() => {
                                format!("{}/{r}", target.trim_end_matches('/'))
                            }
                            _ => target,
                        }
                    } else {
                        let base = if prefix.is_empty() {
                            target
                        } else {
                            format!("{prefix}/{target}")
                        };
                        match rest {
                            Some(r) if !r.is_empty() => format!("{base}/{r}"),
                            _ => base,
                        }
                    };
                    return safe_ensure_at(
                        do_open,
                        as_dir,
                        follow_symlinks,
                        root_fd,
                        rootfs,
                        &new_path,
                        mode,
                        max_readlinks - 1,
                    );
                }
            }
            Err(e) => {
                return Err(PathError::Message(format!(
                    "mkdir `/{npath}`: {}",
                    crate::errno_message(e.raw_os_error())
                )));
            }
        }

        // O_PATH so a FIFO/device on the path does not block or open the device.
        let next = safe_openat(
            root_fd,
            Some(rootfs),
            &npath,
            path_open_flags() | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            // C `crun_error_wrap (err, "creating `/%s`", path)`.
            PathError::Message(format!("creating `/{path}`: {e}"))
        })?;

        if !is_last {
            let ft = file_type_fd(&next)?;
            if !ft.is_dir() {
                return Err(PathError::Io(Errno::NOTDIR));
            }
        }

        prefix = npath;
        held = Some(next);
    }

    if do_open {
        if let Some(fd) = held {
            return Ok(Some(fd));
        }
        let fd = libcrun_sys::rustix::io::dup(root_fd).map_err(|e| {
            PathError::Message(format!(
                "dup `{rootfs}`: {}",
                crate::errno_message(e.raw_os_error())
            ))
        })?;
        return Ok(Some(fd));
    }
    Ok(None)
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

/// Open `root` and ensure a relative directory beneath it.
pub fn safe_ensure_directory_under(root: &Path, rel: &str, mode: Mode) -> Result<(), PathError> {
    let root_fd = fs::open(
        root,
        path_open_flags() | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        PathError::Message(format!(
            "open `{}`: {}",
            root.display(),
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    let root_s = root.to_string_lossy();
    safe_ensure_directory_at(&root_fd, root_s.as_ref(), rel, mode)
}

/// Open `root` and ensure a relative file beneath it.
pub fn safe_ensure_file_under(root: &Path, rel: &str, mode: Mode) -> Result<(), PathError> {
    let root_fd = fs::open(
        root,
        path_open_flags() | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        PathError::Message(format!(
            "open `{}`: {}",
            root.display(),
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    let root_s = root.to_string_lossy();
    safe_ensure_file_at(&root_fd, root_s.as_ref(), rel, mode)
}

/// Create (following dangling symlinks) and open a path under `root`.
pub fn safe_create_and_open_ref_under(
    root: &Path,
    rel: &str,
    as_dir: bool,
    mode: Mode,
) -> Result<OwnedFd, PathError> {
    let root_fd = fs::open(
        root,
        path_open_flags() | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        PathError::Message(format!(
            "open `{}`: {}",
            root.display(),
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    let root_s = root.to_string_lossy();
    safe_create_and_open_ref_at(&root_fd, root_s.as_ref(), rel, as_dir, mode)
}

/// C `safe_create_symlink` — create `destination` → `link_target` under rootfs.
///
/// Ensures the parent directory via [`safe_create_and_open_ref_at`]. Identical
/// existing symlink content is treated as success.
pub fn safe_create_symlink(
    root_fd: impl AsFd,
    rootfs: &str,
    link_target: &str,
    destination: &str,
) -> Result<(), PathError> {
    use libcrun_sys::rustix::fs::symlinkat;
    use libcrun_sys::rustix::io::Errno;

    if destination.is_empty() {
        return Err(PathError::Message(format!(
            "empty destination for symlink `{link_target}`"
        )));
    }

    let dest = consume_trailing_slashes(destination);
    let (parent, name) = match dest.rsplit_once('/') {
        Some(("", name)) => (".", name),
        Some((parent, name)) if !name.is_empty() => (parent, name),
        _ => (".", dest.trim_start_matches('/')),
    };
    if name.is_empty() || name == "." || name == ".." {
        return Err(PathError::Message(format!(
            "invalid symlink destination `{destination}`"
        )));
    }

    let parent_rel = parent.trim_start_matches('/');
    let parent_path = if parent_rel.is_empty() {
        "."
    } else {
        parent_rel
    };
    let parent_fd = safe_create_and_open_ref_at(
        root_fd.as_fd(),
        rootfs,
        parent_path,
        true,
        Mode::from_bits_truncate(0o755),
    )?;

    match symlinkat(link_target, &parent_fd, name) {
        Ok(()) => Ok(()),
        Err(e) if e == Errno::EXIST => {
            let existing = safe_readlinkat(&parent_fd, name)?;
            if existing == link_target {
                Ok(())
            } else {
                Err(PathError::Message(format!(
                    "symlink `{destination}` already exists with a different content"
                )))
            }
        }
        Err(e) => Err(PathError::Message(format!(
            "symlinkat `{link_target}`: {e}"
        ))),
    }
}

/// Convenience: [`safe_create_symlink`] under an absolute rootfs path.
pub fn safe_create_symlink_under(
    root: &Path,
    link_target: &str,
    destination: &str,
) -> Result<(), PathError> {
    let root_fd = fs::open(
        root,
        path_open_flags() | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        PathError::Message(format!(
            "open `{}`: {}",
            root.display(),
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    let root_s = root.to_string_lossy();
    safe_create_symlink(&root_fd, root_s.as_ref(), link_target, destination)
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
        assert_eq!(consume_slashes(""), "");
        assert_eq!(consume_slashes("/"), "");
        assert_eq!(consume_slashes("///"), "");
        assert_eq!(consume_slashes("/dev///"), "dev///");
        assert_eq!(consume_slashes("foo/bar"), "foo/bar");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn safe_openat_root_and_null_rootfs() {
        let root_fd = fs::open("/", path_open_flags() | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let fd = safe_openat(
            &root_fd,
            Some("/"),
            "proc/self/status",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        drop(fd);
        let fd = safe_openat(
            &root_fd,
            None,
            "proc/self/status",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        drop(fd);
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

    #[test]
    fn safe_create_through_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = std::env::temp_dir().join(format!("crun-safe-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let mode = Mode::from_bits_truncate(0o755);
        std::fs::create_dir(tmp.join("etc")).unwrap();
        symlink("/abs/x", tmp.join("jump")).unwrap();
        symlink("/jump/y/file", tmp.join("etc/abs")).unwrap();
        symlink("sub/file", tmp.join("etc/rel")).unwrap();
        symlink("../up/dir", tmp.join("etc/up")).unwrap();

        let _ = safe_create_and_open_ref_under(&tmp, "/etc/abs", false, mode).unwrap();
        assert!(tmp.join("abs/x/y/file").is_file() || tmp.join("abs/x/y/file").exists());
        let _ = safe_create_and_open_ref_under(&tmp, "/etc/rel", false, mode).unwrap();
        assert!(tmp.join("etc/sub/file").exists());
        let _ = safe_create_and_open_ref_under(&tmp, "/etc/up", true, mode).unwrap();
        assert!(tmp.join("up/dir").is_dir());

        // cwd path does not create through dangling symlinks.
        symlink("/cwd/dir", tmp.join("etc/cwd")).unwrap();
        assert!(safe_ensure_directory_under(&tmp, "/etc/cwd", mode).is_err());
        assert!(!tmp.join("cwd").exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn safe_create_symlink_idempotent_and_conflict() {
        use std::os::unix::fs::symlink;

        let tmp = std::env::temp_dir().join(format!("crun-safe-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        safe_create_symlink_under(&tmp, "/etc/hosts", "/link").unwrap();
        assert_eq!(
            std::fs::read_link(tmp.join("link")).unwrap(),
            PathBuf::from("/etc/hosts")
        );
        // Same content → ok.
        safe_create_symlink_under(&tmp, "/etc/hosts", "/link").unwrap();
        // Nested parent creation.
        safe_create_symlink_under(&tmp, "../x", "/a/b/c").unwrap();
        assert!(tmp.join("a/b").is_dir());
        assert_eq!(
            std::fs::read_link(tmp.join("a/b/c")).unwrap(),
            PathBuf::from("../x")
        );
        // Different content → error.
        symlink("/other", tmp.join("diff")).unwrap();
        let err = safe_create_symlink_under(&tmp, "/etc/hosts", "/diff").unwrap_err();
        assert!(
            err.to_string().contains("different content"),
            "unexpected: {err}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn safe_create_symlink_not_followed_from_host() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("crun-safe-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let outside = base.join("outside");
        let root = base.join("root");
        std::fs::write(&outside, b"x").unwrap();
        std::fs::create_dir(&root).unwrap();

        // First component of absolute outside path as a file inside root.
        let first = outside
            .strip_prefix("/")
            .unwrap_or(outside.as_path())
            .components()
            .next()
            .unwrap()
            .as_os_str();
        std::fs::write(root.join(first), b"block").unwrap();
        symlink(&outside, root.join("target")).unwrap();

        let mode = Mode::from_bits_truncate(0o755);
        assert!(safe_create_and_open_ref_under(&root, "/target", false, mode).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn safe_ensure_does_not_block_on_fifo() {
        use libcrun_sys::rustix::fs::{CWD, FileType, mknodat};
        use libcrun_sys::rustix::io::Errno;

        let tmp = std::env::temp_dir().join(format!("crun-safe-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let mode = Mode::from_bits_truncate(0o755);
        mknodat(
            CWD,
            tmp.join("fifo").as_os_str(),
            FileType::Fifo,
            Mode::from_bits_truncate(0o700),
            0,
        )
        .unwrap();

        let err = safe_create_and_open_ref_under(&tmp, "/fifo/file", false, mode).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(Errno::NOTDIR.raw_os_error()));
        let err = safe_ensure_directory_under(&tmp, "/fifo/dir", mode).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(Errno::NOTDIR.raw_os_error()));
        // FIFO in place of the file is accepted (O_PATH|NOFOLLOW).
        safe_ensure_file_under(&tmp, "/fifo", mode).unwrap();

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
