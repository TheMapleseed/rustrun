//! Resolve a path as if `chroot` were `/` (C `chroot_realpath`).

use std::io;
use std::path::{Component, Path, PathBuf};

const PATH_MAX: usize = 4096;

/// Resolve `path` under `chroot`, returning a host path prefixed by `chroot`.
///
/// Trivial cases (`chroot` empty/`"/"`) return `path` unchanged.
/// Missing components are not fatal: the resolved prefix plus the remainder
/// of `path` is returned (C ENOENT behavior).
pub fn chroot_realpath(chroot: &str, path: &str) -> io::Result<PathBuf> {
    if chroot.is_empty() || chroot == "/" {
        if path.len() >= PATH_MAX {
            return Err(io::Error::from_raw_os_error(36)); // ENAMETOOLONG
        }
        return Ok(PathBuf::from(path));
    }

    if chroot.len() + path.len() >= PATH_MAX.saturating_sub(3) {
        return Err(io::Error::from_raw_os_error(36));
    }

    let resolved = PathBuf::from(chroot);
    let comps: Vec<String> = Path::new(path)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            Component::ParentDir => Some("..".into()),
            Component::CurDir => Some(".".into()),
            _ => None,
        })
        .collect();
    chroot_realpath_components(chroot, &resolved, &comps, 0)
}

fn chroot_realpath_components(
    chroot: &str,
    base: &Path,
    components: &[String],
    mut readlinks: u32,
) -> io::Result<PathBuf> {
    let mut resolved = base.to_path_buf();
    let mut i = 0;
    while i < components.len() {
        let name = &components[i];
        i += 1;
        if name == "." {
            continue;
        }
        if name == ".." {
            // Ignore ".." at chroot root.
            if resolved.as_path() != Path::new(chroot) {
                let under = resolved.strip_prefix(chroot).ok();
                if under.is_none_or(|u| u.as_os_str().is_empty()) {
                    continue;
                }
                let _ = resolved.pop();
                if !resolved.starts_with(chroot) {
                    resolved = PathBuf::from(chroot);
                }
            }
            continue;
        }
        resolved.push(name);
        match std::fs::read_link(&resolved) {
            Ok(link) => {
                readlinks += 1;
                if readlinks > 32 {
                    return Err(io::Error::from_raw_os_error(40)); // ELOOP
                }
                let _ = resolved.pop();
                let mut rest: Vec<String> = if link.is_absolute() {
                    resolved = PathBuf::from(chroot);
                    link.components()
                        .filter_map(|c| match c {
                            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                            Component::ParentDir => Some("..".into()),
                            Component::CurDir => Some(".".into()),
                            _ => None,
                        })
                        .collect()
                } else {
                    link.components()
                        .filter_map(|c| match c {
                            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                            Component::ParentDir => Some("..".into()),
                            Component::CurDir => Some(".".into()),
                            _ => None,
                        })
                        .collect()
                };
                rest.extend_from_slice(&components[i..]);
                return chroot_realpath_components(chroot, &resolved, &rest, readlinks);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                for name in &components[i..] {
                    if name == ".." {
                        let _ = resolved.pop();
                    } else if name != "." {
                        resolved.push(name);
                    }
                }
                return Ok(resolved);
            }
            Err(e) if e.raw_os_error() == Some(22) => {
                // EINVAL — exists but not a symlink.
            }
            Err(e) => return Err(e),
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trivial_root_copies_path() {
        assert_eq!(
            chroot_realpath("/", "/path/to/file").unwrap(),
            PathBuf::from("/path/to/file")
        );
        assert_eq!(
            chroot_realpath("", "/path/to/file").unwrap(),
            PathBuf::from("/path/to/file")
        );
    }

    #[test]
    fn prefixes_chroot() {
        assert_eq!(
            chroot_realpath("/myroot", "/path/to/file").unwrap(),
            PathBuf::from("/myroot/path/to/file")
        );
    }

    #[test]
    fn parent_at_root_ignored() {
        assert_eq!(
            chroot_realpath("/myroot", "/../etc/passwd").unwrap(),
            PathBuf::from("/myroot/etc/passwd")
        );
    }
}
