//! Safe mount helpers (Linux). Non-Linux stubs return errors.

use std::os::fd::OwnedFd;

use crate::mount_flags::{ParsedMountOptions, ms};

#[derive(Debug)]
pub enum MountError {
    Message(String),
}

impl std::fmt::Display for MountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MountError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for MountError {}

#[cfg(target_os = "linux")]
fn to_mount_flags(bits: u64) -> libcrun_sys::rustix::mount::MountFlags {
    use libcrun_sys::rustix::mount::MountFlags;
    MountFlags::from_bits_truncate(bits)
}

/// Bind-mount `source` onto `target` (optionally recursive / read-only).
#[cfg(target_os = "linux")]
pub fn mount_bind(
    source: &str,
    target: &str,
    options: &ParsedMountOptions,
) -> Result<(), MountError> {
    use libcrun_sys::rustix::mount;

    let recursive = options.flags & ms::REC != 0;
    if recursive {
        mount::mount_bind_recursive(source, target).map_err(|e| {
            MountError::Message(format!("mount rbind `{source}` → `{target}`: {e}"))
        })?;
    } else {
        mount::mount_bind(source, target)
            .map_err(|e| MountError::Message(format!("mount bind `{source}` → `{target}`: {e}")))?;
    }

    let remount_bits = (options.flags | ms::BIND | ms::REMOUNT) & !ms::REC;
    if options.flags & !(ms::BIND | ms::REC) != 0 || options.flags & ms::RDONLY != 0 {
        let flags = to_mount_flags(remount_bits);
        mount::mount_remount(target, flags, "")
            .map_err(|e| MountError::Message(format!("remount `{target}`: {e}")))?;
    }

    if options.propagation != 0 {
        let prop = libcrun_sys::rustix::mount::MountPropagationFlags::from_bits_truncate(
            options.propagation,
        );
        mount::mount_change(target, prop)
            .map_err(|e| MountError::Message(format!("mount propagation `{target}`: {e}")))?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn mount_bind(
    _source: &str,
    _target: &str,
    _options: &ParsedMountOptions,
) -> Result<(), MountError> {
    Err(MountError::Message("mount requires Linux".into()))
}

/// Mount a filesystem (`tmpfs`, `proc`, …).
#[cfg(target_os = "linux")]
pub fn mount_fs(
    source: &str,
    target: &str,
    fstype: &str,
    options: &ParsedMountOptions,
) -> Result<(), MountError> {
    use std::ffi::CString;

    use libcrun_sys::rustix::mount;

    let data = options.data.join(",");
    let data_c = if data.is_empty() {
        None
    } else {
        Some(
            CString::new(data)
                .map_err(|_| MountError::Message("mount data contains NUL".into()))?,
        )
    };
    let flags = to_mount_flags(options.flags & !(ms::BIND | ms::REC));
    mount::mount(source, target, fstype, flags, data_c.as_deref())
        .map_err(|e| MountError::Message(format!("mount `{fstype}` on `{target}`: {e}")))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn mount_fs(
    _source: &str,
    _target: &str,
    _fstype: &str,
    _options: &ParsedMountOptions,
) -> Result<(), MountError> {
    Err(MountError::Message("mount requires Linux".into()))
}

/// Clone `source` into an `open_tree` mount fd (C `get_bind_mount`).
///
/// `dirfd` of `None` means `AT_FDCWD`. Propagation uses `MS_*` bits (PRIVATE,
/// SHARED, …). Readonly sets `MOUNT_ATTR_RDONLY`.
#[cfg(target_os = "linux")]
pub fn get_bind_mount(
    dirfd: Option<std::os::fd::BorrowedFd<'_>>,
    source: &str,
    recursive: bool,
    rdonly: bool,
    nofollow: bool,
    propagation: u64,
) -> Result<OwnedFd, MountError> {
    use std::os::fd::AsFd;

    use libcrun_sys::{
        AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_RECURSIVE, AT_SYMLINK_NOFOLLOW, MOUNT_ATTR_RDONLY,
        MountAttr, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, mount_setattr, open_tree,
    };

    let mut flags = OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_NO_AUTOMOUNT;
    if recursive {
        flags |= AT_RECURSIVE;
    }
    if nofollow {
        flags |= AT_SYMLINK_NOFOLLOW;
    }
    if source.is_empty() {
        flags |= AT_EMPTY_PATH;
    }

    let fd = open_tree(dirfd, source, flags)
        .map_err(|e| MountError::Message(format!("open_tree `{source}`: {e}")))?;

    let mut attr = MountAttr::default();
    if rdonly {
        attr.attr_set = MOUNT_ATTR_RDONLY;
    }
    attr.propagation = propagation;
    mount_setattr(fd.as_fd(), recursive, &attr)
        .map_err(|e| MountError::Message(format!("mount_setattr `{source}`: {e}")))?;
    Ok(fd)
}

#[cfg(not(target_os = "linux"))]
pub fn get_bind_mount(
    _dirfd: Option<std::os::fd::BorrowedFd<'_>>,
    _source: &str,
    _recursive: bool,
    _rdonly: bool,
    _nofollow: bool,
    _propagation: u64,
) -> Result<OwnedFd, MountError> {
    Err(MountError::Message("get_bind_mount requires Linux".into()))
}

/// Bind-mount `source` onto `destination` under `rootfs` (C `libcrun_container_do_bind_mount`).
///
/// Used by handlers/plugins and by the create path for ad-hoc binds.
pub fn do_bind_mount(
    rootfs: &std::path::Path,
    source: &str,
    destination: &str,
    options: &[String],
) -> Result<(), MountError> {
    use crate::mount_flags::parse_mount_options;
    use crun_utils::{join_under, validate_relative_components};
    use std::path::Path;

    let dest = destination.trim_start_matches('/');
    let target = if dest.is_empty() {
        rootfs.to_path_buf()
    } else {
        let rel = Path::new(dest);
        validate_relative_components(rel).map_err(|e| MountError::Message(e.to_string()))?;
        join_under(rootfs, rel).map_err(|e| MountError::Message(e.to_string()))?
    };

    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| MountError::Message(format!("mkdir `{}`: {e}", parent.display())))?;
    }
    let src_is_file = Path::new(source).is_file();
    if !target.exists() {
        if src_is_file {
            let _ = std::fs::File::create(&target);
        } else {
            std::fs::create_dir_all(&target)
                .map_err(|e| MountError::Message(format!("mkdir `{}`: {e}", target.display())))?;
        }
    }

    let mut parsed = parse_mount_options(options);
    if parsed.flags & ms::BIND == 0 {
        parsed.flags |= ms::BIND;
    }
    mount_bind(source, &target.to_string_lossy(), &parsed)
}
