//! Safe mount helpers (Linux). Non-Linux stubs return errors.

use std::cell::RefCell;
use std::os::fd::OwnedFd;

use crate::mount_flags::{ParsedMountOptions, ms};
use crate::remount::RemountQueue;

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
    MountFlags::from_bits_truncate(bits as u32)
}

#[cfg(target_os = "linux")]
fn to_propagation_flags(bits: u64) -> libcrun_sys::rustix::mount::MountPropagationFlags {
    use libcrun_sys::rustix::mount::MountPropagationFlags;
    MountPropagationFlags::from_bits_truncate(bits as u32)
}

/// Remount an existing mount in place (no new bind).
#[cfg(target_os = "linux")]
pub fn mount_remount(target: &str, options: &ParsedMountOptions) -> Result<(), MountError> {
    use libcrun_sys::rustix::mount;

    let remount_bits = (options.flags | ms::BIND | ms::REMOUNT) & !ms::REC;
    let flags = to_mount_flags(remount_bits);
    mount::mount_remount(target, flags, "")
        .map_err(|e| MountError::Message(format!("remount `{target}`: {e}")))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn mount_remount(_target: &str, _options: &ParsedMountOptions) -> Result<(), MountError> {
    Err(MountError::Message("remount requires Linux".into()))
}

/// Bind-mount `source` onto `target` (optionally recursive / read-only).
///
/// When `options` already includes `MS_REMOUNT`, only remount in place — never
/// create a stacked bind (that would leave a second mount for delete to miss).
#[cfg(target_os = "linux")]
pub fn mount_bind(
    source: &str,
    target: &str,
    options: &ParsedMountOptions,
) -> Result<(), MountError> {
    mount_bind_with_remounts(source, target, options, None)
}

/// Like [`mount_bind`], optionally deferring RDONLY remounts (C `schedule_or_do_remount`).
#[cfg(target_os = "linux")]
pub fn mount_bind_with_remounts(
    source: &str,
    target: &str,
    options: &ParsedMountOptions,
    remounts: Option<&RefCell<RemountQueue>>,
) -> Result<(), MountError> {
    use libcrun_sys::rustix::mount;

    if options.flags & ms::REMOUNT != 0 {
        let remount_bits = (options.flags | ms::BIND | ms::REMOUNT) & !ms::REC;
        return finish_remount(target, remount_bits, remounts);
    }

    let recursive = options.flags & ms::REC != 0;
    if recursive {
        mount::mount_bind_recursive(source, target).map_err(|e| {
            MountError::Message(format!("mount rbind `{source}` → `{target}`: {e}"))
        })?;
    } else {
        mount::mount_bind(source, target)
            .map_err(|e| MountError::Message(format!("mount bind `{source}` → `{target}`: {e}")))?;
    }

    // C: remount when any non-bind/propagation flag option was requested
    // (including clears like `dev`/`suid`/`exec`); otherwise keep source flags.
    let remount_bits = (options.flags | ms::BIND | ms::REMOUNT) & !ms::REC;
    let need_remount = options.has_flag_options || options.flags & !(ms::BIND | ms::REC) != 0;
    if need_remount {
        finish_remount(target, remount_bits, remounts)?;
    }

    if options.propagation != 0 {
        let prop = to_propagation_flags(options.propagation);
        mount::mount_change(target, prop)
            .map_err(|e| MountError::Message(format!("mount propagation `{target}`: {e}")))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn finish_remount(
    target: &str,
    remount_bits: u64,
    remounts: Option<&RefCell<RemountQueue>>,
) -> Result<(), MountError> {
    if remount_bits & ms::RDONLY != 0
        && let Some(q) = remounts
    {
        return q.borrow_mut().schedule_or_do(target, remount_bits, true);
    }
    let flags = to_mount_flags(remount_bits);
    libcrun_sys::rustix::mount::mount_remount(target, flags, "")
        .map_err(|e| MountError::Message(format!("remount `{target}`: {e}")))
}

#[cfg(not(target_os = "linux"))]
pub fn mount_bind(
    _source: &str,
    _target: &str,
    _options: &ParsedMountOptions,
) -> Result<(), MountError> {
    Err(MountError::Message("mount requires Linux".into()))
}

#[cfg(not(target_os = "linux"))]
pub fn mount_bind_with_remounts(
    source: &str,
    target: &str,
    options: &ParsedMountOptions,
    _remounts: Option<&RefCell<RemountQueue>>,
) -> Result<(), MountError> {
    mount_bind(source, target, options)
}

/// Apply mount propagation on `target` (C `do_mount` with only propagation flags).
#[cfg(target_os = "linux")]
pub fn mount_set_propagation(target: &str, propagation: u64) -> Result<(), MountError> {
    use libcrun_sys::rustix::mount;
    let prop = to_propagation_flags(propagation);
    mount::mount_change(target, prop)
        .map_err(|e| MountError::Message(format!("mount propagation `{target}`: {e}")))?;
    Ok(())
}

/// C `apply_propagation_flags` — prefer `mount_setattr` on the mountpoint fd,
/// then fall back to path-based `mount(2)` change.
#[cfg(target_os = "linux")]
pub fn apply_propagation_flags(
    target: &str,
    target_fd: Option<std::os::fd::BorrowedFd<'_>>,
    mountflags: u64,
) -> Result<(), MountError> {
    use std::os::fd::AsFd;

    use libcrun_sys::{MountAttr, mount_setattr};

    if mountflags == 0 {
        return Ok(());
    }
    let recursive = mountflags & ms::REC != 0;
    // C `ALL_PROPAGATIONS` — `MS_REC` is conveyed via `AT_RECURSIVE`, not
    // `attr.propagation` (which rejects it with EINVAL).
    let prop_bits = mountflags & (ms::SHARED | ms::SLAVE | ms::PRIVATE | ms::UNBINDABLE);
    if let Some(fd) = target_fd {
        let mut attr = MountAttr::default();
        attr.propagation = prop_bits;
        if mount_setattr(fd.as_fd(), recursive, &attr).is_ok() {
            return Ok(());
        }
    }
    mount_set_propagation(target, mountflags)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_propagation_flags(
    _target: &str,
    _target_fd: Option<std::os::fd::BorrowedFd<'_>>,
    _mountflags: u64,
) -> Result<(), MountError> {
    Err(MountError::Message(
        "apply_propagation_flags requires Linux".into(),
    ))
}

/// C `make_parent_mount_private`: walk parents of `rootfs` until a mount can be
/// made private (needed before binding a rootfs under a shared parent).
#[cfg(target_os = "linux")]
pub fn make_parent_mount_private(rootfs: &std::path::Path) -> Result<(), MountError> {
    use std::path::PathBuf;

    let mut cur: PathBuf = rootfs
        .canonicalize()
        .unwrap_or_else(|_| rootfs.to_path_buf());
    for _ in 0..64 {
        if mount_set_propagation(cur.to_string_lossy().as_ref(), ms::PRIVATE).is_ok() {
            return Ok(());
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p.to_path_buf(),
            _ => break,
        }
    }
    // Best-effort: not being able to private a parent is often fine when the
    // rootfs itself is not a shared mount.
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn make_parent_mount_private(_rootfs: &std::path::Path) -> Result<(), MountError> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn mount_set_propagation(_target: &str, _propagation: u64) -> Result<(), MountError> {
    Err(MountError::Message("mount requires Linux".into()))
}

/// Mount id for `path` from `/proc/self/mountinfo` (C `get_mount_id`), or 0.
#[cfg(target_os = "linux")]
pub fn mount_id_of(path: &std::path::Path) -> u64 {
    let Ok(canon) = std::fs::canonicalize(path) else {
        return 0;
    };
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return 0;
    };
    let target = canon.to_string_lossy();
    let mut best_id = 0_u64;
    let mut best_len = 0_usize;
    for line in info.lines() {
        // mountinfo: id parent ... mountpoint ...
        let mut parts = line.split_whitespace();
        let Some(id_s) = parts.next() else { continue };
        let Ok(id) = id_s.parse::<u64>() else {
            continue;
        };
        // skip parent major:minor root
        let _ = parts.next();
        let _ = parts.next();
        let _ = parts.next();
        let Some(mp) = parts.next() else { continue };
        if (target == mp || target.starts_with(&(mp.to_string() + "/"))) && mp.len() >= best_len {
            best_len = mp.len();
            best_id = id;
        }
        if target == mp {
            return id;
        }
    }
    best_id
}

#[cfg(not(target_os = "linux"))]
pub fn mount_id_of(_path: &std::path::Path) -> u64 {
    0
}

/// C `unmount_host_mntns_rootfs`: detach the rootfs bind when still ours.
///
/// `umount2(MNT_DETACH)` peels only the topmost mount. If a remount was
/// mistakenly applied as a stacked bind, loop while the recorded id is still
/// visible so the original bind is also removed.
#[cfg(target_os = "linux")]
pub fn unmount_host_mntns_rootfs(rootfs: &std::path::Path, mount_id: u64) {
    use libcrun_sys::rustix::mount::{UnmountFlags, unmount};

    if mount_id == 0 {
        return;
    }
    let Ok(canon) = std::fs::canonicalize(rootfs) else {
        return;
    };
    for _ in 0..32 {
        // `mount_id_of` returns the first exact mountinfo match (often the
        // bottom of a stack). Keep detaching while that id is still ours —
        // each DETACH removes the topmost mount covering the path.
        if mount_id_of(&canon) != mount_id {
            return;
        }
        if unmount(canon.as_path(), UnmountFlags::DETACH).is_err() {
            return;
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn unmount_host_mntns_rootfs(_rootfs: &std::path::Path, _mount_id: u64) {}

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
    // Propagation for mount_setattr excludes MS_REC (see apply_propagation_flags).
    attr.propagation = propagation & (ms::SHARED | ms::SLAVE | ms::PRIVATE | ms::UNBINDABLE);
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

/// C `get_old_root_fd` — `O_PATH` fd for `/` in the current mount namespace.
///
/// Used when absolute host paths need to be opened relative to the
/// pre-chroot/pivot root (sysfs userns fallback, bind retries).
#[cfg(target_os = "linux")]
pub fn get_old_root_fd() -> Result<OwnedFd, MountError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};

    open("/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| MountError::Message(format!("open `/`: {e}")))
}

#[cfg(not(target_os = "linux"))]
pub fn get_old_root_fd() -> Result<OwnedFd, MountError> {
    Err(MountError::Message("get_old_root_fd requires Linux".into()))
}

/// C `get_path_in_rootfs` — relative path under `rootfs`, or `None` when the
/// source is outside the container root (including when rootfs is `/`).
///
/// String-prefix match only (no canonicalization). Prefer
/// [`path_relative_to_rootfs`] when the rootfs path may be relative while
/// `path` is absolute (or the reverse).
pub fn get_path_in_rootfs<'a>(rootfs: &std::path::Path, path: &'a str) -> Option<&'a str> {
    if path.is_empty() {
        return None;
    }
    let root = rootfs.to_string_lossy();
    let root = root.trim_end_matches('/');
    // With `/` as rootfs every path is "in" it; C does nothing special.
    if root.is_empty() {
        return None;
    }
    if path == root {
        return Some(".");
    }
    let rest = path.strip_prefix(root)?;
    if rest.is_empty() {
        return Some(".");
    }
    if !rest.starts_with('/') {
        return None;
    }
    let rel = rest.trim_start_matches('/');
    Some(if rel.is_empty() { "." } else { rel })
}

/// Like [`get_path_in_rootfs`], but canonicalizes both sides when the string
/// forms differ (C uses `realpath` on the rootfs before comparing).
pub fn path_relative_to_rootfs(rootfs: &std::path::Path, path: &str) -> Option<String> {
    if let Some(rel) = get_path_in_rootfs(rootfs, path) {
        return Some(rel.to_string());
    }
    if path.is_empty() {
        return None;
    }
    let root = rootfs
        .canonicalize()
        .unwrap_or_else(|_| rootfs.to_path_buf());
    let root_s = root.to_string_lossy();
    let root_s = root_s.trim_end_matches('/');
    if root_s.is_empty() {
        return None;
    }
    let path_buf = std::path::Path::new(path);
    let path_c = path_buf
        .canonicalize()
        .unwrap_or_else(|_| path_buf.to_path_buf());
    let path_s = path_c.to_string_lossy();
    if path_s.as_ref() == root_s {
        return Some(".".into());
    }
    let rest = path_s.strip_prefix(root_s)?;
    if rest.is_empty() {
        return Some(".".into());
    }
    if !rest.starts_with('/') {
        return None;
    }
    let rel = rest.trim_start_matches('/');
    Some(if rel.is_empty() {
        ".".into()
    } else {
        rel.to_string()
    })
}

/// True when `path` is under `rootfs` (C `get_path_in_rootfs` non-NULL).
pub fn path_under_rootfs(rootfs: &std::path::Path, path: &str) -> bool {
    path_relative_to_rootfs(rootfs, path).is_some()
}

/// C `prepare_and_send_mount_mounts` bind subset: `open_tree` host bind sources
/// (and idmapped clones) while still privileged / outside the container mntns.
///
/// Plain (non-idmap) host binds are prepared only when the container creates a
/// user namespace or the runtime is already in one — same gate as C. Otherwise
/// `open_tree` runs later in `do_mounts` so mountinfo IDs follow config order
/// (OCI `mounts.t`). Prepare always stamps `rootfs_propagation` / `MS_PRIVATE`;
/// the shared/slave/unbindable `propagation=0` peer-group rule (C #2122) applies
/// at apply time, not here.
#[cfg(target_os = "linux")]
pub fn prepare_userns_bind_mount_fds(
    rootfs: &std::path::Path,
    mounts: &[crun_oci_spec::Mount],
    rootfs_propagation: Option<&str>,
    container_uid_maps: Option<&[crun_oci_spec::IdMapping]>,
    container_gid_maps: Option<&[crun_oci_spec::IdMapping]>,
    container_pid: Option<i32>,
    container_has_userns: bool,
) -> Vec<Option<OwnedFd>> {
    use crate::idmap::{IdmapMountMaps, find_idmap_option, prepare_idmapped_mount_fd};
    use crate::mount_flags::{ExtraMountFlags, is_bind_mount, ms, parse_mount_options};

    let mut prop = ms::PRIVATE;
    if let Some(s) = rootfs_propagation {
        let o = parse_mount_options(&[s.to_string()]);
        let bits = o.propagation & !(ms::REC);
        if bits != 0 {
            prop = bits;
        }
    }

    // C: `has_userns = NEWUSER || check_running_in_user_namespace()`.
    let has_userns = container_has_userns
        || crate::userns::check_running_in_user_namespace().unwrap_or(false);

    let mut out = Vec::with_capacity(mounts.len());
    for m in mounts {
        let (is_bind, recursive, nofollow) = is_bind_mount(m.options.as_deref());
        let opts = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
        let bind = is_bind || opts.flags & ms::BIND != 0 || m.r#type.as_deref() == Some("bind");
        let copy_symlink = opts.extra.contains(ExtraMountFlags::COPY_SYMLINK);
        let source_raw = m.source.as_deref().unwrap_or("");
        // Relative sources are resolved against the process cwd (bundle).
        let source_owned = if !source_raw.is_empty() && !source_raw.starts_with('/') {
            std::fs::canonicalize(source_raw)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };
        let source = source_owned.as_deref().unwrap_or(source_raw);
        let idmap = find_idmap_option(m.options.as_deref());
        let has_mount_maps = m.uid_mappings.as_ref().is_some_and(|v| !v.is_empty())
            || m.gid_mappings.as_ref().is_some_and(|v| !v.is_empty());
        let want_idmap = idmap.is_some() || has_mount_maps;

        let fd =
            if bind && !copy_symlink && !source.is_empty() && !path_under_rootfs(rootfs, source) {
                let recursive = recursive || opts.flags & ms::REC != 0;
                if want_idmap {
                    // C `maybe_get_idmapped_mount` in the parent.
                    let maps = IdmapMountMaps {
                        mount_uid: m.uid_mappings.as_deref(),
                        mount_gid: m.gid_mappings.as_deref(),
                        container_uid: container_uid_maps,
                        container_gid: container_gid_maps,
                        option_rest: idmap.as_ref().and_then(|id| id.rest.as_deref()),
                    };
                    // setattr recursion follows ridmap; open_tree recursion follows rbind.
                    let setattr_rec = idmap.as_ref().map(|id| id.recursive).unwrap_or(false);
                    prepare_idmapped_mount_fd(
                        source,
                        recursive,
                        setattr_rec,
                        nofollow,
                        &maps,
                        container_pid,
                    )
                    .ok()
                } else if has_userns {
                    // C prepare path: always PRIVATE / rootfs_propagation.
                    get_bind_mount(None, source, recursive, false, nofollow, prop).ok()
                } else {
                    // No userns: open later in apply_mount (config-order mount IDs).
                    None
                }
            } else {
                None
            };
        out.push(fd);
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn prepare_userns_bind_mount_fds(
    _rootfs: &std::path::Path,
    mounts: &[crun_oci_spec::Mount],
    _rootfs_propagation: Option<&str>,
    _container_uid_maps: Option<&[crun_oci_spec::IdMapping]>,
    _container_gid_maps: Option<&[crun_oci_spec::IdMapping]>,
    _container_pid: Option<i32>,
    _container_has_userns: bool,
) -> Vec<Option<OwnedFd>> {
    mounts.iter().map(|_| None).collect()
}

/// Remount `path` read-only, inheriting lockable flags from `statfs` (C readonly root).
#[cfg(target_os = "linux")]
pub fn remount_path_readonly(path: &str) -> Result<(), MountError> {
    use libcrun_sys::rustix::fs::statfs;

    let mut flags = ms::BIND | ms::REMOUNT | ms::RDONLY;
    if let Ok(sfs) = statfs(path) {
        flags |= crate::mount_flags::mount_flags_from_statfs(sfs.f_flags as u64);
        flags |= ms::RDONLY;
    }
    let opts = ParsedMountOptions {
        flags,
        has_flag_options: true,
        ..Default::default()
    };
    mount_bind(path, path, &opts)
}

#[cfg(not(target_os = "linux"))]
pub fn remount_path_readonly(_path: &str) -> Result<(), MountError> {
    Err(MountError::Message(
        "remount_path_readonly requires Linux".into(),
    ))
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

    // C `crun_safe_create_and_open_ref_at` (follow dangling symlinks for mounts).
    let mode = libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o755);
    let src_is_file = Path::new(source).is_file();
    if !dest.is_empty() {
        let _ = crun_utils::safe_create_and_open_ref_under(rootfs, dest, !src_is_file, mode)
            .map_err(|e| MountError::Message(e.to_string()))?;
    }

    let mut parsed = parse_mount_options(options);
    if parsed.flags & ms::BIND == 0 {
        parsed.flags |= ms::BIND;
    }
    mount_bind(source, &target.to_string_lossy(), &parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn get_path_in_rootfs_cases() {
        let root = Path::new("/var/lib/containers/storage/overlay/abc/merged");
        assert_eq!(
            get_path_in_rootfs(root, "/var/lib/containers/storage/overlay/abc/merged/etc"),
            Some("etc")
        );
        assert_eq!(
            get_path_in_rootfs(root, "/var/lib/containers/storage/overlay/abc/merged"),
            Some(".")
        );
        assert_eq!(get_path_in_rootfs(root, "/etc/passwd"), None);
        assert_eq!(get_path_in_rootfs(Path::new("/"), "/etc"), None);
        assert!(path_under_rootfs(
            root,
            "/var/lib/containers/storage/overlay/abc/merged/usr"
        ));
        assert!(!path_under_rootfs(root, "/usr"));
    }
}
