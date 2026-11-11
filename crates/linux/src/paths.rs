//! OCI `linux.maskedPaths` / `linux.readonlyPaths`.

use std::path::Path;

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(target_os = "linux")]
use crate::mount::{MountError, mount_bind, mount_fs};
#[cfg(target_os = "linux")]
use crate::mount_flags::{ParsedMountOptions, ms};

#[derive(Debug)]
pub enum PathsError {
    Message(String),
}

impl std::fmt::Display for PathsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathsError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for PathsError {}

#[cfg(target_os = "linux")]
impl From<MountError> for PathsError {
    fn from(value: MountError) -> Self {
        PathsError::Message(value.to_string())
    }
}

#[cfg(target_os = "linux")]
fn join_rootfs(rootfs: &Path, rel: &str) -> PathBuf {
    let rel = rel.trim_start_matches('/');
    rootfs.join(rel)
}

/// Mask a path inside the container rootfs (tmpfs for dirs, bind `/dev/null` for files).
#[cfg(target_os = "linux")]
pub fn mask_path(rootfs: &Path, rel_path: &str) -> Result<(), PathsError> {
    if rel_path.is_empty() {
        return Err(PathsError::Message(
            "invalid null path in `maskedPaths`".into(),
        ));
    }
    let target = join_rootfs(rootfs, rel_path);
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(e) => {
            return Err(PathsError::Message(format!(
                "stat `{}`: {e}",
                target.display()
            )));
        }
    };
    let dest = target.to_string_lossy();
    if meta.is_dir() {
        // C `mount_masked_dir` tmpfs fallback: nr_blocks=1,nr_inodes=1.
        let opts = ParsedMountOptions {
            flags: ms::RDONLY,
            data: vec!["nr_blocks=1".into(), "nr_inodes=1".into()],
            ..ParsedMountOptions::default()
        };
        mount_fs("tmpfs", &dest, "tmpfs", &opts)?;
    } else {
        let opts = ParsedMountOptions {
            flags: ms::BIND | ms::RDONLY | ms::PRIVATE,
            ..ParsedMountOptions::default()
        };
        mount_bind("/dev/null", &dest, &opts)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn mask_path(_rootfs: &Path, _rel_path: &str) -> Result<(), PathsError> {
    Err(PathsError::Message("maskedPaths requires Linux".into()))
}

/// Remount a path read-only (bind + remount), inheriting parent MS_* flags
/// (C `do_masked_or_readonly_path` with `keep_flags`).
#[cfg(target_os = "linux")]
pub fn readonly_path(rootfs: &Path, rel_path: &str) -> Result<(), PathsError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, StatVfsMountFlags, open, statvfs};
    use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};

    if rel_path.is_empty() {
        return Err(PathsError::Message(
            "invalid null path in `readonlyPaths`".into(),
        ));
    }
    let target = join_rootfs(rootfs, rel_path);
    if !target.exists() {
        return Ok(());
    }
    let dest = target.to_string_lossy();

    // Inherit nosuid/nodev/noexec/… from the current mount (fstatfs).
    let mut inherit = 0u64;
    if let Ok(st) = statvfs(target.as_path()) {
        let f = st.f_flag;
        if f.contains(StatVfsMountFlags::RDONLY) {
            inherit |= ms::RDONLY;
        }
        if f.contains(StatVfsMountFlags::NOSUID) {
            inherit |= ms::NOSUID;
        }
        if f.contains(StatVfsMountFlags::NODEV) {
            inherit |= ms::NODEV;
        }
        if f.contains(StatVfsMountFlags::NOEXEC) {
            inherit |= ms::NOEXEC;
        }
        if f.contains(StatVfsMountFlags::NOATIME) {
            inherit |= ms::NOATIME;
        }
        if f.contains(StatVfsMountFlags::NODIRATIME) {
            inherit |= ms::NODIRATIME;
        }
        if f.contains(StatVfsMountFlags::RELATIME) {
            inherit |= ms::RELATIME;
        }
        if f.contains(StatVfsMountFlags::SYNCHRONOUS) {
            inherit |= ms::SYNCHRONOUS;
        }
        if f.contains(StatVfsMountFlags::MANDLOCK) {
            inherit |= ms::MANDLOCK;
        }
    }
    // Parent may report MS_REMOUNT; a new readonly bind must not inherit it.
    inherit &= !ms::REMOUNT;

    // C: open_tree(rdonly) + optional mount_setattr(inherit) + move_mount.
    let pathfd = open(dest.as_ref(), OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| PathsError::Message(format!("open `{dest}`: {e}")))?;
    if let Ok(tree) =
        crate::mount::get_bind_mount(None, dest.as_ref(), true, true, false, ms::PRIVATE)
    {
        let extra = inherit & !(ms::RDONLY | ms::BIND | ms::PRIVATE | ms::REC | ms::REMOUNT);
        if extra != 0 {
            use libcrun_sys::{MountAttr, mount_setattr};
            let attr = MountAttr::default();
            // Best-effort: RDONLY already set via open_tree; ignore setattr errors.
            let _ = mount_setattr(tree.as_fd(), true, &attr);
        }
        if move_mount(
            tree.as_fd(),
            "",
            pathfd.as_fd(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .is_ok()
        {
            return Ok(());
        }
    }

    // Classic fallback: bind then remount RO (never put propagation bits in remount).
    let bind = ParsedMountOptions {
        flags: ms::BIND | ms::REC,
        propagation: ms::PRIVATE,
        ..ParsedMountOptions::default()
    };
    mount_bind(&dest, &dest, &bind)?;
    let ro = ParsedMountOptions {
        flags: ms::BIND | ms::REMOUNT | ms::RDONLY | inherit,
        has_flag_options: true,
        ..ParsedMountOptions::default()
    };
    mount_bind(&dest, &dest, &ro)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn readonly_path(_rootfs: &Path, _rel_path: &str) -> Result<(), PathsError> {
    Err(PathsError::Message("readonlyPaths requires Linux".into()))
}

/// Apply all masked and readonly paths from the OCI linux section.
pub fn apply_masked_and_readonly_paths(
    rootfs: &Path,
    masked: Option<&[String]>,
    readonly: Option<&[String]>,
) -> Result<(), PathsError> {
    if let Some(paths) = masked {
        for (i, p) in paths.iter().enumerate() {
            // C `is_duplicate_path` / `same_path` — skip slash/`.` equivalents.
            if crun_utils::is_duplicate_path(paths, i) {
                continue;
            }
            mask_path(rootfs, p)?;
        }
    }
    if let Some(paths) = readonly {
        for p in paths {
            readonly_path(rootfs, p)?;
        }
    }
    Ok(())
}
