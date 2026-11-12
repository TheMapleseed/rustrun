//! OCI `linux.maskedPaths` / `linux.readonlyPaths`.

use std::path::Path;

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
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
    let rel = crun_utils::consume_slashes(rel);
    rootfs.join(rel)
}

/// C `maskdir_fd` state — reuse one empty RO tmpfs across masked dirs.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct MaskDirState {
    maskdir_fd: Option<OwnedFd>,
    move_failed: bool,
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Default)]
pub struct MaskDirState {
    _private: (),
}

/// C `is_empty_ro_tmpfs` — safe to show in place of any directory.
#[cfg(target_os = "linux")]
fn is_empty_ro_tmpfs(fd: impl std::os::fd::AsFd) -> bool {
    use libcrun_sys::rustix::fs::fstatfs;
    let Ok(sfs) = fstatfs(fd) else {
        return false;
    };
    // TMPFS_MAGIC 0x01021994; ST_RDONLY is 1 (same bit as MS_RDONLY).
    sfs.f_type == 0x0102_1994 && (sfs.f_flags as u64) & 1 != 0 && sfs.f_files == 1
}

/// Mask a path inside the container rootfs (tmpfs for dirs, bind `/dev/null` for files).
#[cfg(target_os = "linux")]
pub fn mask_path(rootfs: &Path, rel_path: &str) -> Result<(), PathsError> {
    let mut state = MaskDirState::default();
    mask_path_with_state(rootfs, rel_path, &mut state)
}

/// Like [`mask_path`], reusing a shared empty RO tmpfs when possible (C `mount_masked_dir`).
#[cfg(target_os = "linux")]
pub fn mask_path_with_state(
    rootfs: &Path,
    rel_path: &str,
    state: &mut MaskDirState,
) -> Result<(), PathsError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, fstat, open};
    use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};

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
    if !meta.is_dir() {
        // C open_tree(/dev/null)+move_mount inherits nosuid from the source mount.
        let opts = ParsedMountOptions {
            flags: ms::BIND | ms::RDONLY | ms::PRIVATE | ms::NOSUID,
            ..ParsedMountOptions::default()
        };
        mount_bind("/dev/null", &dest, &opts)?;
        return Ok(());
    }

    let pathfd = open(
        dest.as_ref(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| PathsError::Message(format!("open `{dest}`: {e}")))?;

    // C: move the shared empty mount onto this directory when available.
    if let Some(mask_fd) = state.maskdir_fd.take() {
        let before = fstat(mask_fd.as_fd())
            .map_err(|e| PathsError::Message(format!("fstat masked dir `{rel_path}`: {e}")))?;
        if move_mount(
            mask_fd.as_fd(),
            "",
            pathfd.as_fd(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .is_ok()
        {
            let rel = crun_utils::consume_slashes(rel_path);
            match crate::mount::get_bind_mount(
                None,
                &join_rootfs(rootfs, rel).to_string_lossy(),
                true,
                true,
                false,
                ms::PRIVATE,
            ) {
                Ok(newfd) => {
                    let after = fstat(newfd.as_fd()).map_err(|e| {
                        PathsError::Message(format!("fstat masked dir `{rel_path}`: {e}"))
                    })?;
                    if before.st_dev != after.st_dev || before.st_ino != after.st_ino {
                        return Err(PathsError::Message(format!(
                            "race condition detected remounting masked path `/{rel}`"
                        )));
                    }
                    state.maskdir_fd = Some(newfd);
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            }
        }
        // Move failed — drop the fd and fall through to tmpfs.
        state.move_failed = true;
        drop(mask_fd);
    }

    // C tmpfs fallback: nr_blocks=1,nr_inodes=1, then cache if empty RO.
    let opts = ParsedMountOptions {
        flags: ms::RDONLY,
        data: vec!["nr_blocks=1".into(), "nr_inodes=1".into()],
        ..ParsedMountOptions::default()
    };
    mount_fs("tmpfs", &dest, "tmpfs", &opts)?;

    if !state.move_failed
        && let Ok(fd) =
            crate::mount::get_bind_mount(None, dest.as_ref(), true, true, false, ms::PRIVATE)
    {
        if is_empty_ro_tmpfs(&fd) {
            state.maskdir_fd = Some(fd);
        } else {
            state.move_failed = true;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn mask_path(_rootfs: &Path, _rel_path: &str) -> Result<(), PathsError> {
    Err(PathsError::Message("maskedPaths requires Linux".into()))
}

#[cfg(not(target_os = "linux"))]
pub fn mask_path_with_state(
    rootfs: &Path,
    rel_path: &str,
    _state: &mut MaskDirState,
) -> Result<(), PathsError> {
    mask_path(rootfs, rel_path)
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
        let mut mask_state = MaskDirState::default();
        for (i, p) in paths.iter().enumerate() {
            // C `is_duplicate_path` / `same_path` — skip slash/`.` equivalents.
            if crun_utils::is_duplicate_path(paths, i) {
                continue;
            }
            mask_path_with_state(rootfs, p, &mut mask_state)?;
        }
    }
    if let Some(paths) = readonly {
        for p in paths {
            readonly_path(rootfs, p)?;
        }
    }
    Ok(())
}
