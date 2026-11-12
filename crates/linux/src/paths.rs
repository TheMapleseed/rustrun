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

/// C `maskdir_*` private_data fields for masked-directory reuse.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct MaskDirState {
    maskdir_fd: Option<OwnedFd>,
    bind_failed: bool,
    move_failed: bool,
    warned: bool,
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Default)]
pub struct MaskDirState {
    _private: (),
}

#[cfg(target_os = "linux")]
impl MaskDirState {
    fn warn_tmpfs_fallback_once(&mut self, reason: &str) {
        if !self.warned {
            // C `libcrun_warning` — once per container.
            eprintln!("Falling back to tmpfs for masked dirs (reason: {reason})");
            self.warned = true;
        }
    }

    /// C `get_shared_empty_dir_cached` — open_tree the shared empty dir once.
    ///
    /// On failure sets `bind_failed` and returns the error message (caller may
    /// fall back to tmpfs). Success leaves `maskdir_fd` set.
    pub fn prewarm_shared_empty_dir(&mut self, empty_dir: &Path) -> Result<(), PathsError> {
        if self.maskdir_fd.is_some() || self.bind_failed {
            return Ok(());
        }
        let path = empty_dir.to_string_lossy();
        match crate::mount::get_bind_mount(None, path.as_ref(), true, true, false, ms::PRIVATE) {
            Ok(fd) => {
                self.maskdir_fd = Some(fd);
                Ok(())
            }
            Err(e) => {
                self.bind_failed = true;
                let msg = e.to_string();
                self.warn_tmpfs_fallback_once(&msg);
                Err(PathsError::Message(msg))
            }
        }
    }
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

/// C `is_dev_null` / `ensure_dev_null`.
#[cfg(target_os = "linux")]
fn ensure_dev_null(fd: impl std::os::fd::AsFd) -> Result<(), PathsError> {
    use libcrun_sys::rustix::fs::{FileType, fstat, major, minor};

    let st = fstat(fd).map_err(|e| PathsError::Message(format!("stat `/dev/null`: {e}")))?;
    let is_null = FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice
        && major(st.st_rdev) == 1
        && minor(st.st_rdev) == 3;
    if !is_null {
        return Err(PathsError::Message(
            "`/dev/null` is not the null device".into(),
        ));
    }
    Ok(())
}

/// Mask a path inside the container rootfs (tmpfs for dirs, bind `/dev/null` for files).
#[cfg(target_os = "linux")]
pub fn mask_path(rootfs: &Path, rel_path: &str) -> Result<(), PathsError> {
    let mut state = MaskDirState::default();
    mask_path_with_state(rootfs, rel_path, &mut state)
}

/// Like [`mask_path`], reusing a shared empty RO mount when possible (C `mount_masked_dir`).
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
        return mask_file_path(rootfs, rel_path, &dest);
    }

    let pathfd = open(
        dest.as_ref(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| PathsError::Message(format!("open `{dest}`: {e}")))?;

    // C `mount_masked_dir`: try shared empty dir move_mount, else tmpfs.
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
            let newfd = crate::mount::get_bind_mount(
                None,
                &join_rootfs(rootfs, rel).to_string_lossy(),
                true,
                true,
                false,
                ms::PRIVATE,
            )?;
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
        // Move failed — C sets maskdir_move_failed + bind_failed + warns.
        let errno = std::io::Error::last_os_error();
        state.move_failed = true;
        drop(mask_fd);
        state.bind_failed = true;
        state.warn_tmpfs_fallback_once(&format!(
            "move mount masked dir `{rel_path}`: {errno}"
        ));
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

/// C file-mask branch: O_PATH `/dev/null` + ensure_dev_null + open_tree/move_mount.
#[cfg(target_os = "linux")]
fn mask_file_path(_rootfs: &Path, _rel_path: &str, dest: &str) -> Result<(), PathsError> {
    use std::os::fd::{AsFd, AsRawFd};

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};

    let nullfd = open("/dev/null", OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| PathsError::Message(format!("open `/dev/null`: {e}")))?;
    ensure_dev_null(nullfd.as_fd())?;

    let pathfd = open(dest, OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::empty())
        .map_err(|e| PathsError::Message(format!("open `{dest}`: {e}")))?;

    if let Ok(mountfd) =
        crate::mount::get_bind_mount(Some(nullfd.as_fd()), "", false, true, false, ms::PRIVATE)
        && move_mount(
            mountfd.as_fd(),
            "",
            pathfd.as_fd(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .is_ok()
    {
        return Ok(());
    }

    // Classic fallback via `/proc/self/fd/N` (C `get_proc_self_fd_path`).
    let null_path = format!("/proc/self/fd/{}", nullfd.as_raw_fd());
    let opts = ParsedMountOptions {
        flags: ms::BIND | ms::RDONLY | ms::PRIVATE | ms::NOSUID,
        ..ParsedMountOptions::default()
    };
    mount_bind(&null_path, dest, &opts)?;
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
    let rel = crun_utils::consume_slashes(rel_path);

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

    // C keep_flags path: open_tree + do_mount_setattr(inherit) + move_mount.
    let pathfd = open(dest.as_ref(), OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| PathsError::Message(format!("open `{dest}`: {e}")))?;
    match crate::mount::get_bind_mount(None, dest.as_ref(), true, true, false, ms::PRIVATE) {
        Ok(tree) => {
            // C: mount_flags = MS_BIND|PRIVATE|RDONLY|REC|sfs; setattr gets
            // those without BIND/PRIVATE.
            let set = (ms::RDONLY | ms::REC | inherit) & !(ms::BIND | ms::PRIVATE);
            crate::remount::do_mount_setattr(true, rel, tree.as_fd(), 0, set)?;
            move_mount(
                tree.as_fd(),
                "",
                pathfd.as_fd(),
                "",
                MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
            )
            .map_err(|e| {
                PathsError::Message(format!("move mount for readonly path `{rel}`: {e}"))
            })?;
            return Ok(());
        }
        Err(_) => {
            // Fall through to classic bind+remount.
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
///
/// `shared_empty_dir` is the C `<run_dir>/.empty-directory` path (already
/// created). When set, it is open_tree'd once (C pre-warm) before masking.
pub fn apply_masked_and_readonly_paths(
    rootfs: &Path,
    masked: Option<&[String]>,
    readonly: Option<&[String]>,
    shared_empty_dir: Option<&Path>,
) -> Result<(), PathsError> {
    if let Some(paths) = masked {
        let mut mask_state = MaskDirState::default();
        // C `get_shared_empty_dir_cached` after mount prep — failure only
        // marks bind_failed and continues with tmpfs fallback.
        if let Some(empty) = shared_empty_dir {
            let _ = mask_state.prewarm_shared_empty_dir(empty);
        }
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
