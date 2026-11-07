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
        let opts = ParsedMountOptions {
            flags: ms::RDONLY | ms::NOSUID | ms::NODEV | ms::NOEXEC,
            data: vec!["size=0k".into()],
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

/// Remount a path read-only (bind + remount).
#[cfg(target_os = "linux")]
pub fn readonly_path(rootfs: &Path, rel_path: &str) -> Result<(), PathsError> {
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
    let bind = ParsedMountOptions {
        flags: ms::BIND | ms::REC | ms::PRIVATE,
        ..ParsedMountOptions::default()
    };
    mount_bind(&dest, &dest, &bind)?;
    let ro = ParsedMountOptions {
        flags: ms::BIND | ms::REC | ms::RDONLY | ms::PRIVATE,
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
        let mut seen = Vec::new();
        for p in paths {
            if seen.iter().any(|s: &String| s == p) {
                continue;
            }
            mask_path(rootfs, p)?;
            seen.push(p.clone());
        }
    }
    if let Some(paths) = readonly {
        for p in paths {
            readonly_path(rootfs, p)?;
        }
    }
    Ok(())
}
