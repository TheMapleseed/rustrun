//! Apply OCI mounts into a prepared rootfs (subset; expand toward C `libcrun_set_mounts`).

use std::fs;
use std::path::{Path, PathBuf};

use crun_oci_spec::{IdMapping, Mount};
use crun_utils::{join_under, validate_relative_components};

use crate::idmap::IdmapMountMaps;
use crate::mount::{MountError, mount_bind, mount_fs};
use crate::mount_flags::{ms, parse_mount_options};

#[derive(Debug)]
pub enum RootfsError {
    Mount(MountError),
    Message(String),
}

impl std::fmt::Display for RootfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RootfsError::Mount(e) => write!(f, "{e}"),
            RootfsError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for RootfsError {}

impl From<MountError> for RootfsError {
    fn from(value: MountError) -> Self {
        RootfsError::Mount(value)
    }
}

fn dest_under_root(rootfs: &Path, destination: &str) -> Result<PathBuf, RootfsError> {
    let dest = destination.trim_start_matches('/');
    if dest.is_empty() {
        return Ok(rootfs.to_path_buf());
    }
    let rel = Path::new(dest);
    validate_relative_components(rel).map_err(|e| RootfsError::Message(e.to_string()))?;
    join_under(rootfs, rel).map_err(|e| RootfsError::Message(e.to_string()))
}

/// Ensure mount destination exists (directory for most mounts).
fn ensure_dest(path: &Path, is_file_like: bool) -> Result<(), RootfsError> {
    if is_file_like {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| RootfsError::Message(format!("mkdir `{}`: {e}", parent.display())))?;
        }
        if !path.exists() {
            fs::File::create(path)
                .map_err(|e| RootfsError::Message(format!("create `{}`: {e}", path.display())))?;
        }
    } else {
        fs::create_dir_all(path)
            .map_err(|e| RootfsError::Message(format!("mkdir `{}`: {e}", path.display())))?;
    }
    Ok(())
}

/// Apply one OCI mount relative to `rootfs`.
pub fn apply_mount(
    rootfs: &Path,
    m: &Mount,
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
) -> Result<(), RootfsError> {
    let dest_s = m.destination.as_deref().unwrap_or("/");
    let target = dest_under_root(rootfs, dest_s)?;
    let options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
    let fstype = m.r#type.as_deref().unwrap_or("");
    let source = m.source.as_deref().unwrap_or("");

    let (is_bind_opt, recursive_bind, src_nofollow) =
        crate::mount_flags::is_bind_mount(m.options.as_deref());
    let bind = options.flags & ms::BIND != 0 || fstype == "bind" || is_bind_opt;
    let idmap = crate::idmap::find_idmap_option(m.options.as_deref());
    let has_mount_maps = m.uid_mappings.as_ref().is_some_and(|v| !v.is_empty())
        || m.gid_mappings.as_ref().is_some_and(|v| !v.is_empty());
    ensure_dest(&target, false)?;

    if bind {
        if source.is_empty() {
            return Err(RootfsError::Message(format!(
                "bind mount `{dest_s}` missing source"
            )));
        }
        if idmap.is_some() || has_mount_maps {
            let recursive = idmap.as_ref().map(|id| id.recursive).unwrap_or(false)
                || recursive_bind
                || options.flags & ms::REC != 0;
            let maps = IdmapMountMaps {
                mount_uid: m.uid_mappings.as_deref(),
                mount_gid: m.gid_mappings.as_deref(),
                container_uid: container_uid_maps,
                container_gid: container_gid_maps,
                option_rest: idmap.as_ref().and_then(|id| id.rest.as_deref()),
            };
            crate::idmap::apply_idmapped_bind(
                source,
                &target.to_string_lossy(),
                recursive,
                src_nofollow,
                &maps,
            )
            .map_err(|e| RootfsError::Message(e.to_string()))?;
            // Still apply remount flags (ro, …) after the idmap move.
            if options.flags & !(ms::BIND | ms::REC) != 0 {
                let remount = crate::mount_flags::ParsedMountOptions {
                    flags: (options.flags | ms::BIND | ms::REMOUNT) & !ms::REC,
                    ..options.clone()
                };
                let _ = mount_bind(
                    &target.to_string_lossy(),
                    &target.to_string_lossy(),
                    &remount,
                );
            }
            return Ok(());
        }
        mount_bind(source, &target.to_string_lossy(), &options)?;
        return Ok(());
    }

    match fstype {
        "proc" | "sysfs" | "tmpfs" | "devpts" | "mqueue" | "cgroup" | "cgroup2" => {
            let src = if source.is_empty() { fstype } else { source };
            mount_fs(src, &target.to_string_lossy(), fstype, &options)?;
        }
        "" => {
            return Err(RootfsError::Message(format!(
                "mount `{dest_s}` has empty type"
            )));
        }
        other => {
            let src = if source.is_empty() { other } else { source };
            mount_fs(src, &target.to_string_lossy(), other, &options)?;
        }
    }
    Ok(())
}

/// Apply all OCI mounts under `rootfs` (best-effort order as given).
pub fn apply_mounts(
    rootfs: &Path,
    mounts: &[Mount],
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
) -> Result<(), RootfsError> {
    for m in mounts {
        apply_mount(rootfs, m, container_uid_maps, container_gid_maps)?;
    }
    Ok(())
}
