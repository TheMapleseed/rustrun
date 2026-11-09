//! Apply OCI mounts into a prepared rootfs (subset; expand toward C `libcrun_set_mounts`).

use std::fs;
use std::path::{Path, PathBuf};

use crun_oci_spec::{IdMapping, Mount};
use crun_utils::{join_under, validate_relative_components};

use crate::idmap::IdmapMountMaps;
use crate::mount::{MountError, mount_bind, mount_fs};
use crate::mount_flags::{is_bind_mount, ms, parse_mount_options};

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

/// Options controlling mount application (annotations / delayed pidns).
#[derive(Debug, Clone, Default)]
pub struct ApplyMountsOpts<'a> {
    /// Prefer `fsopen` for non-bind mounts; required for correct proc with delayed pidns.
    pub prefer_fsopen: bool,
    /// Defer non-bind `proc` mounts (apply later after pidns fork).
    pub defer_proc: bool,
    /// `run.oci.mount_context_type` (e.g. `context`, `rootcontext`).
    pub context_type: Option<&'a str>,
    /// SELinux/AppArmor mount label from `linux.mountLabel`.
    pub mount_label: Option<&'a str>,
    /// `run.oci.systemd.force_cgroup_v1` value — destination to override as name=systemd.
    pub force_cgroup_v1_dest: Option<&'a str>,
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

/// True when this is a non-bind `proc` mount (C `is_proc_mount`).
pub fn is_proc_mount(m: &Mount) -> bool {
    let fstype = m.r#type.as_deref().unwrap_or("");
    if fstype != "proc" {
        return false;
    }
    let (is_bind, _, _) = is_bind_mount(m.options.as_deref());
    !is_bind
}

/// Split mounts into early vs deferred-proc when `defer_proc` is set.
pub fn partition_proc_mounts(mounts: &[Mount], defer_proc: bool) -> (Vec<Mount>, Vec<Mount>) {
    if !defer_proc {
        return (mounts.to_vec(), Vec::new());
    }
    let mut early = Vec::new();
    let mut deferred = Vec::new();
    for m in mounts {
        if is_proc_mount(m) {
            deferred.push(m.clone());
        } else {
            early.push(m.clone());
        }
    }
    (early, deferred)
}

#[cfg(target_os = "linux")]
fn try_fsopen_move(
    fstype: &str,
    source: &str,
    target: &str,
    context_type: Option<&str>,
    mount_label: Option<&str>,
) -> Result<bool, RootfsError> {
    use std::os::fd::AsFd;

    use crate::idmap::move_mount_fd_to_path;

    let ctx_key = context_type.filter(|k| !k.is_empty());
    let ctx_val = mount_label.filter(|v| !v.is_empty());
    let fd = match libcrun_sys::fsopen_mount(
        fstype,
        Some(if source.is_empty() { fstype } else { source }),
        ctx_key,
        ctx_val,
    ) {
        Ok(fd) => fd,
        Err(_) => return Ok(false),
    };
    move_mount_fd_to_path(fd.as_fd(), target).map_err(|e| RootfsError::Message(e.to_string()))?;
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
fn try_fsopen_move(
    _fstype: &str,
    _source: &str,
    _target: &str,
    _context_type: Option<&str>,
    _mount_label: Option<&str>,
) -> Result<bool, RootfsError> {
    Ok(false)
}

/// Mount a single `name=systemd` cgroup under a tmpfs (force_cgroup_v1).
#[cfg(target_os = "linux")]
fn mount_cgroup_systemd_v1(
    target: &str,
    options: &crate::mount_flags::ParsedMountOptions,
) -> Result<(), RootfsError> {
    let tmp = crate::mount_flags::ParsedMountOptions {
        flags: options.flags & !ms::BIND,
        data: vec!["size=1024k".into()],
        ..Default::default()
    };
    mount_fs("tmpfs", target, "tmpfs", &tmp)?;
    let sub = Path::new(target).join("systemd");
    fs::create_dir_all(&sub).map_err(|e| RootfsError::Message(format!("mkdir systemd: {e}")))?;
    let cg = crate::mount_flags::ParsedMountOptions {
        flags: options.flags & !ms::BIND,
        data: vec!["none,name=systemd,xattr".into()],
        ..Default::default()
    };
    mount_fs("cgroup", &sub.to_string_lossy(), "cgroup", &cg)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn mount_cgroup_systemd_v1(
    _target: &str,
    _options: &crate::mount_flags::ParsedMountOptions,
) -> Result<(), RootfsError> {
    Err(RootfsError::Message("cgroup mount requires Linux".into()))
}

/// Apply one OCI mount relative to `rootfs`.
pub fn apply_mount(
    rootfs: &Path,
    m: &Mount,
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
) -> Result<(), RootfsError> {
    apply_mount_with_opts(
        rootfs,
        m,
        container_uid_maps,
        container_gid_maps,
        &ApplyMountsOpts::default(),
    )
}

/// Apply one OCI mount with annotation / pidns options.
pub fn apply_mount_with_opts(
    rootfs: &Path,
    m: &Mount,
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
    opts: &ApplyMountsOpts<'_>,
) -> Result<(), RootfsError> {
    let dest_s = m.destination.as_deref().unwrap_or("/");
    let target = dest_under_root(rootfs, dest_s)?;
    let mut options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
    let fstype = m.r#type.as_deref().unwrap_or("");
    let source = m.source.as_deref().unwrap_or("");

    let (is_bind_opt, recursive_bind, src_nofollow) = is_bind_mount(m.options.as_deref());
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

    // force_cgroup_v1: replace matching cgroup destination with name=systemd layout.
    if let Some(v1_dest) = opts.force_cgroup_v1_dest {
        if dest_s == v1_dest || dest_s.trim_end_matches('/') == v1_dest.trim_end_matches('/') {
            return mount_cgroup_systemd_v1(&target.to_string_lossy(), &options);
        }
    }

    // Attach mount label into data when context_type is set (classic mount(2) path).
    if let (Some(ctype), Some(label)) = (opts.context_type, opts.mount_label) {
        if !ctype.is_empty() && !label.is_empty() {
            options.data.push(format!("{ctype}=\"{label}\""));
        }
    }

    match fstype {
        "proc" | "sysfs" | "tmpfs" | "devpts" | "mqueue" | "cgroup" | "cgroup2" => {
            let src = if source.is_empty() { fstype } else { source };
            if opts.prefer_fsopen
                && try_fsopen_move(
                    fstype,
                    src,
                    &target.to_string_lossy(),
                    opts.context_type,
                    opts.mount_label,
                )?
            {
                return Ok(());
            }
            mount_fs(src, &target.to_string_lossy(), fstype, &options)?;
        }
        "" => {
            return Err(RootfsError::Message(format!(
                "mount `{dest_s}` has empty type"
            )));
        }
        other => {
            let src = if source.is_empty() { other } else { source };
            if opts.prefer_fsopen
                && try_fsopen_move(
                    other,
                    src,
                    &target.to_string_lossy(),
                    opts.context_type,
                    opts.mount_label,
                )?
            {
                return Ok(());
            }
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
    apply_mounts_with_opts(
        rootfs,
        mounts,
        container_uid_maps,
        container_gid_maps,
        &ApplyMountsOpts::default(),
    )
    .map(|_| ())
}

/// Apply mounts with annotation / delayed-pidns options.
///
/// Returns any deferred `proc` mounts when `opts.defer_proc` is set; the caller
/// must apply them after entering the target pidns via
/// [`apply_deferred_proc_mounts`].
pub fn apply_mounts_with_opts(
    rootfs: &Path,
    mounts: &[Mount],
    container_uid_maps: Option<&[IdMapping]>,
    container_gid_maps: Option<&[IdMapping]>,
    opts: &ApplyMountsOpts<'_>,
) -> Result<Vec<Mount>, RootfsError> {
    let (early, deferred) = partition_proc_mounts(mounts, opts.defer_proc);
    for m in &early {
        apply_mount_with_opts(rootfs, m, container_uid_maps, container_gid_maps, opts)?;
    }
    Ok(deferred)
}

/// Apply deferred proc mounts after the process is in the target pidns.
pub fn apply_deferred_proc_mounts(
    rootfs: &Path,
    mounts: &[Mount],
    opts: &ApplyMountsOpts<'_>,
) -> Result<(), RootfsError> {
    let mut proc_opts = opts.clone();
    proc_opts.defer_proc = false;
    proc_opts.prefer_fsopen = true;
    for m in mounts {
        if is_proc_mount(m) {
            apply_mount_with_opts(rootfs, m, None, None, &proc_opts)?;
        }
    }
    Ok(())
}
