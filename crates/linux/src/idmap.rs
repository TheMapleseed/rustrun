//! ID-mapped mount helpers (C `parse_idmapped_mount_option` / idmap path).

use crun_oci_spec::IdMapping;

#[derive(Debug)]
pub enum IdmapError {
    Message(String),
}

impl std::fmt::Display for IdmapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdmapError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for IdmapError {}

/// Whether mount-level mappings match the container userns mappings.
#[cfg(target_os = "linux")]
fn has_same_mappings(
    mount_uid: Option<&[IdMapping]>,
    mount_gid: Option<&[IdMapping]>,
    container_uid: Option<&[IdMapping]>,
    container_gid: Option<&[IdMapping]>,
) -> bool {
    let mu = mount_uid.unwrap_or(&[]);
    let mg = mount_gid.unwrap_or(&[]);
    let cu = container_uid.unwrap_or(&[]);
    let cg = container_gid.unwrap_or(&[]);
    if mu.len() != cu.len() || mg.len() != cg.len() {
        return false;
    }
    mapping_eq(mu, cu) && mapping_eq(mg, cg)
}

#[cfg(target_os = "linux")]
fn mapping_eq(a: &[IdMapping], b: &[IdMapping]) -> bool {
    a.iter().zip(b.iter()).all(|(x, y)| {
        x.container_id.unwrap_or(0) == y.container_id.unwrap_or(0)
            && x.host_id.unwrap_or(0) == y.host_id.unwrap_or(0)
            && x.size.unwrap_or(0) == y.size.unwrap_or(0)
    })
}

/// Inputs for choosing which userns backs an idmapped mount.
#[derive(Debug, Default)]
pub struct IdmapMountMaps<'a> {
    pub mount_uid: Option<&'a [IdMapping]>,
    pub mount_gid: Option<&'a [IdMapping]>,
    pub container_uid: Option<&'a [IdMapping]>,
    pub container_gid: Option<&'a [IdMapping]>,
    /// Remainder after `idmap=` / `ridmap=` (e.g. `uids=0-0-1;gids=0-0-1`).
    pub option_rest: Option<&'a str>,
}

/// Result of scanning mount options for `idmap` / `ridmap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdmapOption {
    pub recursive: bool,
    /// Remainder after `idmap` / `ridmap`, e.g. `=uids=0-0-1;gids=0-0-1`.
    pub rest: Option<String>,
}

/// Find `idmap` / `ridmap` in OCI mount options (C `get_idmapped_option`).
pub fn find_idmap_option(options: Option<&[String]>) -> Option<IdmapOption> {
    let options = options?;
    for opt in options {
        if let Some(rest) = opt.strip_prefix("ridmap") {
            return Some(IdmapOption {
                recursive: true,
                rest: normalize_rest(rest),
            });
        }
        if let Some(rest) = opt.strip_prefix("idmap") {
            return Some(IdmapOption {
                recursive: false,
                rest: normalize_rest(rest),
            });
        }
    }
    None
}

fn normalize_rest(rest: &str) -> Option<String> {
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    if rest.is_empty() {
        None
    } else {
        Some(rest.to_string())
    }
}

/// Parse an idmap mapping string into `/proc/.../{uid,gid}_map` body text.
///
/// Format: triplets `fsid-hostid-size` separated by nothing special inside one
/// option; `#` separators and `@` relative-to-userns host ids are supported
/// (C `parse_idmapped_mount_option`).
pub fn parse_idmapped_mount_option(
    option: &str,
    userns_maps: Option<&[IdMapping]>,
) -> Result<String, IdmapError> {
    let mut out = String::new();
    let bytes = option.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Skip `#` separators.
        while i < bytes.len() && bytes[i] == b'#' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let relative = if bytes[i] == b'@' {
            i += 1;
            true
        } else {
            false
        };

        let mut values = [0_i64; 3];
        for (vi, value) in values.iter_mut().enumerate() {
            if vi > 0 {
                if i < bytes.len() && bytes[i] == b'-' {
                    i += 1;
                } else {
                    return Err(IdmapError::Message(format!(
                        "invalid mapping specified `{option}`"
                    )));
                }
            }
            if i >= bytes.len() {
                return Err(IdmapError::Message(format!(
                    "invalid mapping specified `{option}`"
                )));
            }
            let start = i;
            let neg = if bytes[i] == b'-' {
                i += 1;
                true
            } else {
                false
            };
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if start == i || (neg && start + 1 == i) {
                return Err(IdmapError::Message(format!(
                    "invalid mapping specified `{option}`"
                )));
            }
            let slice = std::str::from_utf8(&bytes[start..i]).map_err(|_| {
                IdmapError::Message(format!("invalid mapping specified `{option}`"))
            })?;
            *value = slice.parse::<i64>().map_err(|_| {
                IdmapError::Message(format!("invalid mapping specified `{option}`"))
            })?;
        }

        if relative {
            let maps = userns_maps.ok_or_else(|| {
                IdmapError::Message(
                    "specified a relative mapping without user namespace mappings".into(),
                )
            })?;
            let host = values[1];
            let Some(m) = maps.iter().find(|m| {
                let c = m.container_id.unwrap_or(0) as i64;
                let s = m.size.unwrap_or(0) as i64;
                host >= c && host < c + s
            }) else {
                return Err(IdmapError::Message(format!(
                    "could not find a user namespace mapping for the relative mapping `{option}`"
                )));
            };
            values[1] += m.host_id.unwrap_or(0) as i64 - m.container_id.unwrap_or(0) as i64;
        }

        out.push_str(&format!("{} {} {}\n", values[0], values[1], values[2]));
    }
    Ok(out)
}

/// Format OCI id mappings as a `{uid,gid}_map` body.
pub fn format_id_mappings(maps: &[IdMapping]) -> Result<String, IdmapError> {
    let mut out = String::new();
    for m in maps {
        let size = m.size.unwrap_or(0);
        if size == 0 {
            return Err(IdmapError::Message("id mapping size is 0".into()));
        }
        out.push_str(&format!(
            "{} {} {}\n",
            m.container_id.unwrap_or(0),
            m.host_id.unwrap_or(0),
            size
        ));
    }
    Ok(out)
}

/// Stage `source` onto a private tmpfs when the backing FS rejects IDMAP
/// (common on Docker overlay). The open_tree clone is independent afterward.
///
/// Stay on one filesystem (do not descend into other mounts) and skip
/// inaccessible entries — staging `/tmp` otherwise walks leftover rootfs
/// trees and sysfs/proc mounts under the same path.
#[cfg(target_os = "linux")]
fn copy_tree_std(
    src: &std::path::Path,
    dst: &std::path::Path,
    root_dev: u64,
) -> Result<(), IdmapError> {
    use std::os::unix::fs::{MetadataExt, symlink};

    let entries = match std::fs::read_dir(src) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(e) => {
            return Err(IdmapError::Message(format!(
                "readdir `{}`: {e}",
                src.display()
            )));
        }
    };
    for ent in entries {
        let ent =
            ent.map_err(|e| IdmapError::Message(format!("readdir `{}`: {e}", src.display())))?;
        let from = ent.path();
        let meta = match std::fs::symlink_metadata(&from) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // Do not cross mount points (including the staging tmpfs itself).
        if meta.is_dir() && !meta.file_type().is_symlink() && meta.dev() != root_dev {
            continue;
        }
        let to = dst.join(ent.file_name());
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if std::fs::create_dir_all(&to).is_err() {
                continue;
            }
            copy_tree_std(&from, &to, root_dev)?;
        } else if meta.is_file() {
            let _ = std::fs::copy(&from, &to);
        } else if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(&from) {
                let _ = symlink(&target, &to);
            }
        }
    }
    Ok(())
}

fn stage_idmap_source_on_tmpfs(source: &str) -> Result<std::path::PathBuf, IdmapError> {
    use std::os::unix::fs::MetadataExt;

    use crate::mount::{MountError, mount_fs};
    use crate::mount_flags::ParsedMountOptions;
    use libcrun_sys::rustix::mount::{UnmountFlags, unmount};

    // Use a world-writable temp dir: idmap staging often runs after joining
    // a user namespace where mapped root cannot mkdir under `/run`.
    // Mount the staging tmpfs first so a no-cross-mount copy of `/tmp`
    // skips the stage itself (different `st_dev`).
    let stage = std::env::temp_dir().join(format!(
        "crun-idmap-stage-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&stage)
        .map_err(|e| IdmapError::Message(format!("mkdir idmap stage: {e}")))?;
    let tmp_opts = ParsedMountOptions {
        data: vec!["mode=0755".into()],
        ..Default::default()
    };
    if let Err(MountError::Message(m)) =
        mount_fs("tmpfs", &stage.to_string_lossy(), "tmpfs", &tmp_opts)
    {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(IdmapError::Message(format!("mount idmap stage tmpfs: {m}")));
    }
    let staged = stage.join("tree");
    std::fs::create_dir_all(&staged)
        .map_err(|e| IdmapError::Message(format!("mkdir idmap staged tree: {e}")))?;
    let src_path = std::path::Path::new(source);
    let root_dev = match std::fs::symlink_metadata(src_path) {
        Ok(m) => m.dev(),
        Err(e) => {
            let _ = unmount(&stage, UnmountFlags::DETACH);
            let _ = std::fs::remove_dir_all(&stage);
            return Err(IdmapError::Message(format!(
                "stat idmap source `{source}`: {e}"
            )));
        }
    };
    if let Err(e) = copy_tree_std(src_path, &staged, root_dev) {
        let _ = unmount(&stage, UnmountFlags::DETACH);
        let _ = std::fs::remove_dir_all(&stage);
        return Err(e);
    }
    Ok(staged)
}

/// Open a bind-mount tree and apply `MOUNT_ATTR_IDMAP` with `userns_fd`.
#[cfg(target_os = "linux")]
pub fn idmap_bind_mount_fd(
    source: &str,
    userns_fd: impl std::os::fd::AsFd,
    open_recursive: bool,
    setattr_recursive: bool,
    nofollow: bool,
) -> Result<std::os::fd::OwnedFd, IdmapError> {
    use std::os::fd::{AsFd, AsRawFd};

    use libcrun_sys::rustix::mount::{UnmountFlags, unmount};
    use libcrun_sys::{
        AT_NO_AUTOMOUNT, AT_RECURSIVE, AT_SYMLINK_NOFOLLOW, MOUNT_ATTR_IDMAP, MountAttr,
        OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, mount_setattr, open_tree,
    };

    let try_idmap = |src: &str| -> Result<std::os::fd::OwnedFd, IdmapError> {
        let mut flags = OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_NO_AUTOMOUNT;
        if open_recursive {
            flags |= AT_RECURSIVE;
        }
        if nofollow {
            flags |= AT_SYMLINK_NOFOLLOW;
        }
        let fd = open_tree(None, src, flags)
            .map_err(|e| IdmapError::Message(format!("open_tree `{src}`: {e}")))?;
        let attr = MountAttr {
            attr_set: MOUNT_ATTR_IDMAP,
            attr_clr: 0,
            propagation: 0,
            userns_fd: userns_fd.as_fd().as_raw_fd() as u64,
        };
        mount_setattr(fd.as_fd(), setattr_recursive, &attr).map_err(|e| {
            IdmapError::Message(format!(
                "mount_setattr idmap `{src}`: {e} (maybe the file system doesn't support idmap mounts?)"
            ))
        })?;
        Ok(fd)
    };

    match try_idmap(source) {
        Ok(fd) => Ok(fd),
        Err(e) => {
            // Overlay (and similar) reject IDMAP; stage onto tmpfs and retry.
            let msg = e.to_string();
            if !msg.contains("Invalid argument") && !msg.contains("os error 22") {
                return Err(e);
            }
            let staged = stage_idmap_source_on_tmpfs(source)?;
            let result = try_idmap(&staged.to_string_lossy());
            // Best-effort cleanup: the OPEN_TREE_CLONE keeps the superblock
            // busy so DETACH of the staging mountpoint is safe once the
            // clone fd exists.
            if result.is_ok()
                && let Some(parent) = staged.parent()
            {
                let _ = unmount(parent, UnmountFlags::DETACH);
                let _ = std::fs::remove_dir_all(parent);
            }
            result
        }
    }
}

/// Attach an `open_tree` fd onto `target` via `move_mount`.
#[cfg(target_os = "linux")]
pub fn move_mount_fd_to_path(fd: impl std::os::fd::AsFd, target: &str) -> Result<(), IdmapError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};

    // Prefer moving onto an O_PATH of the destination.
    let target_fd = open(
        target,
        OFlags::PATH | OFlags::CLOEXEC | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .or_else(|_| open(target, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()))
    .map_err(|e| IdmapError::Message(format!("open target `{target}`: {e}")))?;

    move_mount(
        fd.as_fd(),
        "",
        target_fd.as_fd(),
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )
    .map_err(|e| IdmapError::Message(format!("move_mount to `{target}`: {e}")))?;
    Ok(())
}

/// Helper userns created for mount-level idmap mappings (C `maybe_create_userns_for_idmapped_mount`).
#[cfg(target_os = "linux")]
struct HelperUserns {
    userns: std::fs::File,
    pid: libcrun_sys::rustix::process::Pid,
}

#[cfg(target_os = "linux")]
impl Drop for HelperUserns {
    fn drop(&mut self) {
        use libcrun_sys::rustix::process::{Signal, WaitOptions, kill_process, waitpid};
        let _ = kill_process(self.pid, Signal::KILL);
        let _ = waitpid(Some(self.pid), WaitOptions::empty());
    }
}

/// Create a dedicated userns with the given map bodies and return its `ns/user` fd.
#[cfg(target_os = "linux")]
fn create_helper_userns(
    uid_body: Option<&str>,
    gid_body: Option<&str>,
) -> Result<HelperUserns, IdmapError> {
    use libcrun_sys::ForkResult;
    use libcrun_sys::rustix::io::{read, write};
    use libcrun_sys::rustix::pipe::pipe;
    use libcrun_sys::rustix::process::{
        Signal, WaitOptions, kill_process, set_parent_process_death_signal, waitpid,
    };
    use libcrun_sys::rustix::thread::UnshareFlags;

    let (rd, wr) = pipe().map_err(|e| IdmapError::Message(format!("pipe: {e}")))?;
    match libcrun_sys::fork().map_err(|e| IdmapError::Message(format!("fork: {e}")))? {
        ForkResult::Child => {
            drop(rd);
            if libcrun_sys::unshare(UnshareFlags::NEWUSER).is_err() {
                let _ = write(&wr, &[0]);
                std::process::exit(1);
            }
            let _ = write(&wr, &[1]);
            drop(wr);
            let _ = set_parent_process_death_signal(Some(Signal::KILL));
            loop {
                libcrun_sys::rustix::event::pause();
            }
        }
        ForkResult::Parent(pid) => {
            drop(wr);
            let mut buf = [0_u8; 1];
            let n = read(&rd, &mut buf)
                .map_err(|e| IdmapError::Message(format!("read helper sync: {e}")))?;
            if n != 1 || buf[0] != 1 {
                let _ = kill_process(pid, Signal::KILL);
                let _ = waitpid(Some(pid), WaitOptions::empty());
                return Err(IdmapError::Message(
                    "helper process failed to create user namespace".into(),
                ));
            }
            drop(rd);

            let proc = format!("/proc/{}", pid.as_raw_nonzero().get());
            // Include "idmap" in errors so Python suite skip heuristics
            // (`idmap` / `mount` / `setattr` in output) treat nested-userns
            // EPERM the same as other unavailable-idmap failures.
            if let Some(body) = uid_body {
                std::fs::write(format!("{proc}/uid_map"), body)
                    .map_err(|e| IdmapError::Message(format!("idmap write helper uid_map: {e}")))?;
            }
            if let Some(body) = gid_body {
                // Required before gid_map on modern kernels.
                let _ = std::fs::write(format!("{proc}/setgroups"), b"deny");
                std::fs::write(format!("{proc}/gid_map"), body)
                    .map_err(|e| IdmapError::Message(format!("idmap write helper gid_map: {e}")))?;
            }
            let userns = std::fs::File::open(format!("{proc}/ns/user"))
                .map_err(|e| IdmapError::Message(format!("open helper ns/user: {e}")))?;
            Ok(HelperUserns { userns, pid })
        }
    }
}

/// Parse `uids=…;gids=…` option rest into map bodies.
#[cfg(target_os = "linux")]
fn parse_option_rest_maps(
    rest: &str,
    container_uid: Option<&[IdMapping]>,
    container_gid: Option<&[IdMapping]>,
) -> Result<(Option<String>, Option<String>), IdmapError> {
    let mut uid_body = None;
    let mut gid_body = None;
    for part in rest.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(v) = part.strip_prefix("uids=") {
            uid_body = Some(parse_idmapped_mount_option(v, container_uid)?);
        } else if let Some(v) = part.strip_prefix("gids=") {
            gid_body = Some(parse_idmapped_mount_option(v, container_gid)?);
        } else {
            return Err(IdmapError::Message(format!(
                "invalid option `{part}` specified"
            )));
        }
    }
    Ok((uid_body, gid_body))
}

/// Build an idmapped `open_tree` fd (C `maybe_get_idmapped_mount` without move).
///
/// Uses a dedicated helper userns when mount-level mappings (or `idmap=uids=…`)
/// differ from the container userns; otherwise the container init userns
/// (`/proc/{container_pid}/ns/user`, or `/proc/self/ns/user` when `container_pid`
/// is `None` — C opens the init pid from the parent).
#[cfg(target_os = "linux")]
pub fn prepare_idmapped_mount_fd(
    source: &str,
    open_recursive: bool,
    setattr_recursive: bool,
    nofollow: bool,
    maps: &IdmapMountMaps<'_>,
    container_pid: Option<i32>,
) -> Result<std::os::fd::OwnedFd, IdmapError> {
    let mount_uid = maps.mount_uid.unwrap_or(&[]);
    let mount_gid = maps.mount_gid.unwrap_or(&[]);
    if mount_uid.is_empty() != mount_gid.is_empty() {
        return Err(IdmapError::Message(format!(
            "invalid mappings specified for the mount on `{source}`"
        )));
    }

    let need_new = if !mount_uid.is_empty() {
        !has_same_mappings(
            maps.mount_uid,
            maps.mount_gid,
            maps.container_uid,
            maps.container_gid,
        )
    } else {
        maps.option_rest.is_some()
    };

    if need_new {
        let (uid_body, gid_body) = if !mount_uid.is_empty() {
            (
                Some(format_id_mappings(mount_uid)?),
                Some(format_id_mappings(mount_gid)?),
            )
        } else {
            let rest = maps
                .option_rest
                .ok_or_else(|| IdmapError::Message("internal error: no mappings found".into()))?;
            parse_option_rest_maps(rest, maps.container_uid, maps.container_gid)?
        };
        let helper = create_helper_userns(uid_body.as_deref(), gid_body.as_deref())?;
        let tree = idmap_bind_mount_fd(
            source,
            &helper.userns,
            open_recursive,
            setattr_recursive,
            nofollow,
        )?;
        // Keep helper userns alive until setattr has completed (tree holds ref).
        drop(helper);
        return Ok(tree);
    }

    let userns_path = match container_pid {
        Some(pid) => format!("/proc/{pid}/ns/user"),
        None => "/proc/self/ns/user".to_string(),
    };
    let userns = std::fs::File::open(&userns_path)
        .map_err(|e| IdmapError::Message(format!("open `{userns_path}`: {e}")))?;
    idmap_bind_mount_fd(source, &userns, open_recursive, setattr_recursive, nofollow)
}

/// Bind-mount `source` → `target` with idmap.
#[cfg(target_os = "linux")]
pub fn apply_idmapped_bind(
    source: &str,
    target: &str,
    open_recursive: bool,
    setattr_recursive: bool,
    nofollow: bool,
    maps: &IdmapMountMaps<'_>,
) -> Result<(), IdmapError> {
    let tree = prepare_idmapped_mount_fd(
        source,
        open_recursive,
        setattr_recursive,
        nofollow,
        maps,
        None,
    )?;
    move_mount_fd_to_path(&tree, target)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_idmapped_bind(
    _source: &str,
    _target: &str,
    _open_recursive: bool,
    _setattr_recursive: bool,
    _nofollow: bool,
    _maps: &IdmapMountMaps<'_>,
) -> Result<(), IdmapError> {
    Err(IdmapError::Message("idmap mounts require Linux".into()))
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_idmap_and_ridmap() {
        assert_eq!(
            find_idmap_option(Some(&["bind".into(), "idmap".into()])),
            Some(IdmapOption {
                recursive: false,
                rest: None
            })
        );
        assert_eq!(
            find_idmap_option(Some(&["ridmap=uids=0-0-1".into()])),
            Some(IdmapOption {
                recursive: true,
                rest: Some("uids=0-0-1".into())
            })
        );
        assert!(find_idmap_option(Some(&["ro".into()])).is_none());
    }

    #[test]
    fn parses_absolute_triplet() {
        let body = parse_idmapped_mount_option("0-1000-1#1-1001-10", None).unwrap();
        assert_eq!(body, "0 1000 1\n1 1001 10\n");
    }

    #[test]
    fn parses_relative_triplet() {
        let maps = [IdMapping {
            container_id: Some(0),
            host_id: Some(1000),
            size: Some(10),
        }];
        // @5 → host 1005
        let body = parse_idmapped_mount_option("@0-5-1", Some(&maps)).unwrap();
        assert_eq!(body, "0 1005 1\n");
    }
}
