//! Create container `/dev` nodes (default set + OCI `linux.devices`).

use std::path::Path;

#[cfg(target_os = "linux")]
use std::fs;
use std::os::fd::OwnedFd;

use crun_oci_spec::LinuxDevice;

#[cfg(target_os = "linux")]
use crate::mount::{MountError, mount_bind};
#[cfg(target_os = "linux")]
use crate::mount_flags::{ParsedMountOptions, ms};

#[derive(Debug)]
pub enum DeviceError {
    Message(String),
}

impl std::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeviceError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for DeviceError {}

#[cfg(target_os = "linux")]
impl From<MountError> for DeviceError {
    fn from(value: MountError) -> Self {
        DeviceError::Message(value.to_string())
    }
}

#[cfg(target_os = "linux")]
struct NeededDev {
    path: &'static str,
    major: u32,
    minor: u32,
    mode: u32,
}

#[cfg(target_os = "linux")]
const NEEDED: &[NeededDev] = &[
    NeededDev {
        path: "/dev/null",
        major: 1,
        minor: 3,
        mode: 0o666,
    },
    NeededDev {
        path: "/dev/zero",
        major: 1,
        minor: 5,
        mode: 0o666,
    },
    NeededDev {
        path: "/dev/full",
        major: 1,
        minor: 7,
        mode: 0o666,
    },
    NeededDev {
        path: "/dev/tty",
        major: 5,
        minor: 0,
        mode: 0o666,
    },
    NeededDev {
        path: "/dev/random",
        major: 1,
        minor: 8,
        mode: 0o666,
    },
    NeededDev {
        path: "/dev/urandom",
        major: 1,
        minor: 9,
        mode: 0o666,
    },
];

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum DevKind {
    Block,
    Char,
    Fifo,
}

#[cfg(target_os = "linux")]
struct DeviceSpec<'a> {
    host_path: &'a str,
    rel_path: &'a str,
    kind: DevKind,
    major: u32,
    minor: u32,
    mode: u32,
    uid: Option<u32>,
    gid: Option<u32>,
    prefer_bind: bool,
}

#[cfg(target_os = "linux")]
fn file_type_for(kind: DevKind) -> libcrun_sys::rustix::fs::FileType {
    use libcrun_sys::rustix::fs::FileType;
    match kind {
        DevKind::Block => FileType::BlockDevice,
        DevKind::Char => FileType::CharacterDevice,
        DevKind::Fifo => FileType::Fifo,
    }
}

/// C `precreate_device`: mknod on the host (outside the userns) then bind.
#[cfg(target_os = "linux")]
fn precreate_host_device_at(path: &Path, spec: &DeviceSpec<'_>) -> Result<String, DeviceError> {
    use libcrun_sys::rustix::fs::{self as rfs, AtFlags, CWD, Gid, Mode, Uid};

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            DeviceError::Message(format!(
                "mkdir `{}`: {}",
                parent.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }
    let _ = fs::remove_file(path);
    let file_type = file_type_for(spec.kind);
    let dev = if spec.kind == DevKind::Fifo {
        0
    } else {
        rfs::makedev(spec.major, spec.minor)
    };
    let mode_bits = Mode::from_bits_truncate(spec.mode);
    // C `precreate_device`: `mknod `%s``.
    rfs::mknodat(CWD, path.as_os_str(), file_type, mode_bits, dev).map_err(|e| {
        DeviceError::Message(format!(
            "mknod `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    // mknod is umask-affected; force the requested mode (C fchmod after mknod).
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(spec.mode)).map_err(|e| {
        DeviceError::Message(format!(
            "chmod `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let uid = spec.uid.map(Uid::from_raw);
    let gid = spec.gid.map(Gid::from_raw);
    if uid.is_some() || gid.is_some() {
        let _ = rfs::chownat(CWD, path.as_os_str(), uid, gid, AtFlags::SYMLINK_NOFOLLOW);
    }
    Ok(path.to_string_lossy().into_owned())
}

#[cfg(target_os = "linux")]
fn precreate_host_device(spec: &DeviceSpec<'_>) -> Result<String, DeviceError> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("crun-dev-{stamp}"));
    fs::create_dir_all(&dir).map_err(|e| {
        DeviceError::Message(format!(
            "mkdir `{}`: {}",
            dir.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    precreate_host_device_at(&dir.join("node"), spec)
}

/// Number of C `needed_devs[]` entries (null-terminated table length).
pub const NEEDED_DEVS_LEN: usize = 6;

/// Soft-fill missing slots with host `open_tree` of `/dev/{null,zero,…}`.
/// Failures ignored (C `preopen_needed_devs_and_notify`).
#[cfg(target_os = "linux")]
pub fn fill_needed_dev_holes(fds: &mut [Option<OwnedFd>]) {
    use libcrun_sys::{OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, open_tree};

    for (i, d) in NEEDED.iter().enumerate() {
        if i >= fds.len() || fds[i].is_some() {
            continue;
        }
        if let Ok(fd) = open_tree(None, d.path, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC) {
            fds[i] = Some(fd);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn fill_needed_dev_holes(_fds: &mut [Option<OwnedFd>]) {}

fn empty_needed_dev_fds() -> Vec<Option<OwnedFd>> {
    let mut out = Vec::with_capacity(NEEDED_DEVS_LEN);
    out.resize_with(NEEDED_DEVS_LEN, || None);
    out
}

/// C `preopen_needed_devs_and_notify` device half: soft `open_tree` of host
/// `/dev/{null,zero,…}` while reachable. Failures ignored (later fallback).
pub fn preopen_needed_devs() -> Vec<Option<OwnedFd>> {
    let mut out = empty_needed_dev_fds();
    fill_needed_dev_holes(&mut out);
    out
}

/// C `prepare_and_send_needed_dev_mounts`: parent soft-`open_tree` when
/// creating a userns as root; otherwise an empty map (still sent).
#[cfg(target_os = "linux")]
pub fn prepare_needed_dev_fds(has_userns: bool) -> Vec<Option<OwnedFd>> {
    let mut out = empty_needed_dev_fds();
    if !has_userns || libcrun_sys::rustix::process::geteuid().as_raw() > 0 {
        return out;
    }
    fill_needed_dev_holes(&mut out);
    out
}

#[cfg(not(target_os = "linux"))]
pub fn prepare_needed_dev_fds(_has_userns: bool) -> Vec<Option<OwnedFd>> {
    empty_needed_dev_fds()
}

/// C `prepare_and_send_dev_mounts`: private NEWNS + labeled tmpfs on
/// `staging_dir`, `precreate_device` with mapped ownership, then `open_tree`.
/// Soft-empty when `!userns`, non-root, or staging fails (still sent).
#[cfg(target_os = "linux")]
pub fn prepare_oci_dev_fds(
    has_userns: bool,
    staging_dir: Option<&Path>,
    devices: &[LinuxDevice],
    uid_maps: Option<&[crun_oci_spec::IdMapping]>,
    gid_maps: Option<&[crun_oci_spec::IdMapping]>,
    mount_label: Option<&str>,
    context_type: Option<&str>,
) -> Vec<Option<OwnedFd>> {
    use std::os::fd::AsFd;

    use crate::lsm::{MountLabelHow, get_mount_label_how, is_selinux_enabled};
    use crate::mount_flags::ms;
    use libcrun_sys::rustix::fs::{self as rfs, AtFlags, Gid, Mode, OFlags, Uid};
    use libcrun_sys::{OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, open_tree, setns_flags};

    let n_devices = devices.len();
    let mut out = Vec::with_capacity(n_devices);
    out.resize_with(n_devices, || None);
    if n_devices == 0 || !has_userns || libcrun_sys::rustix::process::geteuid().as_raw() > 0 {
        return out;
    }
    let Some(dir) = staging_dir else {
        return out;
    };
    if fs::create_dir_all(dir).is_err() {
        return out;
    }

    let Ok(current_mntns) = rfs::open(
        "/proc/self/ns/mnt",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return out;
    };
    if crate::namespace::unshare_namespaces(crate::namespace::clone_flags::NEWNS).is_err() {
        return out;
    }
    let restore = || {
        let _ = setns_flags(current_mntns.as_fd(), crate::namespace::clone_flags::NEWNS);
    };

    if crate::mount::mount_set_propagation("/", ms::REC | ms::PRIVATE).is_err() {
        restore();
        return out;
    }

    let label = mount_label.filter(|s| !s.is_empty());
    let (ctx_key, ctx_val) = if label.is_some()
        && is_selinux_enabled()
        && get_mount_label_how("tmpfs") == MountLabelHow::Mount
    {
        (Some(context_type.unwrap_or("context")), label)
    } else {
        (None, None)
    };
    let tmpfs = match libcrun_sys::fsopen_mount_with_data("tmpfs", None, ctx_key, ctx_val, &[]) {
        Ok(fd) => fd,
        Err(_) if ctx_key.is_some() => {
            match libcrun_sys::fsopen_mount_with_data("tmpfs", None, None, None, &[]) {
                Ok(fd) => fd,
                Err(_) => {
                    restore();
                    return out;
                }
            }
        }
        Err(_) => {
            restore();
            return out;
        }
    };
    let dir_s = dir.to_string_lossy();
    if crate::idmap::move_mount_fd_to_path(tmpfs.as_fd(), dir_s.as_ref()).is_err() {
        restore();
        return out;
    }

    let Ok(devs_fd) = rfs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        restore();
        return out;
    };

    for (i, d) in devices.iter().enumerate() {
        let path = d.path.as_deref().unwrap_or("");
        if path.is_empty() {
            continue;
        }
        let ty = d.r#type.as_deref().unwrap_or("c");
        let kind = match ty.chars().next().unwrap_or('c') {
            'b' => DevKind::Block,
            'p' => DevKind::Fifo,
            _ => DevKind::Char,
        };
        let name = i.to_string();
        let mode = d.file_mode.unwrap_or(0o666);
        let file_type = file_type_for(kind);
        let dev = if kind == DevKind::Fifo {
            0
        } else {
            rfs::makedev(d.major.unwrap_or(0) as u32, d.minor.unwrap_or(0) as u32)
        };
        let mode_bits = Mode::from_bits_truncate(mode);
        if rfs::mknodat(&devs_fd, name.as_str(), file_type, mode_bits, dev).is_err() {
            continue;
        }
        let host_uid = crate::userns::get_id_in_user_namespace(d.uid.unwrap_or(0), uid_maps, true);
        let host_gid = crate::userns::get_id_in_user_namespace(d.gid.unwrap_or(0), gid_maps, false);
        let _ = rfs::chownat(
            &devs_fd,
            name.as_str(),
            Some(Uid::from_raw(host_uid)),
            Some(Gid::from_raw(host_gid)),
            AtFlags::empty(),
        );
        let node = dir.join(&name);
        let node_s = node.to_string_lossy();
        if let Ok(fd) = open_tree(None, node_s.as_ref(), OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC) {
            out[i] = Some(fd);
        }
    }

    restore();
    out
}

#[cfg(not(target_os = "linux"))]
pub fn prepare_oci_dev_fds(
    _has_userns: bool,
    _staging_dir: Option<&Path>,
    devices: &[LinuxDevice],
    _uid_maps: Option<&[crun_oci_spec::IdMapping]>,
    _gid_maps: Option<&[crun_oci_spec::IdMapping]>,
    _mount_label: Option<&str>,
    _context_type: Option<&str>,
) -> Vec<Option<OwnedFd>> {
    let mut out = Vec::with_capacity(devices.len());
    out.resize_with(devices.len(), || None);
    out
}

/// C `libcrun_create_dev` `srcfd` path: `mount_setattr` + `move_mount` onto dest.
#[cfg(target_os = "linux")]
fn try_move_preopened_dev(rootfs: &Path, rel: &str, srcfd: &OwnedFd) -> bool {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::mount::{MoveMountFlags, move_mount};

    let mode0755 = Mode::from_bits_truncate(0o755);
    let Ok(root_fd) = open(
        rootfs,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    let root_s = rootfs.to_string_lossy();
    if crun_utils::safe_ensure_file_at(&root_fd, root_s.as_ref(), rel, mode0755).is_err() {
        return false;
    }
    let target = rootfs.join(rel);
    let Ok(dest) = open(&target, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()) else {
        return false;
    };
    let target_s = target.to_string_lossy();
    if crate::remount::do_mount_setattr(
        false,
        target_s.as_ref(),
        srcfd.as_fd(),
        0,
        ms::NOSUID | ms::NOEXEC,
    )
    .is_err()
    {
        return false;
    }
    move_mount(
        srcfd.as_fd(),
        "",
        dest.as_fd(),
        "",
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
    )
    .is_ok()
}

/// Prefer bind from host; fall back to `mknod`. Match C `mknod_and_set_attrs`
/// conflict checks when the path already exists.
#[cfg(target_os = "linux")]
fn create_one(
    rootfs: &Path,
    spec: &DeviceSpec<'_>,
    src_fd: Option<&OwnedFd>,
) -> Result<(), DeviceError> {
    use libcrun_sys::rustix::fs::{
        self as rfs, AtFlags, CWD, FileType, Gid, Mode, Uid, major, minor,
    };
    use std::os::unix::fs::PermissionsExt;

    let rel = spec.rel_path.trim_start_matches('/');
    let target = rootfs.join(rel);
    let mode0755 = Mode::from_bits_truncate(0o755);
    if let Some(parent) = Path::new(rel).parent() {
        let p = parent.to_string_lossy();
        if !p.is_empty() {
            crun_utils::safe_ensure_directory_under(rootfs, &p, mode0755)
                .map_err(|e| DeviceError::Message(e.to_string()))?;
        }
    }

    // C `libcrun_create_dev`: `srcfd` move_mount only under the binds branch
    // (userns). Non-bind keeps mknod / EEXIST mode so OCI `fileMode` wins.
    if spec.prefer_bind {
        if let Some(fd) = src_fd
            && try_move_preopened_dev(rootfs, rel, fd)
        {
            return Ok(());
        }
        if Path::new(spec.host_path).exists() {
            if !target.exists() {
                let root_fd = rfs::open(
                    rootfs,
                    rfs::OFlags::RDONLY | rfs::OFlags::DIRECTORY | rfs::OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    DeviceError::Message(format!(
                        "open `{}`: {}",
                        rootfs.display(),
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                let root_s = rootfs.to_string_lossy();
                crun_utils::safe_ensure_file_at(&root_fd, root_s.as_ref(), rel, mode0755)
                    .map_err(|e| DeviceError::Message(e.to_string()))?;
            }
            let opts = ParsedMountOptions {
                flags: ms::BIND | ms::PRIVATE | ms::NOSUID | ms::NOEXEC,
                ..ParsedMountOptions::default()
            };
            if mount_bind(spec.host_path, &target.to_string_lossy(), &opts).is_ok() {
                return Ok(());
            }
        } else if let Ok(tmp) = precreate_host_device(spec) {
            if !target.exists() {
                // Destination must exist for bind (file or fifo).
                if spec.kind == DevKind::Fifo {
                    let _ = rfs::mknodat(
                        CWD,
                        target.as_os_str(),
                        FileType::Fifo,
                        Mode::from_bits_truncate(0o600),
                        0,
                    );
                } else {
                    let root_fd = rfs::open(
                        rootfs,
                        rfs::OFlags::RDONLY | rfs::OFlags::DIRECTORY | rfs::OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        DeviceError::Message(format!(
                            "open `{}`: {}",
                            rootfs.display(),
                            crun_utils::errno_message(e.raw_os_error())
                        ))
                    })?;
                    let root_s = rootfs.to_string_lossy();
                    let _ =
                        crun_utils::safe_ensure_file_at(&root_fd, root_s.as_ref(), rel, mode0755);
                }
            }
            let opts = ParsedMountOptions {
                flags: ms::BIND | ms::PRIVATE | ms::NOSUID | ms::NOEXEC,
                ..ParsedMountOptions::default()
            };
            if mount_bind(&tmp, &target.to_string_lossy(), &opts).is_ok() {
                let _ = fs::remove_file(&tmp);
                return Ok(());
            }
            let _ = fs::remove_file(&tmp);
        }
    }

    let expected = file_type_for(spec.kind);
    let file_type = expected;
    let dev = if spec.kind == DevKind::Fifo {
        0
    } else {
        rfs::makedev(spec.major, spec.minor)
    };
    let mode_bits = Mode::from_bits_truncate(spec.mode);
    let exists = target.exists();
    if !exists {
        // C `make_device`: `mknodat `%s``.
        rfs::mknodat(CWD, target.as_os_str(), file_type, mode_bits, dev).map_err(|e| {
            DeviceError::Message(format!(
                "mknodat `{}`: {}",
                target.display(),
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }

    let st = rfs::statat(CWD, target.as_os_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
        let what = if exists { "existing" } else { "new" };
        DeviceError::Message(format!(
            "fstat {what} device `{}`: {}",
            target.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let got = FileType::from_raw_mode(st.st_mode);
    if got != expected {
        let what = if exists { "existing" } else { "new" };
        return Err(DeviceError::Message(format!(
            "{what} device `{}` has incorrect file type {:#o}, expected {:#o}",
            spec.rel_path,
            st.st_mode & 0o170000,
            match expected {
                FileType::BlockDevice => 0o60000,
                FileType::CharacterDevice => 0o20000,
                FileType::Fifo => 0o10000,
                _ => 0,
            }
        )));
    }
    if spec.kind != DevKind::Fifo {
        let got_maj = major(st.st_rdev);
        let got_min = minor(st.st_rdev);
        if got_maj != spec.major || got_min != spec.minor {
            let what = if exists { "existing" } else { "new" };
            return Err(DeviceError::Message(format!(
                "{what} device `{}` has incorrect major:minor {got_maj}:{got_min}, expected {}:{}",
                spec.rel_path, spec.major, spec.minor
            )));
        }
    }

    // Leave the existing inode's mode and owner as is (C).
    if exists {
        return Ok(());
    }

    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(spec.mode));
    if spec.uid.is_some() || spec.gid.is_some() {
        let uid = spec.uid.map(Uid::from_raw);
        let gid = spec.gid.map(Gid::from_raw);
        let _ = rfs::chownat(CWD, target.as_os_str(), uid, gid, AtFlags::SYMLINK_NOFOLLOW);
    }
    Ok(())
}

/// Open `rootfs/dev` without following a symlink that escapes the rootfs.
///
/// Uses `openat2(RESOLVE_IN_ROOT)` like C `safe_openat` — allows crossing the
/// usual tmpfs mount on `/dev`, but rejects absolute symlinks leaving rootfs.
#[cfg(target_os = "linux")]
fn open_dev_dir(rootfs: &Path) -> Result<libcrun_sys::rustix::fd::OwnedFd, DeviceError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::io::Errno;

    let root_fd = open(
        rootfs,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        DeviceError::Message(format!(
            "open `{}`: {}",
            rootfs.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // Create `dev` if missing (mkdirat does not follow a final-component symlink).
    match libcrun_sys::rustix::fs::mkdirat(&root_fd, "dev", Mode::from_bits_truncate(0o755)) {
        Ok(()) => {}
        Err(e) if e == Errno::EXIST => {}
        Err(e) => {
            return Err(DeviceError::Message(format!(
                "mkdir `dev`: {}",
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    }

    let root_s = rootfs.to_string_lossy();
    crun_utils::safe_openat(
        &root_fd,
        Some(root_s.as_ref()),
        "dev",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        let msg = e
            .raw_os_error()
            .map(crun_utils::errno_message)
            .unwrap_or_else(|| e.to_string());
        DeviceError::Message(format!("open `dev`: {msg}"))
    })
}

/// C `symlinks[]` under `/dev` (including forced `ptmx` with EBUSY umount peel).
#[cfg(target_os = "linux")]
fn create_dev_symlinks(devfd: impl std::os::fd::AsFd) -> Result<(), DeviceError> {
    use std::os::fd::{AsFd, AsRawFd};

    use libcrun_sys::rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::mount::{UnmountFlags, unmount};

    const LINKS: &[(&str, &str, bool)] = &[
        ("/proc/self/fd", "fd", false),
        ("/proc/self/fd/0", "stdin", false),
        ("/proc/self/fd/1", "stdout", false),
        ("/proc/self/fd/2", "stderr", false),
        ("/proc/kcore", "core", false),
        ("pts/ptmx", "ptmx", true),
    ];

    for &(target, name, force) in LINKS {
        loop {
            match libcrun_sys::rustix::fs::symlinkat(target, &devfd, name) {
                Ok(()) => break,
                Err(e) if e == Errno::EXIST && !force => break,
                Err(e) if e == Errno::EXIST && force => {
                    // C: unlink; on EISDIR use AT_REMOVEDIR; on EBUSY peel
                    // a covering mount via `/proc/self/fd/<tfd>` then retry.
                    match unlinkat(&devfd, name, AtFlags::empty()) {
                        Ok(()) => continue,
                        Err(ue) if ue == Errno::ISDIR => {
                            match unlinkat(&devfd, name, AtFlags::REMOVEDIR) {
                                Ok(()) => continue,
                                Err(ue2) if ue2 == Errno::BUSY => {}
                                Err(ue2) => {
                                    return Err(DeviceError::Message(format!(
                                        "symlinkat `/dev/{name}`: {e} (unlink: {ue2})"
                                    )));
                                }
                            }
                        }
                        Err(ue) if ue == Errno::BUSY => {}
                        Err(ue) => {
                            return Err(DeviceError::Message(format!(
                                "symlinkat `/dev/{name}`: {e} (unlink: {ue})"
                            )));
                        }
                    }
                    if let Ok(tfd) = openat(
                        &devfd,
                        name,
                        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                        Mode::empty(),
                    ) {
                        let procpath = format!("/proc/self/fd/{}", tfd.as_raw_fd());
                        let _ = unmount(procpath.as_str(), UnmountFlags::DETACH);
                        let _ = tfd.as_fd();
                        continue;
                    }
                    return Err(DeviceError::Message(format!(
                        "symlinkat `/dev/{name}`: {e}"
                    )));
                }
                Err(e) => {
                    return Err(DeviceError::Message(format!(
                        "symlinkat `/dev/{name}`: {e}"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// C `create_file_if_missing_at(devfd, "console", …)` — `O_NOFOLLOW` so a
/// symlink cannot escape the rootfs.
#[cfg(target_os = "linux")]
fn create_console_placeholder(devfd: impl std::os::fd::AsFd) -> Result<(), DeviceError> {
    use libcrun_sys::rustix::fs::Mode;
    crun_utils::create_file_if_missing_at(&devfd, "console", Mode::from_bits_truncate(0o620))
        .map_err(|e| DeviceError::Message(e.to_string()))
}

/// Create the default `/dev/*` nodes under `rootfs` (bind preferred in user ns).
///
/// `needed_fds` are optional host `open_tree` fds from [`preopen_needed_devs`]
/// (consumed on successful `move_mount`).
#[cfg(target_os = "linux")]
pub fn create_default_devices(
    rootfs: &Path,
    prefer_bind: bool,
    needed_fds: &mut [Option<OwnedFd>],
) -> Result<(), DeviceError> {
    let _devfd = open_dev_dir(rootfs)?;
    for (i, d) in NEEDED.iter().enumerate() {
        let src = if i < needed_fds.len() {
            needed_fds[i].take()
        } else {
            None
        };
        create_one(
            rootfs,
            &DeviceSpec {
                host_path: d.path,
                rel_path: d.path,
                kind: DevKind::Char,
                major: d.major,
                minor: d.minor,
                mode: d.mode,
                uid: None,
                gid: None,
                prefer_bind,
            },
            src.as_ref(),
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn create_default_devices(
    _rootfs: &Path,
    _prefer_bind: bool,
    _needed_fds: &mut [Option<OwnedFd>],
) -> Result<(), DeviceError> {
    Ok(())
}

/// Precreate OCI devices on the host (before entering a userns). C
/// `precreate_device` — nodes are later bind-mounted into the container.
/// Ownership uses C `get_id_in_user_namespace` against the container maps.
#[cfg(target_os = "linux")]
pub fn precreate_oci_devices_to_dir(
    dir: &Path,
    devices: &[LinuxDevice],
    uid_maps: Option<&[crun_oci_spec::IdMapping]>,
    gid_maps: Option<&[crun_oci_spec::IdMapping]>,
) -> Result<(), DeviceError> {
    fs::create_dir_all(dir).map_err(|e| {
        DeviceError::Message(format!(
            "mkdir `{}`: {}",
            dir.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    for (i, d) in devices.iter().enumerate() {
        let path = d
            .path
            .as_deref()
            .ok_or_else(|| DeviceError::Message("device path is empty".into()))?;
        if path.is_empty() {
            return Err(DeviceError::Message("device path is empty".into()));
        }
        let ty = d.r#type.as_deref().unwrap_or("c");
        let kind = match ty.chars().next().unwrap_or('c') {
            'b' => DevKind::Block,
            'p' => DevKind::Fifo,
            _ => DevKind::Char,
        };
        let host_uid = crate::userns::get_id_in_user_namespace(d.uid.unwrap_or(0), uid_maps, true);
        let host_gid = crate::userns::get_id_in_user_namespace(d.gid.unwrap_or(0), gid_maps, false);
        let spec = DeviceSpec {
            host_path: path,
            rel_path: path,
            kind,
            major: d.major.unwrap_or(0) as u32,
            minor: d.minor.unwrap_or(0) as u32,
            mode: d.file_mode.unwrap_or(0o666),
            uid: Some(host_uid),
            gid: Some(host_gid),
            prefer_bind: false,
        };
        // C `precreate_device` failures are ignored per device (`continue`): a
        // rootless runtime cannot mknod, and the later setup falls back to
        // bind-mounting the host node.
        let node_path = dir.join(i.to_string());
        if precreate_host_device_at(&node_path, &spec).is_err() {
            let _ = fs::remove_file(&node_path);
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn precreate_oci_devices_to_dir(
    _dir: &Path,
    _devices: &[LinuxDevice],
    _uid_maps: Option<&[crun_oci_spec::IdMapping]>,
    _gid_maps: Option<&[crun_oci_spec::IdMapping]>,
) -> Result<(), DeviceError> {
    Ok(())
}

/// Create OCI `linux.devices` entries under `rootfs`.
///
/// When `precreated_dir` is set (parent-built nodes for userns), bind from
/// `{precreated_dir}/{index}` instead of mknod inside the userns.
/// `oci_fds` are optional parent SCM `open_tree` fds (consumed on success).
#[cfg(target_os = "linux")]
pub fn create_oci_devices(
    rootfs: &Path,
    devices: &[LinuxDevice],
    prefer_bind: bool,
    precreated_dir: Option<&Path>,
    oci_fds: &mut [Option<OwnedFd>],
) -> Result<(), DeviceError> {
    for (i, d) in devices.iter().enumerate() {
        let path = d
            .path
            .as_deref()
            .ok_or_else(|| DeviceError::Message("device path is empty".into()))?;
        if path.is_empty() {
            return Err(DeviceError::Message("device path is empty".into()));
        }
        // C `consume_trailing_slashes`.
        let path = crun_utils::consume_trailing_slashes(path);
        let ty = d.r#type.as_deref().unwrap_or("c");
        let kind = match ty.chars().next().unwrap_or('c') {
            'b' => DevKind::Block,
            'p' => DevKind::Fifo,
            _ => DevKind::Char,
        };
        let major = d.major.unwrap_or(0) as u32;
        let minor = d.minor.unwrap_or(0) as u32;
        let mode = d.file_mode.unwrap_or(0o666);
        let src = if i < oci_fds.len() {
            oci_fds[i].take()
        } else {
            None
        };
        let precreated = precreated_dir.map(|d| d.join(i.to_string()));
        let host_bind = precreated
            .as_ref()
            .filter(|p| p.exists())
            .map(|p| p.to_string_lossy().into_owned());
        let host_path = host_bind.as_deref().unwrap_or(path);
        create_one(
            rootfs,
            &DeviceSpec {
                host_path,
                rel_path: path,
                kind,
                major,
                minor,
                mode,
                uid: d.uid,
                gid: d.gid,
                prefer_bind: prefer_bind || host_bind.is_some(),
            },
            src.as_ref(),
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn create_oci_devices(
    _rootfs: &Path,
    _devices: &[LinuxDevice],
    _prefer_bind: bool,
    _precreated_dir: Option<&Path>,
    _oci_fds: &mut [Option<OwnedFd>],
) -> Result<(), DeviceError> {
    Err(DeviceError::Message("devices require Linux".into()))
}

/// True when `destination` is `/dev` (C `path_is_slash_dev`).
///
/// Leading slashes are ignored; only trailing slashes may follow `dev`.
pub fn path_is_slash_dev(destination: &str) -> bool {
    // C `path_is_slash_dev` via `consume_slashes`.
    let path = crun_utils::consume_slashes(destination);
    let Some(rest) = path.strip_prefix("dev") else {
        return false;
    };
    rest.bytes().all(|b| b == b'/')
}

/// Default + OCI devices + `/dev` symlinks (and optional `console` placeholder).
///
/// When `mount_dev_from_host` is set (OCI bind-mounts `/dev`), skip creating
/// nodes — matching C `create_missing_devs` gated on `mount_dev_from_host`.
/// `needed_fds` / `oci_fds` are optional host `open_tree` fds (needed defaults
/// and OCI `linux.devices` SCM).
#[allow(clippy::too_many_arguments)]
pub fn setup_devices(
    rootfs: &Path,
    oci_devices: Option<&[LinuxDevice]>,
    prefer_bind: bool,
    precreated_dir: Option<&Path>,
    mount_dev_from_host: bool,
    wants_terminal: bool,
    needed_fds: &mut [Option<OwnedFd>],
    oci_fds: &mut [Option<OwnedFd>],
) -> Result<(), DeviceError> {
    if mount_dev_from_host {
        return Ok(());
    }
    // C `create_missing_devs`: OCI devices first, then the default set so an
    // OCI `/dev/null` with a custom mode is not overwritten by the default.
    if let Some(devs) = oci_devices {
        create_oci_devices(rootfs, devs, prefer_bind, precreated_dir, oci_fds)?;
    }
    create_default_devices(rootfs, prefer_bind, needed_fds)?;
    #[cfg(target_os = "linux")]
    {
        let devfd = open_dev_dir(rootfs)?;
        create_dev_symlinks(&devfd)?;
        if wants_terminal {
            create_console_placeholder(&devfd)?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = wants_terminal;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_is_slash_dev_cases() {
        // Mirrors `tests/tests_libcrun_utils.c` test_path_is_slash_dev.
        assert!(path_is_slash_dev("/dev"));
        assert!(path_is_slash_dev("/dev//"));
        assert!(path_is_slash_dev("///dev///"));
        assert!(path_is_slash_dev("/dev/"));
        assert!(path_is_slash_dev("dev"));
        assert!(path_is_slash_dev("dev////"));
        assert!(!path_is_slash_dev("dev////foo"));
        assert!(!path_is_slash_dev("/dev/foo"));
        assert!(!path_is_slash_dev("/dev/foo/"));
        assert!(!path_is_slash_dev("/dev/foo/bar"));
        assert!(!path_is_slash_dev("///dev/foo//bar"));
        assert!(!path_is_slash_dev("///dev/foo/////"));
    }
}
