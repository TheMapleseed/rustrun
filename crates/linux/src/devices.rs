//! Create container `/dev` nodes (default set + OCI `linux.devices`).

use std::path::Path;

#[cfg(target_os = "linux")]
use std::fs;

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
        fs::create_dir_all(parent)
            .map_err(|e| DeviceError::Message(format!("mkdir `{}`: {e}", parent.display())))?;
    }
    let _ = fs::remove_file(path);
    let file_type = file_type_for(spec.kind);
    let dev = if spec.kind == DevKind::Fifo {
        0
    } else {
        rfs::makedev(spec.major, spec.minor)
    };
    let mode_bits = Mode::from_bits_truncate(spec.mode);
    rfs::mknodat(CWD, path.as_os_str(), file_type, mode_bits, dev)
        .map_err(|e| DeviceError::Message(format!("mknod host `{}`: {e}", path.display())))?;
    // mknod is umask-affected; force the requested mode (C fchmod after mknod).
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(spec.mode))
        .map_err(|e| DeviceError::Message(format!("chmod host `{}`: {e}", path.display())))?;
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
    fs::create_dir_all(&dir)
        .map_err(|e| DeviceError::Message(format!("mkdir `{}`: {e}", dir.display())))?;
    precreate_host_device_at(&dir.join("node"), spec)
}

/// Prefer bind from host; fall back to `mknod`. Match C `mknod_and_set_attrs`
/// conflict checks when the path already exists.
#[cfg(target_os = "linux")]
fn create_one(rootfs: &Path, spec: &DeviceSpec<'_>) -> Result<(), DeviceError> {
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

    // C `precreate_device` + bind: in a userns, mknod inside the container
    // rootfs fails with EPERM, so create the node on the host and bind it in.
    if spec.prefer_bind {
        if Path::new(spec.host_path).exists() {
            if !target.exists() {
                let root_fd = rfs::open(
                    rootfs,
                    rfs::OFlags::RDONLY | rfs::OFlags::DIRECTORY | rfs::OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| DeviceError::Message(format!("open rootfs: {e}")))?;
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
                    .map_err(|e| DeviceError::Message(format!("open rootfs: {e}")))?;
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
        rfs::mknodat(CWD, target.as_os_str(), file_type, mode_bits, dev)
            .map_err(|e| DeviceError::Message(format!("mknod `{}`: {e}", target.display())))?;
    }

    let st = rfs::statat(CWD, target.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| DeviceError::Message(format!("stat `{}`: {e}", target.display())))?;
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
    .map_err(|e| DeviceError::Message(format!("open rootfs `{}`: {e}", rootfs.display())))?;

    // Create `dev` if missing (mkdirat does not follow a final-component symlink).
    match libcrun_sys::rustix::fs::mkdirat(&root_fd, "dev", Mode::from_bits_truncate(0o755)) {
        Ok(()) => {}
        Err(e) if e == Errno::EXIST => {}
        Err(e) => {
            return Err(DeviceError::Message(format!("mkdir `dev`: {e}")));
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
    .map_err(|e| DeviceError::Message(format!("open `dev`: {e}")))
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
#[cfg(target_os = "linux")]
pub fn create_default_devices(rootfs: &Path, prefer_bind: bool) -> Result<(), DeviceError> {
    let _devfd = open_dev_dir(rootfs)?;
    for d in NEEDED {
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
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn create_default_devices(_rootfs: &Path, _prefer_bind: bool) -> Result<(), DeviceError> {
    Ok(())
}

/// Precreate OCI devices on the host (before entering a userns). C
/// `precreate_device` — nodes are later bind-mounted into the container.
#[cfg(target_os = "linux")]
pub fn precreate_oci_devices_to_dir(
    dir: &Path,
    devices: &[LinuxDevice],
) -> Result<(), DeviceError> {
    fs::create_dir_all(dir)
        .map_err(|e| DeviceError::Message(format!("mkdir `{}`: {e}", dir.display())))?;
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
        let spec = DeviceSpec {
            host_path: path,
            rel_path: path,
            kind,
            major: d.major.unwrap_or(0) as u32,
            minor: d.minor.unwrap_or(0) as u32,
            mode: d.file_mode.unwrap_or(0o666),
            uid: d.uid,
            gid: d.gid,
            prefer_bind: false,
        };
        let node = precreate_host_device_at(&dir.join(i.to_string()), &spec)?;
        let _ = node;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn precreate_oci_devices_to_dir(
    _dir: &Path,
    _devices: &[LinuxDevice],
) -> Result<(), DeviceError> {
    Ok(())
}

/// Create OCI `linux.devices` entries under `rootfs`.
///
/// When `precreated_dir` is set (parent-built nodes for userns), bind from
/// `{precreated_dir}/{index}` instead of mknod inside the userns.
#[cfg(target_os = "linux")]
pub fn create_oci_devices(
    rootfs: &Path,
    devices: &[LinuxDevice],
    prefer_bind: bool,
    precreated_dir: Option<&Path>,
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
pub fn setup_devices(
    rootfs: &Path,
    oci_devices: Option<&[LinuxDevice]>,
    prefer_bind: bool,
    precreated_dir: Option<&Path>,
    mount_dev_from_host: bool,
    wants_terminal: bool,
) -> Result<(), DeviceError> {
    if mount_dev_from_host {
        return Ok(());
    }
    // C `create_missing_devs`: OCI devices first, then the default set so an
    // OCI `/dev/null` with a custom mode is not overwritten by the default.
    if let Some(devs) = oci_devices {
        create_oci_devices(rootfs, devs, prefer_bind, precreated_dir)?;
    }
    create_default_devices(rootfs, prefer_bind)?;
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
