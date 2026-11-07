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
struct DeviceSpec<'a> {
    host_path: &'a str,
    rel_path: &'a str,
    is_block: bool,
    major: u32,
    minor: u32,
    mode: u32,
    prefer_bind: bool,
}

#[cfg(target_os = "linux")]
fn ensure_parent(path: &Path) -> Result<(), DeviceError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| DeviceError::Message(format!("mkdir `{}`: {e}", parent.display())))?;
    }
    Ok(())
}

/// Prefer bind from host; fall back to `mknod`.
#[cfg(target_os = "linux")]
fn create_one(rootfs: &Path, spec: &DeviceSpec<'_>) -> Result<(), DeviceError> {
    use libcrun_sys::rustix::fs::{self as rfs, CWD, FileType, Mode};
    use std::os::unix::fs::PermissionsExt;

    let target = rootfs.join(spec.rel_path.trim_start_matches('/'));
    ensure_parent(&target)?;

    if spec.prefer_bind && Path::new(spec.host_path).exists() {
        if !target.exists() {
            fs::File::create(&target)
                .map_err(|e| DeviceError::Message(format!("create `{}`: {e}", target.display())))?;
        }
        let opts = ParsedMountOptions {
            flags: ms::BIND | ms::PRIVATE | ms::NOSUID | ms::NOEXEC,
            ..ParsedMountOptions::default()
        };
        if mount_bind(spec.host_path, &target.to_string_lossy(), &opts).is_ok() {
            return Ok(());
        }
    }

    let file_type = if spec.is_block {
        FileType::BlockDevice
    } else {
        FileType::CharacterDevice
    };
    let dev = rfs::makedev(spec.major, spec.minor);
    let mode_bits = Mode::from_bits_truncate(spec.mode);
    let _ = fs::remove_file(&target);
    rfs::mknodat(CWD, target.as_os_str(), file_type, mode_bits, dev)
        .map_err(|e| DeviceError::Message(format!("mknod `{}`: {e}", target.display())))?;
    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(spec.mode));
    Ok(())
}

/// Create the default `/dev/*` nodes under `rootfs` (bind preferred in user ns).
#[cfg(target_os = "linux")]
pub fn create_default_devices(rootfs: &Path, prefer_bind: bool) -> Result<(), DeviceError> {
    let dev = rootfs.join("dev");
    fs::create_dir_all(&dev)
        .map_err(|e| DeviceError::Message(format!("mkdir `{}`: {e}", dev.display())))?;
    for d in NEEDED {
        let _ = create_one(
            rootfs,
            &DeviceSpec {
                host_path: d.path,
                rel_path: d.path,
                is_block: false,
                major: d.major,
                minor: d.minor,
                mode: d.mode,
                prefer_bind,
            },
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn create_default_devices(_rootfs: &Path, _prefer_bind: bool) -> Result<(), DeviceError> {
    Ok(())
}

/// Create OCI `linux.devices` entries under `rootfs`.
#[cfg(target_os = "linux")]
pub fn create_oci_devices(
    rootfs: &Path,
    devices: &[LinuxDevice],
    prefer_bind: bool,
) -> Result<(), DeviceError> {
    for d in devices {
        let path = d
            .path
            .as_deref()
            .ok_or_else(|| DeviceError::Message("device path is empty".into()))?;
        if path.is_empty() {
            return Err(DeviceError::Message("device path is empty".into()));
        }
        let ty = d.r#type.as_deref().unwrap_or("c");
        let is_block = ty.starts_with('b');
        let major = d.major.unwrap_or(0) as u32;
        let minor = d.minor.unwrap_or(0) as u32;
        let mode = d.file_mode.unwrap_or(0o666);
        create_one(
            rootfs,
            &DeviceSpec {
                host_path: path,
                rel_path: path,
                is_block,
                major,
                minor,
                mode,
                prefer_bind,
            },
        )?;
        {
            use libcrun_sys::rustix::fs::{self as rfs, AtFlags, CWD, Gid, Uid};
            let target = rootfs.join(path.trim_start_matches('/'));
            let uid = d.uid.map(Uid::from_raw);
            let gid = d.gid.map(Gid::from_raw);
            if uid.is_some() || gid.is_some() {
                let _ = rfs::chownat(CWD, target.as_os_str(), uid, gid, AtFlags::SYMLINK_NOFOLLOW);
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn create_oci_devices(
    _rootfs: &Path,
    _devices: &[LinuxDevice],
    _prefer_bind: bool,
) -> Result<(), DeviceError> {
    Err(DeviceError::Message("devices require Linux".into()))
}

/// Default + OCI devices.
pub fn setup_devices(
    rootfs: &Path,
    oci_devices: Option<&[LinuxDevice]>,
    prefer_bind: bool,
) -> Result<(), DeviceError> {
    create_default_devices(rootfs, prefer_bind)?;
    if let Some(devs) = oci_devices {
        create_oci_devices(rootfs, devs, prefer_bind)?;
    }
    Ok(())
}
