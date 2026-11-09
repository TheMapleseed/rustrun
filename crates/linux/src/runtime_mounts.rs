//! Runtime mounts into a live container (`crun mounts add|remove`).

use crun_oci_spec::Mount;

#[derive(Debug)]
pub enum RuntimeMountError {
    Message(String),
}

impl std::fmt::Display for RuntimeMountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuntimeMountError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for RuntimeMountError {}

/// Apply mounts inside the mount namespace of `pid` (absolute destinations).
#[cfg(target_os = "linux")]
pub fn make_runtime_mounts(pid: i32, mounts: &[Mount]) -> Result<(), RuntimeMountError> {
    run_in_mount_ns(pid, || {
        for m in mounts {
            apply_absolute_mount(m)?;
        }
        Ok(())
    })
}

/// Unmount destinations inside the mount namespace of `pid`.
#[cfg(target_os = "linux")]
pub fn destroy_runtime_mounts(pid: i32, mounts: &[Mount]) -> Result<(), RuntimeMountError> {
    run_in_mount_ns(pid, || {
        for m in mounts {
            let dest = m.destination.as_deref().unwrap_or("/");
            let _ = libcrun_sys::rustix::mount::unmount(
                dest,
                libcrun_sys::rustix::mount::UnmountFlags::DETACH,
            );
        }
        Ok(())
    })
}

/// Ensure each mount has at least the requested RO/NOSUID/NODEV/NOEXEC flags
/// (C `libcrun_restrict_mounts_in_container`).
#[cfg(target_os = "linux")]
pub fn restrict_mounts_in_container(pid: i32, mounts: &[Mount]) -> Result<(), RuntimeMountError> {
    use crate::mount_flags::{ms, parse_mount_options};
    use libcrun_sys::{MOUNT_ATTR_RDONLY, MountAttr, mount_setattr};
    use std::os::fd::AsFd;
    use std::path::Path;

    run_in_mount_ns(pid, || {
        for m in mounts {
            let dest = m.destination.as_deref().unwrap_or("/");
            let options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
            let want = options.flags & (ms::RDONLY | ms::NOSUID | ms::NODEV | ms::NOEXEC);
            if want == 0 {
                continue;
            }
            if !Path::new(dest).exists() {
                continue;
            }
            if let Ok(fd) = libcrun_sys::rustix::fs::open(
                dest,
                libcrun_sys::rustix::fs::OFlags::PATH | libcrun_sys::rustix::fs::OFlags::CLOEXEC,
                libcrun_sys::rustix::fs::Mode::empty(),
            ) {
                let mut attr = MountAttr::default();
                if want & ms::RDONLY != 0 {
                    attr.attr_set |= MOUNT_ATTR_RDONLY;
                }
                if mount_setattr(fd.as_fd(), false, &attr).is_ok() && want == ms::RDONLY {
                    continue;
                }
            }
            let remount = crate::mount_flags::ParsedMountOptions {
                flags: ms::BIND | ms::REMOUNT | want,
                ..Default::default()
            };
            let _ = crate::mount::mount_bind(dest, dest, &remount);
        }
        Ok(())
    })
}

#[cfg(not(target_os = "linux"))]
pub fn restrict_mounts_in_container(_pid: i32, _mounts: &[Mount]) -> Result<(), RuntimeMountError> {
    Err(RuntimeMountError::Message(
        "restrict_mounts requires Linux".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn make_runtime_mounts(_pid: i32, _mounts: &[Mount]) -> Result<(), RuntimeMountError> {
    Err(RuntimeMountError::Message(
        "runtime mounts require Linux".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn destroy_runtime_mounts(_pid: i32, _mounts: &[Mount]) -> Result<(), RuntimeMountError> {
    Err(RuntimeMountError::Message(
        "runtime mounts require Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
fn apply_absolute_mount(m: &Mount) -> Result<(), RuntimeMountError> {
    use std::path::Path;

    use crate::mount::{mount_bind, mount_fs};
    use crate::mount_flags::{ms, parse_mount_options};

    let dest = m.destination.as_deref().unwrap_or("/");
    let options = parse_mount_options(m.options.as_deref().unwrap_or(&[]));
    let fstype = m.r#type.as_deref().unwrap_or("");
    let source = m.source.as_deref().unwrap_or("");
    let bind = options.flags & ms::BIND != 0 || fstype == "bind";

    if !Path::new(dest).exists() {
        if let Some(parent) = Path::new(dest).parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                RuntimeMountError::Message(format!("mkdir `{}`: {e}", parent.display()))
            })?;
        }
        if bind && Path::new(source).is_file() {
            let _ = std::fs::File::create(dest);
        } else {
            std::fs::create_dir_all(dest)
                .map_err(|e| RuntimeMountError::Message(format!("mkdir `{dest}`: {e}")))?;
        }
    }

    if bind {
        if source.is_empty() {
            return Err(RuntimeMountError::Message(format!(
                "bind mount `{dest}` missing source"
            )));
        }
        mount_bind(source, dest, &options)
            .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
    } else {
        let fs = if fstype.is_empty() { "tmpfs" } else { fstype };
        let src = if source.is_empty() { fs } else { source };
        mount_fs(src, dest, fs, &options).map_err(|e| RuntimeMountError::Message(e.to_string()))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_in_mount_ns<F>(pid: i32, f: F) -> Result<(), RuntimeMountError>
where
    F: FnOnce() -> Result<(), RuntimeMountError>,
{
    use std::path::Path;

    use libcrun_sys::rustix::process::{WaitOptions, waitpid};
    use libcrun_sys::{ForkResult, fork};

    use crate::namespace::{NamespaceSpec, clone_flags, enter_namespace_paths};

    let ns_path = format!("/proc/{pid}/ns/mnt");
    if !Path::new(&ns_path).exists() {
        return Err(RuntimeMountError::Message(format!(
            "mount namespace not found for pid {pid}"
        )));
    }

    match fork().map_err(|e| RuntimeMountError::Message(format!("fork: {e}")))? {
        ForkResult::Parent(child) => loop {
            match waitpid(Some(child), WaitOptions::empty()) {
                Ok(Some((_pid, status))) => {
                    if let Some(code) = status.exit_status() {
                        if code == 0 {
                            return Ok(());
                        }
                        return Err(RuntimeMountError::Message(format!(
                            "mount helper exited with status {code}"
                        )));
                    }
                    if let Some(sig) = status.terminating_signal() {
                        return Err(RuntimeMountError::Message(format!(
                            "mount helper killed by signal {sig}"
                        )));
                    }
                    return Ok(());
                }
                Ok(None) => continue,
                Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => continue,
                Err(e) => {
                    return Err(RuntimeMountError::Message(format!("waitpid: {e}")));
                }
            }
        },
        ForkResult::Child => {
            let result = (|| -> Result<(), RuntimeMountError> {
                let specs = [NamespaceSpec {
                    type_name: "mount".into(),
                    flags: clone_flags::NEWNS,
                    path: Some(ns_path),
                }];
                enter_namespace_paths(&specs)
                    .map_err(|e| RuntimeMountError::Message(e.to_string()))?;
                f()
            })();
            match result {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    eprintln!("crun-rs mounts helper: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}
