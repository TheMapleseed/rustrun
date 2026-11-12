//! Time-namespace offset setup (`/proc/self/timens_offsets`).

use std::os::fd::{AsFd, OwnedFd};

use crun_oci_spec::LinuxTimeOffsets;

#[derive(Debug)]
pub enum TimensError {
    Message(String),
}

impl std::fmt::Display for TimensError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TimensError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for TimensError {}

/// Open `/proc/self/timens_offsets` for writing (C `libcrun_open_proc_file`).
///
/// Must run before switching to user-namespace credentials: after
/// `set_id_init` the process is not dumpable and host-root owns its `/proc`
/// files, so a later open fails. Permission to write offsets is checked
/// against the opener's credentials at open time.
#[cfg(target_os = "linux")]
pub fn open_timens_offsets() -> Result<OwnedFd, TimensError> {
    use libcrun_sys::open_proc_file;
    use libcrun_sys::rustix::fs::OFlags;

    // C `libcrun_open_proc_file` → `openat `/proc/%s``.
    open_proc_file("self/timens_offsets", OFlags::WRONLY).map_err(|e| {
        TimensError::Message(format!(
            "openat `/proc/self/timens_offsets`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(target_os = "linux"))]
pub fn open_timens_offsets() -> Result<OwnedFd, TimensError> {
    Err(TimensError::Message(
        "time namespace offsets require Linux".into(),
    ))
}

/// Write OCI `linux.timeOffsets` to a previously opened `timens_offsets` fd.
///
/// Call after the time namespace is created/unshared (or joined). Offsets
/// apply to the time namespace the process creates for its children at write.
pub fn write_time_offsets(fd: impl AsFd, offsets: &LinuxTimeOffsets) -> Result<(), TimensError> {
    use libcrun_sys::rustix::io::write;

    if let Some(ref boot) = offsets.boottime {
        let line = format!(
            "boottime {} {}",
            boot.secs.unwrap_or(0),
            boot.nanosecs.unwrap_or(0)
        );
        write(fd.as_fd(), line.as_bytes()).map_err(|e| {
            TimensError::Message(format!(
                "write `/proc/self/timens_offsets`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    if let Some(ref mono) = offsets.monotonic {
        let line = format!(
            "monotonic {} {}",
            mono.secs.unwrap_or(0),
            mono.nanosecs.unwrap_or(0)
        );
        write(fd.as_fd(), line.as_bytes()).map_err(|e| {
            TimensError::Message(format!(
                "write `/proc/self/timens_offsets`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    Ok(())
}

/// Open then write OCI `linux.timeOffsets` (convenience when ordering is already correct).
pub fn apply_time_offsets(offsets: &LinuxTimeOffsets) -> Result<(), TimensError> {
    let fd = open_timens_offsets()?;
    write_time_offsets(fd, offsets)
}
