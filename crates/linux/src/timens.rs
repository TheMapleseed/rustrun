//! Time-namespace offset setup (`/proc/self/timens_offsets`).

use std::fs::OpenOptions;
use std::io::Write;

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

/// Write OCI `linux.timeOffsets` into `/proc/self/timens_offsets`.
///
/// Must run after the time namespace is created/unshared, and the offsets file
/// should be opened before dropping dumpable if in a user namespace (caller
/// responsibility for that ordering when needed).
pub fn apply_time_offsets(offsets: &LinuxTimeOffsets) -> Result<(), TimensError> {
    let path = "/proc/self/timens_offsets";
    let mut f = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| TimensError::Message(format!("open `{path}`: {e}")))?;
    if let Some(ref boot) = offsets.boottime {
        let line = format!(
            "boottime {} {}",
            boot.secs.unwrap_or(0),
            boot.nanosecs.unwrap_or(0)
        );
        f.write_all(line.as_bytes())
            .map_err(|e| TimensError::Message(format!("write `{path}`: {e}")))?;
    }
    if let Some(ref mono) = offsets.monotonic {
        let line = format!(
            "monotonic {} {}",
            mono.secs.unwrap_or(0),
            mono.nanosecs.unwrap_or(0)
        );
        f.write_all(line.as_bytes())
            .map_err(|e| TimensError::Message(format!("write `{path}`: {e}")))?;
    }
    Ok(())
}
