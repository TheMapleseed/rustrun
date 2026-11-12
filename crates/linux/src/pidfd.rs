//! `run.oci.pidfd_receiver` annotation — send a pidfd over a Unix socket.

use std::collections::HashMap;

#[derive(Debug)]
pub enum PidfdError {
    Message(String),
}

impl std::fmt::Display for PidfdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PidfdError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for PidfdError {}

/// If annotations contain `run.oci.pidfd_receiver`, open a pidfd for `pid`
/// and send it to that Unix socket path.
#[cfg(target_os = "linux")]
pub fn handle_pidfd_receiver(
    pid: i32,
    annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<(), PidfdError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    let Some(ann) = annotations else {
        return Ok(());
    };
    let Some(Some(path)) = ann.get("run.oci.pidfd_receiver") else {
        return Ok(());
    };
    if path.is_empty() {
        return Ok(());
    }
    let pidfd = libcrun_sys::pidfd_open(pid, 0).map_err(|e| {
        PidfdError::Message(format!(
            "pidfd_open: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let stream = UnixStream::connect(path).map_err(|e| {
        PidfdError::Message(format!(
            "connect socket to `{path}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    libcrun_sys::send_fd_as(&stream, pidfd.as_raw_fd(), &[]).map_err(|e| {
        PidfdError::Message(format!(
            "sendmsg: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn handle_pidfd_receiver(
    _pid: i32,
    _annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<(), PidfdError> {
    Ok(())
}
