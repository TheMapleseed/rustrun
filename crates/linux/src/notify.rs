//! Host-side systemd-style notify socket (`NOTIFY_SOCKET`).

use std::fs;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum NotifyError {
    Message(String),
}

impl std::fmt::Display for NotifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotifyError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for NotifyError {}

/// Paths for the host listen socket and the path exposed inside the container.
#[derive(Debug, Clone)]
pub struct NotifySocket {
    /// Absolute path of the listening datagram socket on the host.
    pub host_path: PathBuf,
    /// Value for `NOTIFY_SOCKET` seen by the container (usually same host path
    /// bind-mounted, or a path under the state dir).
    pub container_env: String,
}

/// Create a Unix datagram socket at `state_dir/notify/notify` for READY=1.
pub fn create_notify_socket(state_dir: &Path) -> Result<(NotifySocket, UnixDatagram), NotifyError> {
    let dir = state_dir.join("notify");
    fs::create_dir_all(&dir).map_err(|e| {
        NotifyError::Message(format!(
            "mkdir `{}`: {}",
            dir.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let host_path = dir.join("notify");
    let _ = fs::remove_file(&host_path);
    let sock = UnixDatagram::bind(&host_path).map_err(|e| {
        NotifyError::Message(format!(
            "bind notify socket: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&host_path, fs::Permissions::from_mode(0o777));
    }
    let container_env = host_path.to_string_lossy().into_owned();
    Ok((
        NotifySocket {
            host_path,
            container_env,
        },
        sock,
    ))
}

/// Read one datagram and return true if it contains `READY=1`.
///
/// Non-blocking sockets return `Ok(false)` on `WouldBlock`.
pub fn recv_ready(sock: &UnixDatagram) -> Result<bool, NotifyError> {
    let mut buf = [0_u8; 4096];
    let n = match sock.recv(&mut buf) {
        Ok(n) => n,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return Ok(false),
        Err(e) => {
            return Err(NotifyError::Message(format!(
                "recvfrom notify socket: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )));
        }
    };
    let msg = std::str::from_utf8(&buf[..n]).unwrap_or("");
    Ok(msg.lines().any(|l| l == "READY=1"))
}

/// Best-effort forward of a notify payload to the host `$NOTIFY_SOCKET`
/// (C `send_sd_notify` without linking libsystemd).
///
/// Supports filesystem paths and, on Linux, abstract sockets (`@name`).
pub fn send_sd_notify(msg: &str) {
    let Ok(path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    #[cfg(target_os = "linux")]
    if let Some(name) = path.strip_prefix('@') {
        use libcrun_sys::rustix::net::{
            AddressFamily, SendFlags, SocketAddrUnix, SocketType, sendto, socket,
        };
        let Ok(sock) = socket(AddressFamily::UNIX, SocketType::DGRAM, None) else {
            return;
        };
        let Ok(addr) = SocketAddrUnix::new_abstract_name(name.as_bytes()) else {
            return;
        };
        let _ = sendto(&sock, msg.as_bytes(), SendFlags::empty(), &addr);
        return;
    }
    #[cfg(not(target_os = "linux"))]
    if path.starts_with('@') {
        return;
    }
    let Ok(sock) = UnixDatagram::unbound() else {
        return;
    };
    let _ = sock.send_to(msg.as_bytes(), path.as_str());
}

/// Wait up to `timeout` for a `READY=1` datagram (polls every 50ms).
pub fn wait_ready(sock: &UnixDatagram, timeout: std::time::Duration) -> Result<(), NotifyError> {
    sock.set_nonblocking(true).map_err(|e| {
        NotifyError::Message(format!(
            "fcntl: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let deadline = std::time::Instant::now() + timeout;
    let mut buf = [0_u8; 4096];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                let msg = std::str::from_utf8(&buf[..n]).unwrap_or("");
                if msg.lines().any(|l| l == "READY=1") {
                    let _ = sock.set_nonblocking(false);
                    return Ok(());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                let _ = sock.set_nonblocking(false);
                return Err(NotifyError::Message(format!(
                    "recvfrom notify socket: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                )));
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = sock.set_nonblocking(false);
            return Err(NotifyError::Message(
                "timed out waiting for READY=1 on notify socket".into(),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
