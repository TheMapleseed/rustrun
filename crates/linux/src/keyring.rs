//! Session keyring for the container init process.

#[derive(Debug)]
pub enum KeyringError {
    Message(String),
}

impl std::fmt::Display for KeyringError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyringError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for KeyringError {}

/// Create/join a session keyring named `name` (container id).
///
/// Best-effort: missing `keyctl` (`ENOSYS`) is ignored with a warning, matching C.
#[cfg(target_os = "linux")]
pub fn create_keyring(name: Option<&str>, selinux_label: Option<&str>) -> Result<(), KeyringError> {
    if let Some(label) = selinux_label
        && let Ok(()) = std::fs::write("/proc/self/attr/keycreate", label.as_bytes())
    {
        // label applied; reset below after join.
    }

    match libcrun_sys::keyctl_join_session_keyring(name) {
        Ok(_) => {}
        Err(e) if e == libcrun_sys::rustix::io::Errno::NOSYS => {
            // Match C `libcrun_warning` text exactly.
            eprintln!("could not create a new keyring: keyctl_join is not supported");
        }
        Err(e) => {
            return Err(KeyringError::Message(format!(
                "join keyctl `{}`: {}",
                name.unwrap_or(""),
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    }

    if selinux_label.is_some() {
        let _ = std::fs::write("/proc/self/attr/keycreate", b"");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn create_keyring(
    _name: Option<&str>,
    _selinux_label: Option<&str>,
) -> Result<(), KeyringError> {
    Ok(())
}
