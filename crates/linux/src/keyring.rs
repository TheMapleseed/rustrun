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

/// Create/join a session keyring named `name` (container id), labelled with
/// `selinux_label` (C `libcrun_create_keyring`).
///
/// The label goes through a procfs-verified `self/attr/keycreate` fd; only a
/// missing attribute file (no LSM support) is ignored. Missing `keyctl`
/// (`ENOSYS`) is ignored with a warning, matching C.
#[cfg(target_os = "linux")]
pub fn create_keyring(name: Option<&str>, selinux_label: Option<&str>) -> Result<(), KeyringError> {
    use libcrun_sys::rustix::fs::OFlags;
    use libcrun_sys::rustix::io::{Errno, write};

    let mut labelfd = None;
    if let Some(label) = selinux_label {
        match libcrun_sys::open_proc_file("self/attr/keycreate", OFlags::WRONLY) {
            Ok(fd) => {
                libcrun_sys::check_proc_super_magic(&fd).map_err(|_| {
                    KeyringError::Message(
                        "the file `self/attr/keycreate` is not on a `procfs` file system".into(),
                    )
                })?;
                write(&fd, label.as_bytes()).map_err(|e| {
                    KeyringError::Message(format!(
                        "write to `/proc/self/attr/keycreate`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                labelfd = Some(fd);
            }
            Err(e) if e == Errno::NOENT => {}
            Err(e) => {
                return Err(KeyringError::Message(format!(
                    "open `/proc/self/attr/keycreate`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    }

    let ret = match libcrun_sys::keyctl_join_session_keyring(name) {
        Ok(_) => Ok(()),
        Err(e) if e == Errno::NOSYS => {
            // Match C `libcrun_warning` text exactly.
            eprintln!("could not create a new keyring: keyctl_join is not supported");
            Ok(())
        }
        Err(e) => Err(KeyringError::Message(format!(
            "join keyctl `{}`: {}",
            name.unwrap_or(""),
            crun_utils::errno_message(e.raw_os_error())
        ))),
    };

    // Best effort attempt to reset the SELinux label used for new keyrings (C).
    if let Some(fd) = labelfd {
        let _ = write(&fd, b"");
    }
    ret
}

#[cfg(not(target_os = "linux"))]
pub fn create_keyring(
    _name: Option<&str>,
    _selinux_label: Option<&str>,
) -> Result<(), KeyringError> {
    Ok(())
}
