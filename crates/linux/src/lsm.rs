//! SELinux / AppArmor label application (C `utils.c` LSM helpers).

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crun_oci_spec::Process;

#[derive(Debug)]
pub enum LsmError {
    Message(String),
}

impl std::fmt::Display for LsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LsmError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for LsmError {}

/// C `libcrun_initialize_selinux` / `libcrun_is_selinux_enabled`: true when
/// `/proc/self/mounts` mentions `selinux` (cached).
pub fn is_selinux_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        fs::read_to_string("/proc/self/mounts")
            .map(|s| s.contains("selinux"))
            .unwrap_or(false)
    })
}

/// C `libcrun_initialize_apparmor` / `libcrun_is_apparmor_enabled`.
pub fn is_apparmor_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(
        || match fs::read("/sys/module/apparmor/parameters/enabled") {
            Ok(buf) => buf.first().copied() == Some(b'Y'),
            Err(_) => false,
        },
    )
}

/// C `get_mount_label_how` / LABEL_* for mount labeling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountLabelHow {
    /// proc/sysfs — no label.
    None,
    /// Classic mount data / fsopen context.
    Mount,
    /// mqueue — `security.selinux` xattr after mount.
    Xattr,
}

/// C `get_mount_label_how`.
pub fn get_mount_label_how(fstype: &str) -> MountLabelHow {
    match fstype {
        "proc" | "sysfs" => MountLabelHow::None,
        "mqueue" => MountLabelHow::Xattr,
        _ => MountLabelHow::Mount,
    }
}

/// C `add_selinux_mount_label`: append `context_type="label"` to mount data
/// when SELinux is enabled and `label` is non-empty; otherwise return `data`.
pub fn add_selinux_mount_label(
    data: Option<&str>,
    label: Option<&str>,
    context_type: &str,
) -> String {
    let data = data.unwrap_or("");
    let label = label.unwrap_or("");
    if !label.is_empty() && is_selinux_enabled() {
        if data.is_empty() {
            format!("{context_type}=\"{label}\"")
        } else {
            format!("{data},{context_type}=\"{label}\"")
        }
    } else {
        data.to_string()
    }
}

/// C `apply_selinux_xattr` — best-effort `security.selinux` on a mount target.
pub fn apply_selinux_xattr(target: &str, label: Option<&str>) {
    let Some(label) = label.filter(|l| !l.is_empty()) else {
        return;
    };
    if !is_selinux_enabled() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use libcrun_sys::rustix::fs::{XattrFlags, setxattr};
        let _ = setxattr(
            target,
            "security.selinux",
            label.as_bytes(),
            XattrFlags::empty(),
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (target, label);
}

/// Resolve `/proc/self/attr/...` path preferring the scoped LSM interface
/// (C `lsm_attr_path` with `thread-self` ≈ `self` for the current thread).
fn attr_path(lsm: Option<&str>, fname: &str) -> PathBuf {
    if let Some(lsm) = lsm {
        let scoped = PathBuf::from(format!("/proc/self/attr/{lsm}/{fname}"));
        if scoped.exists() {
            return scoped;
        }
    }
    PathBuf::from(format!("/proc/self/attr/{fname}"))
}

fn write_attr(path: &Path, value: &str, apparmor_profile: Option<&str>) -> Result<(), LsmError> {
    let mut f = match fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(LsmError::Message(format!(
                "open `{}`: {}",
                path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            )));
        }
    };
    match f.write_all(value.as_bytes()) {
        Ok(()) => Ok(()),
        // ENOENT from AppArmor write means the named profile is not loaded.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(profile) = apparmor_profile {
                Err(LsmError::Message(format!(
                    "apply apparmor profile `{profile}`: profile not loaded"
                )))
            } else {
                Err(LsmError::Message(format!(
                    "write to file `{}`: {}",
                    path.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                )))
            }
        }
        Err(e) => Err(LsmError::Message(format!(
            "write to file `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))),
    }
}

/// C `is_current_process_confined` — `true` when AppArmor current ≠ unconfined.
fn is_current_process_confined() -> bool {
    const UNCONFINED: &[u8] = b"unconfined";
    let path = attr_path(Some("apparmor"), "current");
    let Ok(mut f) = fs::File::open(&path) else {
        // Missing attr → treat as confined (safe default, C fails hard).
        return true;
    };
    let mut buf = [0_u8; UNCONFINED.len() + 1];
    let Ok(n) = f.read(&mut buf) else {
        return true;
    };
    if n < UNCONFINED.len() || buf[..UNCONFINED.len()] != *UNCONFINED {
        return true;
    }
    if n == UNCONFINED.len() || buf[UNCONFINED.len()] == b'\n' || buf[UNCONFINED.len()] == b' ' {
        return false;
    }
    true
}

/// Set the process SELinux label (C `set_selinux_label`).
///
/// `now == true` writes `current`; otherwise writes `exec` for the next execve.
pub fn set_selinux_label(process: &Process, now: bool) -> Result<(), LsmError> {
    let Some(ref label) = process.selinux_label else {
        return Ok(());
    };
    if label.is_empty() || !is_selinux_enabled() {
        return Ok(());
    }
    let fname = if now { "current" } else { "exec" };
    let path = attr_path(None, fname);
    write_attr(&path, label, None)
}

/// Set the AppArmor profile (C `set_apparmor_profile`).
///
/// Operation is `stack` when `no_new_privileges` and already confined, else
/// `changeprofile` when `now`, else `exec`.
pub fn set_apparmor_profile(process: &Process, now: bool) -> Result<(), LsmError> {
    let Some(ref profile) = process.apparmor_profile else {
        return Ok(());
    };
    if profile.is_empty() || !is_apparmor_enabled() {
        return Ok(());
    }
    let no_new_privileges = process.no_new_privileges.unwrap_or(false);
    let op = if no_new_privileges && is_current_process_confined() {
        "stack"
    } else if now {
        "changeprofile"
    } else {
        "exec"
    };
    let payload = format!("{op} {profile}");
    let fname = if now { "current" } else { "exec" };
    let path = attr_path(Some("apparmor"), fname);
    write_attr(&path, &payload, Some(profile))
}

/// Apply both LSM labels from an OCI process.
///
/// `now` matches C `libcrun_set_*` (`false` = next exec; `true` = immediate,
/// used for custom handlers).
pub fn apply_process_lsm(process: &Process, now: bool) -> Result<(), LsmError> {
    set_selinux_label(process, now)?;
    set_apparmor_profile(process, now)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_selinux_mount_label_shapes() {
        if is_selinux_enabled() {
            assert_eq!(
                add_selinux_mount_label(None, Some("system_u:object_r:s0"), "context"),
                "context=\"system_u:object_r:s0\""
            );
            assert_eq!(
                add_selinux_mount_label(Some("size=64k"), Some("l"), "context"),
                "size=64k,context=\"l\""
            );
        } else {
            assert_eq!(
                add_selinux_mount_label(Some("size=64k"), Some("l"), "context"),
                "size=64k"
            );
            assert_eq!(add_selinux_mount_label(None, Some("l"), "context"), "");
        }
        // Empty label never appends.
        assert_eq!(
            add_selinux_mount_label(Some("mode=755"), Some(""), "context"),
            "mode=755"
        );
    }

    #[test]
    fn mount_label_how_by_fstype() {
        assert_eq!(get_mount_label_how("proc"), MountLabelHow::None);
        assert_eq!(get_mount_label_how("sysfs"), MountLabelHow::None);
        assert_eq!(get_mount_label_how("mqueue"), MountLabelHow::Xattr);
        assert_eq!(get_mount_label_how("tmpfs"), MountLabelHow::Mount);
        assert_eq!(get_mount_label_how("bind"), MountLabelHow::Mount);
    }

    #[test]
    fn apparmor_op_selection() {
        // Without a live AppArmor kernel module these no-op; exercise the
        // enabled gate and empty-profile path.
        let mut proc = Process {
            apparmor_profile: Some(String::new()),
            no_new_privileges: Some(true),
            ..Process::default()
        };
        assert!(set_apparmor_profile(&proc, false).is_ok());
        proc.apparmor_profile = None;
        assert!(set_apparmor_profile(&proc, true).is_ok());
    }
}
