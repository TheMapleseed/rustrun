//! SELinux / AppArmor label application (best-effort file writes).

use std::fs;
use std::io::Write;
use std::path::Path;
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

fn write_attr(path: &Path, value: &str) -> Result<(), LsmError> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| LsmError::Message(format!("open `{}`: {e}", path.display())))?;
    f.write_all(value.as_bytes())
        .map_err(|e| LsmError::Message(format!("write `{}`: {e}", path.display())))?;
    Ok(())
}

/// Set the process SELinux label (`/proc/self/attr/current` or `exec`).
pub fn set_selinux_label(process: &Process, for_exec: bool) -> Result<(), LsmError> {
    let Some(ref label) = process.selinux_label else {
        return Ok(());
    };
    if label.is_empty() {
        return Ok(());
    }
    let path = if for_exec {
        Path::new("/proc/self/attr/exec")
    } else {
        Path::new("/proc/self/attr/current")
    };
    if !path.exists() {
        return Ok(());
    }
    write_attr(path, label)
}

/// Set the AppArmor profile via `/proc/self/attr/apparmor/exec` (or legacy path).
pub fn set_apparmor_profile(process: &Process) -> Result<(), LsmError> {
    let Some(ref profile) = process.apparmor_profile else {
        return Ok(());
    };
    if profile.is_empty() {
        return Ok(());
    }
    let payload = if profile.starts_with("changeprofile ") || profile.starts_with("setprofile ") {
        profile.clone()
    } else {
        format!("changeprofile {profile}")
    };
    for path in [
        Path::new("/proc/self/attr/apparmor/exec"),
        Path::new("/proc/self/attr/exec"),
    ] {
        if path.exists() {
            return write_attr(path, &payload);
        }
    }
    Ok(())
}

/// Apply both LSM labels from an OCI process (non-fatal if LSM unavailable).
pub fn apply_process_lsm(process: &Process) -> Result<(), LsmError> {
    set_selinux_label(process, true)?;
    set_apparmor_profile(process)?;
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
}
