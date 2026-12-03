//! SELinux / AppArmor label application (C `utils.c` LSM helpers).

use std::fs;
use std::io::Read;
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

static SELINUX_ENABLED: OnceLock<bool> = OnceLock::new();
static APPARMOR_ENABLED: OnceLock<bool> = OnceLock::new();

/// C `libcrun_initialize_selinux`: SELinux is enabled when the verified
/// procfs `mounts` mentions `selinux`.
fn detect_selinux() -> Result<bool, LsmError> {
    #[cfg(target_os = "linux")]
    {
        let fd = open_verified_proc("mounts", libcrun_sys::rustix::fs::OFlags::RDONLY)?;
        let mut out = String::new();
        fs::File::from(fd).read_to_string(&mut out).map_err(|e| {
            LsmError::Message(format!(
                "read from `mounts`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        Ok(out.contains("selinux"))
    }
    #[cfg(not(target_os = "linux"))]
    Ok(false)
}

/// C `libcrun_initialize_apparmor`: a missing parameter file means disabled.
fn detect_apparmor() -> Result<bool, LsmError> {
    const PATH: &str = "/sys/module/apparmor/parameters/enabled";
    match fs::File::open(PATH) {
        Ok(mut f) => {
            let mut buf = [0_u8; 1];
            let n = f.read(&mut buf).unwrap_or(0);
            Ok(n > 0 && buf[0] == b'Y')
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(LsmError::Message(format!(
            "open `{PATH}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))),
    }
}

/// C `initialize_security` LSM part: must run on the host before the
/// container's mounts and `pivot_root` (or before joining it for exec), so the
/// detection never looks at the container's view of `/proc` or `/sys`.
/// AppArmor is only probed when the process asks for a profile.
pub fn initialize_security(process: Option<&Process>) -> Result<(), LsmError> {
    let Some(process) = process else {
        return Ok(());
    };
    if process.apparmor_profile.is_some() && APPARMOR_ENABLED.get().is_none() {
        let enabled = detect_apparmor()?;
        let _ = APPARMOR_ENABLED.set(enabled);
    }
    if SELINUX_ENABLED.get().is_none() {
        let enabled = detect_selinux()?;
        let _ = SELINUX_ENABLED.set(enabled);
    }
    Ok(())
}

/// C `libcrun_is_selinux_enabled`. Uses the value from
/// [`initialize_security`]; callers outside container setup detect on first
/// use (a detection error counts as disabled there).
pub fn is_selinux_enabled() -> bool {
    *SELINUX_ENABLED.get_or_init(|| detect_selinux().unwrap_or(false))
}

/// C `libcrun_is_apparmor_enabled`; see [`is_selinux_enabled`].
pub fn is_apparmor_enabled() -> bool {
    *APPARMOR_ENABLED.get_or_init(|| detect_apparmor().unwrap_or(false))
}

/// C `libcrun_open_proc_file` + `check_proc_super_magic`.
#[cfg(target_os = "linux")]
fn open_verified_proc(
    path: &str,
    flags: libcrun_sys::rustix::fs::OFlags,
) -> Result<std::os::fd::OwnedFd, LsmError> {
    let fd = libcrun_sys::open_proc_file(path, flags).map_err(|e| {
        LsmError::Message(format!(
            "open `/proc/{path}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    libcrun_sys::check_proc_super_magic(&fd).map_err(|_| {
        LsmError::Message(format!(
            "the file `{path}` is not on a `procfs` file system"
        ))
    })?;
    Ok(fd)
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

/// C `lsm_attr_path`: `thread-self/attr/<lsm>/<fname>` when the scoped
/// interface exists, else `thread-self/attr/<fname>` (relative to procfs).
#[cfg(target_os = "linux")]
fn lsm_attr_path(lsm: Option<&str>, fname: &str) -> Result<String, LsmError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, openat};
    use libcrun_sys::rustix::io::Errno;

    let attr_dir = open_verified_proc("thread-self/attr", OFlags::DIRECTORY | OFlags::PATH)?;
    if let Some(lsm) = lsm {
        match openat(
            &attr_dir,
            lsm,
            OFlags::DIRECTORY | OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(_) => return Ok(format!("thread-self/attr/{lsm}/{fname}")),
            Err(e) if e == Errno::NOENT => {}
            Err(e) => {
                return Err(LsmError::Message(format!(
                    "open `/proc/thread-self/attr/{lsm}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    }
    Ok(format!("thread-self/attr/{fname}"))
}

/// C `set_security_attr`: write `data` to the LSM attribute through a
/// procfs-verified fd. A missing attribute file is an error.
#[cfg(target_os = "linux")]
fn set_security_attr(lsm: Option<&str>, fname: &str, data: &str) -> Result<(), LsmError> {
    use libcrun_sys::rustix::fs::OFlags;
    use libcrun_sys::rustix::io::{Errno, write};

    let path = lsm_attr_path(lsm, fname)?;
    let fd = open_verified_proc(&path, OFlags::WRONLY)?;
    loop {
        match write(&fd, data.as_bytes()) {
            Ok(_) => return Ok(()),
            Err(e) if e == Errno::INTR => continue,
            // ENOENT from an AppArmor write: the profile ("<op> <profile>") is unknown.
            Err(e) if e == Errno::NOENT && lsm == Some("apparmor") => {
                let profile = data.split_once(' ').map_or(data, |(_, p)| p);
                return Err(LsmError::Message(format!(
                    "apply apparmor profile `{profile}`: profile not loaded"
                )));
            }
            Err(e) => {
                return Err(LsmError::Message(format!(
                    "write to file `{path}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn set_security_attr(_lsm: Option<&str>, _fname: &str, _data: &str) -> Result<(), LsmError> {
    Err(LsmError::Message("LSM labels require Linux".into()))
}

/// C `is_current_process_confined` — `true` unless the AppArmor `current`
/// attribute is exactly `unconfined` (optionally followed by a delimiter).
#[cfg(target_os = "linux")]
fn is_current_process_confined() -> Result<bool, LsmError> {
    use libcrun_sys::rustix::fs::OFlags;
    use libcrun_sys::rustix::io::{Errno, read};

    const UNCONFINED: &[u8] = b"unconfined";
    let path = lsm_attr_path(Some("apparmor"), "current")?;
    let fd = open_verified_proc(&path, OFlags::RDONLY)?;
    let mut buf = [0_u8; UNCONFINED.len() + 1];
    let n = loop {
        match read(&fd, &mut buf) {
            Ok(n) => break n,
            Err(e) if e == Errno::INTR => continue,
            Err(e) => {
                return Err(LsmError::Message(format!(
                    "read from `{path}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    };
    if n < UNCONFINED.len() || buf[..UNCONFINED.len()] != *UNCONFINED {
        return Ok(true);
    }
    Ok(!(n == UNCONFINED.len() || buf[UNCONFINED.len()] == b'\n' || buf[UNCONFINED.len()] == b' '))
}

#[cfg(not(target_os = "linux"))]
fn is_current_process_confined() -> Result<bool, LsmError> {
    Ok(true)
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
    set_security_attr(None, if now { "current" } else { "exec" }, label)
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
    // C: the confinement probe runs (and can fail) whenever AppArmor is on.
    let confined = is_current_process_confined()?;
    let op = if no_new_privileges && confined {
        "stack"
    } else if now {
        "changeprofile"
    } else {
        "exec"
    };
    let payload = format!("{op} {profile}");
    set_security_attr(
        Some("apparmor"),
        if now { "current" } else { "exec" },
        &payload,
    )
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
