//! OCI namespace name → clone/unshare flags (C `libcrun_find_namespace`).

/// Raw `CLONE_NEW*` values (Linux `<sched.h>` / `linux/sched.h`).
pub mod clone_flags {
    pub const NEWNS: u64 = 0x0002_0000;
    pub const NEWCGROUP: u64 = 0x0200_0000;
    pub const NEWUTS: u64 = 0x0400_0000;
    pub const NEWIPC: u64 = 0x0800_0000;
    pub const NEWUSER: u64 = 0x1000_0000;
    pub const NEWPID: u64 = 0x2000_0000;
    pub const NEWNET: u64 = 0x4000_0000;
    pub const NEWTIME: u64 = 0x0000_0080;
}

#[derive(Debug)]
pub enum NamespaceError {
    Unknown(String),
    Io(String),
    Message(String),
}

impl std::fmt::Display for NamespaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NamespaceError::Unknown(n) => write!(f, "unknown namespace type `{n}`"),
            NamespaceError::Io(e) => write!(f, "{e}"),
            NamespaceError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for NamespaceError {}

/// Map OCI `linux.namespaces[].type` to CLONE_NEW* bits.
pub fn find_namespace(name: &str) -> Result<u64, NamespaceError> {
    match name {
        "mount" => Ok(clone_flags::NEWNS),
        "network" => Ok(clone_flags::NEWNET),
        "ipc" => Ok(clone_flags::NEWIPC),
        "pid" => Ok(clone_flags::NEWPID),
        "uts" => Ok(clone_flags::NEWUTS),
        "user" => Ok(clone_flags::NEWUSER),
        "cgroup" => Ok(clone_flags::NEWCGROUP),
        "time" => Ok(clone_flags::NEWTIME),
        other => Err(NamespaceError::Unknown(other.to_string())),
    }
}

/// One OCI namespace entry after validation.
#[derive(Debug, Clone)]
pub struct NamespaceSpec {
    pub type_name: String,
    pub flags: u64,
    /// Join an existing ns via path (`/proc/.../ns/...`); `None` → create new.
    pub path: Option<String>,
}

/// Parse OCI linux.namespaces into a plan (new vs join).
pub fn plan_namespaces(
    entries: &[crun_oci_spec::LinuxNamespace],
) -> Result<(u64, Vec<NamespaceSpec>), NamespaceError> {
    let mut flags = 0_u64;
    let mut specs = Vec::new();
    for ns in entries {
        let Some(ref type_name) = ns.r#type else {
            continue;
        };
        let f = find_namespace(type_name)?;
        let path = ns.path.clone().filter(|p| !p.is_empty());
        if path.is_none() {
            flags |= f;
        }
        specs.push(NamespaceSpec {
            type_name: type_name.clone(),
            flags: f,
            path,
        });
    }
    Ok((flags, specs))
}

/// Map an OCI namespace type name to rustix's `setns` kind.
#[cfg(target_os = "linux")]
fn link_ns_type(
    type_name: &str,
) -> Result<libcrun_sys::rustix::thread::LinkNameSpaceType, NamespaceError> {
    use libcrun_sys::rustix::thread::LinkNameSpaceType;
    match type_name {
        "mount" => Ok(LinkNameSpaceType::Mount),
        "network" => Ok(LinkNameSpaceType::Network),
        "ipc" => Ok(LinkNameSpaceType::InterProcessCommunication),
        "pid" => Ok(LinkNameSpaceType::ProcessID),
        "uts" => Ok(LinkNameSpaceType::HostNameAndNISDomainName),
        "user" => Ok(LinkNameSpaceType::User),
        "cgroup" => Ok(LinkNameSpaceType::ControlGroup),
        "time" => Ok(LinkNameSpaceType::Time),
        other => Err(NamespaceError::Unknown(other.to_string())),
    }
}

/// Enter namespaces that have an explicit path (`setns`).
#[cfg(target_os = "linux")]
pub fn enter_namespace_paths(specs: &[NamespaceSpec]) -> Result<(), NamespaceError> {
    use std::fs::File;
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::thread::move_into_link_name_space;

    // C opens every target first, then joins the user namespace before any
    // other one (the other namespaces are owned by it, so a rootless process
    // only has the privilege to enter them once it is inside the userns).
    let mut opened: Vec<(&NamespaceSpec, &str, File)> = Vec::new();
    for ns in specs {
        let Some(ref path) = ns.path else {
            continue;
        };
        let file = File::open(path).map_err(|e| {
            NamespaceError::Message(format!(
                "open `{path}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        opened.push((ns, path.as_str(), file));
    }
    opened.sort_by_key(|(ns, _, _)| ns.type_name != "user");
    for (ns, path, file) in &opened {
        let kind = link_ns_type(&ns.type_name)?;
        // C join-by-path: `setns `<path>``.
        move_into_link_name_space(file.as_fd(), Some(kind)).map_err(|e| {
            NamespaceError::Message(format!(
                "setns `{path}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    Ok(())
}

/// `setns` using already-opened namespace fds (kept across pivot/chroot).
#[cfg(target_os = "linux")]
pub fn enter_namespace_fds(fds: &[(String, std::fs::File)]) -> Result<(), NamespaceError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::thread::move_into_link_name_space;

    for (type_name, file) in fds {
        let kind = link_ns_type(type_name)?;
        move_into_link_name_space(file.as_fd(), Some(kind)).map_err(|e| {
            NamespaceError::Message(format!(
                "setns `{type_name}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn enter_namespace_fds(_fds: &[(String, std::fs::File)]) -> Result<(), NamespaceError> {
    Err(NamespaceError::Message(
        "namespace enter requires Linux".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn enter_namespace_paths(_specs: &[NamespaceSpec]) -> Result<(), NamespaceError> {
    Err(NamespaceError::Message(
        "namespace enter requires Linux".into(),
    ))
}

/// `setns` into the namespaces of an existing process (`/proc/<pid>/ns/*`).
///
/// Matches C `join_process_namespaces`: open every ns file that exists, re-check
/// [`crun_status::check_pid_valid_result`] before joining (PID reuse window),
/// join non-user first then user (two passes), then a third pass that ignores
/// `EINVAL`. Non-`EINVAL` failures are fatal only when that namespace type was
/// requested in the container config (`configured_types`).
///
/// When `status` is `Some`, also tries C `try_setns_with_pidfd` first unless
/// `has_explicit_ns_path` is set.
#[cfg(target_os = "linux")]
pub fn join_process_namespaces(
    pid: i32,
    configured_types: &[String],
    status: Option<&crun_status::StatusFile>,
    has_explicit_ns_path: bool,
) -> Result<(), NamespaceError> {
    use std::fs::File;
    use std::os::fd::AsFd;

    use crun_status::check_pid_valid_result;
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::thread::move_into_link_name_space;

    /// Pair is `(OCI type name, /proc/<pid>/ns/FILE)`. Order matches C
    /// `namespaces[]` in `linux.c`.
    const JOIN_NS_TYPES: &[(&str, &str)] = &[
        ("mount", "mnt"),
        ("network", "net"),
        ("ipc", "ipc"),
        ("pid", "pid"),
        ("uts", "uts"),
        ("user", "user"),
        ("cgroup", "cgroup"),
        ("time", "time"),
    ];

    if let Some(st) = status
        && !has_explicit_ns_path
        && try_setns_with_pidfd(pid, st)?
    {
        return Ok(());
    }

    let mut fds: Vec<(String, Option<File>)> = Vec::new();
    for (type_name, ns_file) in JOIN_NS_TYPES {
        let path = format!("/proc/{pid}/ns/{ns_file}");
        if !std::path::Path::new(&path).exists() {
            fds.push(((*type_name).to_string(), None));
            continue;
        }
        match File::open(&path) {
            Ok(f) => fds.push(((*type_name).to_string(), Some(f))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fds.push(((*type_name).to_string(), None));
            }
            Err(e) => {
                return Err(NamespaceError::Message(format!(
                    "open namespace `{path}`: {e}"
                )));
            }
        }
    }
    if fds.iter().all(|(_, f)| f.is_none()) {
        return Err(NamespaceError::Message(format!(
            "no namespaces found for pid {pid}"
        )));
    }

    // C: validate after open, before any setns — pid may have been reused.
    if let Some(st) = status {
        match check_pid_valid_result(st) {
            Ok(true) => {}
            Ok(false) => {
                return Err(NamespaceError::Message(
                    "container process not found, the pid was reused".into(),
                ));
            }
            Err(e) => return Err(NamespaceError::Message(e.to_string())),
        }
    }

    let configured: std::collections::HashSet<&str> =
        configured_types.iter().map(String::as_str).collect();

    let try_setns = |type_name: &str, file: &File| -> Result<(), Errno> {
        let kind = link_ns_type(type_name).map_err(|_| Errno::INVAL)?;
        move_into_link_name_space(file.as_fd(), Some(kind))
    };

    let mut joined = vec![false; fds.len()];

    // Pass 1: every ns except user.
    for (i, (type_name, file)) in fds.iter().enumerate() {
        if type_name == "user" {
            continue;
        }
        let Some(f) = file else {
            continue;
        };
        if try_setns(type_name, f).is_ok() {
            joined[i] = true;
        }
    }
    // Pass 2: remaining (including user).
    for (i, (type_name, file)) in fds.iter().enumerate() {
        if joined[i] {
            continue;
        }
        let Some(f) = file else {
            continue;
        };
        if try_setns(type_name, f).is_ok() {
            joined[i] = true;
        }
    }
    // Pass 3: remaining; EINVAL always ignored; other errors only if configured.
    for (i, (type_name, file)) in fds.iter().enumerate() {
        if joined[i] {
            continue;
        }
        let Some(f) = file else {
            joined[i] = true;
            continue;
        };
        match try_setns(type_name, f) {
            Ok(()) => joined[i] = true,
            Err(e) if e == Errno::INVAL => joined[i] = true,
            Err(e) => {
                if !configured.contains(type_name.as_str()) {
                    joined[i] = true;
                    continue;
                }
                return Err(NamespaceError::Message(format!(
                    "setns `{type_name}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    }
    Ok(())
}

/// C `try_setns_with_pidfd`: one-shot `setns(pidfd, all_flags)` after
/// `check_pid_valid`. Returns `Ok(true)` when join succeeded.
#[cfg(target_os = "linux")]
fn try_setns_with_pidfd(
    pid: i32,
    status: &crun_status::StatusFile,
) -> Result<bool, NamespaceError> {
    use crun_status::check_pid_valid_result;

    let pidfd = match libcrun_sys::pidfd_open(pid, 0) {
        Ok(fd) => fd,
        Err(_) => return Ok(false),
    };
    match check_pid_valid_result(status) {
        Ok(true) => {}
        Ok(false) => {
            return Err(NamespaceError::Message(
                "container process not found, the pid was reused".into(),
            ));
        }
        Err(e) => return Err(NamespaceError::Message(e.to_string())),
    }
    let all_flags = clone_flags::NEWNS
        | clone_flags::NEWNET
        | clone_flags::NEWIPC
        | clone_flags::NEWPID
        | clone_flags::NEWUTS
        | clone_flags::NEWUSER
        | clone_flags::NEWCGROUP
        | clone_flags::NEWTIME;
    match libcrun_sys::setns_flags(&pidfd, all_flags) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn join_process_namespaces(
    _pid: i32,
    _configured_types: &[String],
    _status: Option<&crun_status::StatusFile>,
    _has_explicit_ns_path: bool,
) -> Result<(), NamespaceError> {
    Err(NamespaceError::Message(
        "join namespaces requires Linux".into(),
    ))
}

/// `unshare` the given CLONE_NEW* bits (Linux only).
#[cfg(target_os = "linux")]
pub fn unshare_namespaces(flags: u64) -> Result<(), NamespaceError> {
    use libcrun_sys::rustix::thread::UnshareFlags;

    let u = UnshareFlags::from_bits_truncate(flags as u32);
    libcrun_sys::unshare(u).map_err(|e| NamespaceError::Io(e.to_string()))
}

#[cfg(not(target_os = "linux"))]
pub fn unshare_namespaces(_flags: u64) -> Result<(), NamespaceError> {
    Err(NamespaceError::Message("unshare requires Linux".into()))
}

/// Unshare `CLONE_NEWCGROUP` when requested (C `libcrun_container_enter_cgroup_ns`).
///
/// `EINVAL` is ignored (older kernels / nested cases), matching C.
#[cfg(target_os = "linux")]
pub fn enter_cgroup_ns(want: bool) -> Result<(), NamespaceError> {
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::thread::UnshareFlags;

    if !want {
        return Ok(());
    }
    let u = UnshareFlags::from_bits_truncate(clone_flags::NEWCGROUP as u32);
    match libcrun_sys::unshare(u) {
        Ok(()) => Ok(()),
        Err(e) if e == Errno::INVAL => Ok(()),
        Err(e) => Err(NamespaceError::Io(e.to_string())),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn enter_cgroup_ns(_want: bool) -> Result<(), NamespaceError> {
    Ok(())
}

/// Whether a delayed pid-namespace join is desirable (join existing pidns after
/// mounts so host `/proc` stays usable during setup).
///
/// Mirrors C `can_delay_pidns_fork`: disabled when early hooks need the
/// container PID before pivot.
pub fn should_delay_pidns(specs: &[NamespaceSpec], hooks: Option<&crun_oci_spec::Hooks>) -> bool {
    let joining_pid = specs
        .iter()
        .any(|s| s.type_name == "pid" && s.path.is_some());
    let creating_mnt = specs
        .iter()
        .any(|s| s.type_name == "mount" && s.path.is_none());
    if !(joining_pid && creating_mnt) {
        return false;
    }
    if let Some(h) = hooks {
        let early = h.prestart.as_ref().is_some_and(|v| !v.is_empty())
            || h.create_runtime.as_ref().is_some_and(|v| !v.is_empty())
            || h.create_container.as_ref().is_some_and(|v| !v.is_empty());
        if early {
            return false;
        }
    }
    true
}

/// True when the create path must fork after entering/creating a PID namespace
/// (setns/unshare NEWPID only affect children).
pub fn needs_pidns_fork(specs: &[NamespaceSpec], unshare_flags: u64) -> bool {
    (unshare_flags & clone_flags::NEWPID) != 0
        || specs
            .iter()
            .any(|s| s.type_name == "pid" && s.path.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_common_namespaces() {
        assert_eq!(find_namespace("pid").unwrap(), clone_flags::NEWPID);
        assert_eq!(find_namespace("mount").unwrap(), clone_flags::NEWNS);
        assert!(find_namespace("nope").is_err());
    }

    #[test]
    fn plan_skips_joined_from_unshare_bits() {
        let entries = vec![
            crun_oci_spec::LinuxNamespace {
                r#type: Some("pid".into()),
                path: None,
            },
            crun_oci_spec::LinuxNamespace {
                r#type: Some("network".into()),
                path: Some("/proc/1/ns/net".into()),
            },
        ];
        let (flags, specs) = plan_namespaces(&entries).unwrap();
        assert_eq!(flags, clone_flags::NEWPID);
        assert_eq!(specs.len(), 2);
        assert!(specs[1].path.is_some());
    }

    #[test]
    fn delay_pidns_when_joining_pid_and_creating_mnt() {
        let specs = vec![
            NamespaceSpec {
                type_name: "pid".into(),
                flags: clone_flags::NEWPID,
                path: Some("/proc/1/ns/pid".into()),
            },
            NamespaceSpec {
                type_name: "mount".into(),
                flags: clone_flags::NEWNS,
                path: None,
            },
        ];
        assert!(should_delay_pidns(&specs, None));
        assert!(needs_pidns_fork(&specs, 0));
    }
}
