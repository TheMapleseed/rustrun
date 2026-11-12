//! Apply OCI `process.capabilities` and `noNewPrivileges` (C `libcrun_set_caps`).

use crun_oci_spec::{Capabilities, Process};

#[derive(Debug)]
pub enum CapsError {
    Message(String),
}

impl std::fmt::Display for CapsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CapsError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CapsError {}

#[cfg(target_os = "linux")]
fn parse_cap(name: &str) -> Result<libcrun_sys::rustix::thread::CapabilitySet, CapsError> {
    use libcrun_sys::rustix::thread::CapabilitySet;
    let n = name.strip_prefix("CAP_").unwrap_or(name);
    let cap = match n.to_ascii_uppercase().as_str() {
        "CHOWN" => CapabilitySet::CHOWN,
        "DAC_OVERRIDE" => CapabilitySet::DAC_OVERRIDE,
        "DAC_READ_SEARCH" => CapabilitySet::DAC_READ_SEARCH,
        "FOWNER" => CapabilitySet::FOWNER,
        "FSETID" => CapabilitySet::FSETID,
        "KILL" => CapabilitySet::KILL,
        "SETGID" => CapabilitySet::SETGID,
        "SETUID" => CapabilitySet::SETUID,
        "SETPCAP" => CapabilitySet::SETPCAP,
        "LINUX_IMMUTABLE" => CapabilitySet::LINUX_IMMUTABLE,
        "NET_BIND_SERVICE" => CapabilitySet::NET_BIND_SERVICE,
        "NET_BROADCAST" => CapabilitySet::NET_BROADCAST,
        "NET_ADMIN" => CapabilitySet::NET_ADMIN,
        "NET_RAW" => CapabilitySet::NET_RAW,
        "IPC_LOCK" => CapabilitySet::IPC_LOCK,
        "IPC_OWNER" => CapabilitySet::IPC_OWNER,
        "SYS_MODULE" => CapabilitySet::SYS_MODULE,
        "SYS_RAWIO" => CapabilitySet::SYS_RAWIO,
        "SYS_CHROOT" => CapabilitySet::SYS_CHROOT,
        "SYS_PTRACE" => CapabilitySet::SYS_PTRACE,
        "SYS_PACCT" => CapabilitySet::SYS_PACCT,
        "SYS_ADMIN" => CapabilitySet::SYS_ADMIN,
        "SYS_BOOT" => CapabilitySet::SYS_BOOT,
        "SYS_NICE" => CapabilitySet::SYS_NICE,
        "SYS_RESOURCE" => CapabilitySet::SYS_RESOURCE,
        "SYS_TIME" => CapabilitySet::SYS_TIME,
        "SYS_TTY_CONFIG" => CapabilitySet::SYS_TTY_CONFIG,
        "MKNOD" => CapabilitySet::MKNOD,
        "LEASE" => CapabilitySet::LEASE,
        "AUDIT_WRITE" => CapabilitySet::AUDIT_WRITE,
        "AUDIT_CONTROL" => CapabilitySet::AUDIT_CONTROL,
        "SETFCAP" => CapabilitySet::SETFCAP,
        "MAC_OVERRIDE" => CapabilitySet::MAC_OVERRIDE,
        "MAC_ADMIN" => CapabilitySet::MAC_ADMIN,
        "SYSLOG" => CapabilitySet::SYSLOG,
        "WAKE_ALARM" => CapabilitySet::WAKE_ALARM,
        "BLOCK_SUSPEND" => CapabilitySet::BLOCK_SUSPEND,
        "AUDIT_READ" => CapabilitySet::AUDIT_READ,
        "PERFMON" => CapabilitySet::PERFMON,
        "BPF" => CapabilitySet::BPF,
        "CHECKPOINT_RESTORE" => CapabilitySet::CHECKPOINT_RESTORE,
        other => {
            return Err(CapsError::Message(format!("unknown capability `{other}`")));
        }
    };
    Ok(cap)
}

#[cfg(target_os = "linux")]
fn set_from_names(
    names: Option<&[String]>,
) -> Result<libcrun_sys::rustix::thread::CapabilitySet, CapsError> {
    use libcrun_sys::rustix::thread::CapabilitySet;
    let mut set = CapabilitySet::empty();
    if let Some(list) = names {
        for n in list {
            set |= parse_cap(n)?;
        }
    }
    Ok(set)
}

/// Known capability bits; `SETPCAP` last so bounding drops can still prune.
#[cfg(target_os = "linux")]
const KNOWN_CAPS: &[libcrun_sys::rustix::thread::CapabilitySet] = {
    use libcrun_sys::rustix::thread::CapabilitySet;
    &[
        CapabilitySet::CHOWN,
        CapabilitySet::DAC_OVERRIDE,
        CapabilitySet::DAC_READ_SEARCH,
        CapabilitySet::FOWNER,
        CapabilitySet::FSETID,
        CapabilitySet::KILL,
        CapabilitySet::SETGID,
        CapabilitySet::SETUID,
        CapabilitySet::LINUX_IMMUTABLE,
        CapabilitySet::NET_BIND_SERVICE,
        CapabilitySet::NET_BROADCAST,
        CapabilitySet::NET_ADMIN,
        CapabilitySet::NET_RAW,
        CapabilitySet::IPC_LOCK,
        CapabilitySet::IPC_OWNER,
        CapabilitySet::SYS_MODULE,
        CapabilitySet::SYS_RAWIO,
        CapabilitySet::SYS_CHROOT,
        CapabilitySet::SYS_PTRACE,
        CapabilitySet::SYS_PACCT,
        CapabilitySet::SYS_ADMIN,
        CapabilitySet::SYS_BOOT,
        CapabilitySet::SYS_NICE,
        CapabilitySet::SYS_RESOURCE,
        CapabilitySet::SYS_TIME,
        CapabilitySet::SYS_TTY_CONFIG,
        CapabilitySet::MKNOD,
        CapabilitySet::LEASE,
        CapabilitySet::AUDIT_WRITE,
        CapabilitySet::AUDIT_CONTROL,
        CapabilitySet::SETFCAP,
        CapabilitySet::MAC_OVERRIDE,
        CapabilitySet::MAC_ADMIN,
        CapabilitySet::SYSLOG,
        CapabilitySet::WAKE_ALARM,
        CapabilitySet::BLOCK_SUSPEND,
        CapabilitySet::AUDIT_READ,
        CapabilitySet::PERFMON,
        CapabilitySet::BPF,
        CapabilitySet::CHECKPOINT_RESTORE,
        CapabilitySet::SETPCAP,
    ]
};

/// Drop bounding-set bits not listed in `bounding`.
///
/// `CAP_SETPCAP` is dropped last — it is required to prune the other bits.
#[cfg(target_os = "linux")]
fn apply_bounding(bounding: Option<&[String]>) -> Result<(), CapsError> {
    use libcrun_sys::rustix::thread::{
        capability_is_in_bounding_set, remove_capability_from_bounding_set,
    };

    let keep = set_from_names(bounding)?;
    for bit in KNOWN_CAPS {
        if keep.contains(*bit) {
            continue;
        }
        if capability_is_in_bounding_set(*bit).unwrap_or(false) {
            // C: EINVAL for unknown caps on older kernels is ignored.
            match remove_capability_from_bounding_set(*bit) {
                Ok(()) => {}
                Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL => {}
                Err(e) => {
                    return Err(CapsError::Message(format!(
                        "prctl drop bounding: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_ambient(ambient: Option<&[String]>) -> Result<(), CapsError> {
    use libcrun_sys::rustix::thread::{
        clear_ambient_capability_set, configure_capability_in_ambient_set,
    };

    match clear_ambient_capability_set() {
        Ok(()) => {}
        Err(e)
            if e == libcrun_sys::rustix::io::Errno::INVAL
                || e == libcrun_sys::rustix::io::Errno::PERM => {}
        Err(e) => {
            return Err(CapsError::Message(format!(
                "prctl reset ambient: {}",
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    }
    if let Some(list) = ambient {
        for n in list {
            let cap = parse_cap(n)?;
            match configure_capability_in_ambient_set(cap, true) {
                Ok(()) => {}
                Err(e)
                    if e == libcrun_sys::rustix::io::Errno::INVAL
                        || e == libcrun_sys::rustix::io::Errno::PERM => {}
                Err(e) => {
                    return Err(CapsError::Message(format!(
                        "prctl ambient raise: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            }
        }
    }
    Ok(())
}

/// C `set_required_caps`: bounding → KEEPCAPS → setuid/gid → capset → ambient
/// → optional `no_exec` (clear KEEPCAPS; non-root rebuild permitted/effective
/// from ambient) → no_new_privs.
#[cfg(target_os = "linux")]
fn set_required_caps(
    caps: Option<&Capabilities>,
    uid: u32,
    gid: u32,
    no_new_privileges: bool,
    no_exec: bool,
) -> Result<(), CapsError> {
    use libcrun_sys::rustix::process::{Gid, Uid};
    use libcrun_sys::rustix::thread::{
        CapabilitySet, CapabilitySets, capability_is_in_ambient_set, set_capabilities,
        set_keep_capabilities, set_no_new_privs, set_thread_res_gid, set_thread_res_uid,
    };

    let bounding = caps.and_then(|c| c.bounding.as_deref());
    let effective = caps.and_then(|c| c.effective.as_deref());
    let permitted = caps.and_then(|c| c.permitted.as_deref());
    let inheritable = caps.and_then(|c| c.inheritable.as_deref());
    let ambient = caps.and_then(|c| c.ambient.as_deref());

    apply_bounding(bounding)?;

    set_keep_capabilities(true).map_err(|e| {
        CapsError::Message(format!(
            "prctl set KEEPCAPS: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // C: (uid_t/gid_t)-1 means "leave unchanged" for setresuid/setresgid — reject.
    if uid == u32::MAX || gid == u32::MAX {
        return Err(CapsError::Message(format!("invalid user `{uid}:{gid}`")));
    }
    let g = Gid::from_raw(gid);
    let u = Uid::from_raw(uid);
    set_thread_res_gid(g, g, g).map_err(|e| {
        CapsError::Message(format!(
            "setresgid to `{gid}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    set_thread_res_uid(u, u, u).map_err(|e| {
        CapsError::Message(format!(
            "setresuid to `{uid}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    let inheritable_set = set_from_names(inheritable)?;
    set_capabilities(
        None,
        CapabilitySets {
            effective: set_from_names(effective)?,
            permitted: set_from_names(permitted)?,
            inheritable: inheritable_set,
        },
    )
    .map_err(|e| {
        CapsError::Message(format!(
            "capset: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    apply_ambient(ambient)?;

    // Custom handlers (wasm/…) keep running in this process — there is no
    // execve that clears KEEPCAPS and leaves only ambient for non-root.
    if no_exec {
        set_keep_capabilities(false).map_err(|e| {
            CapsError::Message(format!(
                "prctl reset KEEPCAPS: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        if uid != 0 {
            let mut permitted = CapabilitySet::empty();
            for bit in KNOWN_CAPS {
                match capability_is_in_ambient_set(*bit) {
                    Ok(true) => permitted |= *bit,
                    Ok(false) => {}
                    Err(e)
                        if e == libcrun_sys::rustix::io::Errno::INVAL
                            || e == libcrun_sys::rustix::io::Errno::PERM => {}
                    Err(e) => {
                        return Err(CapsError::Message(format!(
                            "prctl ambient IS_SET: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        )));
                    }
                }
            }
            set_capabilities(
                None,
                CapabilitySets {
                    effective: permitted,
                    permitted,
                    inheritable: inheritable_set,
                },
            )
            .map_err(|e| {
                CapsError::Message(format!(
                    "capset: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
        }
    }

    if no_new_privileges {
        set_no_new_privs(true).map_err(|e| {
            CapsError::Message(format!(
                "prctl set no new privs: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    Ok(())
}

/// Apply capabilities from OCI process (Linux). No-op when unset.
#[cfg(target_os = "linux")]
pub fn apply_capabilities(caps: &Capabilities) -> Result<(), CapsError> {
    // Prefer the full set_required_caps path via apply_process_security.
    set_required_caps(Some(caps), 0, 0, false, false)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_capabilities(_caps: &Capabilities) -> Result<(), CapsError> {
    Err(CapsError::Message("capabilities require Linux".into()))
}

/// Apply `noNewPrivileges`, uid/gid, and capabilities (C `libcrun_set_caps`).
///
/// `no_exec` is true for custom handlers that stay in-process (C passes
/// `custom_handler != NULL`). Call after `set_container_groups` (setgroups
/// only). Even when `capabilities` is absent, C still clears the capability
/// sets and switches uid/gid.
#[cfg(target_os = "linux")]
pub fn apply_process_security(process: &Process, no_exec: bool) -> Result<(), CapsError> {
    let uid = process.user.as_ref().and_then(|u| u.uid).unwrap_or(0);
    let gid = process.user.as_ref().and_then(|u| u.gid).unwrap_or(0);
    // C / yajl: missing `noNewPrivileges` is false (exec CLI omits the field
    // unless `--no-new-privs`; create configs usually set it explicitly).
    let no_new_privs = process.no_new_privileges.unwrap_or(false);
    set_required_caps(
        process.capabilities.as_ref(),
        uid,
        gid,
        no_new_privs,
        no_exec,
    )
}

#[cfg(not(target_os = "linux"))]
pub fn apply_process_security(_process: &Process, _no_exec: bool) -> Result<(), CapsError> {
    Ok(())
}

/// C `has_cap_sys_ptrace` — effective `CAP_SYS_PTRACE` in the current userns.
///
/// On `capget` failure C returns true (assume present).
#[cfg(target_os = "linux")]
pub fn host_has_cap_sys_ptrace() -> bool {
    use libcrun_sys::rustix::thread::{CapabilitySet, capabilities};

    match capabilities(None) {
        Ok(sets) => sets.effective.contains(CapabilitySet::SYS_PTRACE),
        Err(_) => true,
    }
}

#[cfg(not(target_os = "linux"))]
pub fn host_has_cap_sys_ptrace() -> bool {
    false
}

/// C `set_init_non_dumpable` — `PR_SET_DUMPABLE=0` when host has CAP_SYS_PTRACE.
///
/// Call in the init child before joining any namespaces so a joined PID
/// namespace does not briefly expose a dumpable process.
#[cfg(target_os = "linux")]
pub fn set_init_non_dumpable() -> Result<(), CapsError> {
    if !host_has_cap_sys_ptrace() {
        return Ok(());
    }
    libcrun_sys::set_dumpable(false).map_err(|e| {
        CapsError::Message(format!(
            "prctl (PR_SET_DUMPABLE): {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(target_os = "linux"))]
pub fn set_init_non_dumpable() -> Result<(), CapsError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn parse_known() {
        assert!(super::parse_cap("CAP_KILL").is_ok());
        assert!(super::parse_cap("kill").is_ok());
        assert!(super::parse_cap("NOT_A_CAP").is_err());
    }
}
