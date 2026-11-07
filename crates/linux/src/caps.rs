//! Apply OCI `process.capabilities` and `noNewPrivileges`.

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

/// Drop bounding-set bits not listed in `bounding`.
#[cfg(target_os = "linux")]
fn apply_bounding(bounding: Option<&[String]>) -> Result<(), CapsError> {
    use libcrun_sys::rustix::thread::{
        CapabilitySet, capability_is_in_bounding_set, remove_capability_from_bounding_set,
    };

    let keep = set_from_names(bounding)?;
    const KNOWN: &[CapabilitySet] = &[
        CapabilitySet::CHOWN,
        CapabilitySet::DAC_OVERRIDE,
        CapabilitySet::DAC_READ_SEARCH,
        CapabilitySet::FOWNER,
        CapabilitySet::FSETID,
        CapabilitySet::KILL,
        CapabilitySet::SETGID,
        CapabilitySet::SETUID,
        CapabilitySet::SETPCAP,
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
    ];
    for bit in KNOWN {
        if keep.contains(*bit) {
            continue;
        }
        if capability_is_in_bounding_set(*bit).unwrap_or(false) {
            let _ = remove_capability_from_bounding_set(*bit);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_ambient(ambient: Option<&[String]>) -> Result<(), CapsError> {
    use libcrun_sys::rustix::thread::{
        clear_ambient_capability_set, configure_capability_in_ambient_set,
    };

    clear_ambient_capability_set()
        .map_err(|e| CapsError::Message(format!("clear ambient caps: {e}")))?;
    if let Some(list) = ambient {
        for n in list {
            let cap = parse_cap(n)?;
            configure_capability_in_ambient_set(cap, true)
                .map_err(|e| CapsError::Message(format!("ambient `{n}`: {e}")))?;
        }
    }
    Ok(())
}

/// Apply capabilities from OCI process (Linux). No-op when unset.
#[cfg(target_os = "linux")]
pub fn apply_capabilities(caps: &Capabilities) -> Result<(), CapsError> {
    use libcrun_sys::rustix::thread::{CapabilitySets, set_capabilities};

    apply_bounding(caps.bounding.as_deref())?;

    let effective = set_from_names(caps.effective.as_deref())?;
    let permitted = set_from_names(caps.permitted.as_deref())?;
    let inheritable = set_from_names(caps.inheritable.as_deref())?;

    set_capabilities(
        None,
        CapabilitySets {
            effective,
            permitted,
            inheritable,
        },
    )
    .map_err(|e| CapsError::Message(format!("capset: {e}")))?;

    apply_ambient(caps.ambient.as_deref())?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_capabilities(_caps: &Capabilities) -> Result<(), CapsError> {
    Err(CapsError::Message("capabilities require Linux".into()))
}

/// Apply `noNewPrivileges` and capabilities from `process` before exec.
#[cfg(target_os = "linux")]
pub fn apply_process_security(process: &Process) -> Result<(), CapsError> {
    use libcrun_sys::rustix::thread::set_no_new_privs;

    if process.no_new_privileges == Some(true) {
        set_no_new_privs(true)
            .map_err(|e| CapsError::Message(format!("PR_SET_NO_NEW_PRIVS: {e}")))?;
    }
    if let Some(ref caps) = process.capabilities {
        apply_capabilities(caps)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_process_security(_process: &Process) -> Result<(), CapsError> {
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
