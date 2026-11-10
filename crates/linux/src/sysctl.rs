//! OCI `linux.sysctl` and `process.oomScoreAdj`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::clone_flags;

#[derive(Debug)]
pub enum SysctlError {
    Message(String),
}

impl std::fmt::Display for SysctlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SysctlError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SysctlError {}

/// Sysctls that require `CLONE_NEWIPC` (C `sysctlRequiringIPC`).
const SYSCTL_REQUIRING_IPC: &[&str] = &[
    "kernel/msgmax",
    "kernel/msgmnb",
    "kernel/msgmni",
    "kernel/sem",
    "kernel/shmall",
    "kernel/shmmax",
    "kernel/shmmni",
    "kernel/shm_rmid_forced",
];

fn sysctl_to_rel_path(key: &str) -> Result<String, SysctlError> {
    if key.contains("..") || key.starts_with('/') || key.contains('\\') {
        return Err(SysctlError::Message(format!(
            "the sysctl `{key}` contains an invalid path"
        )));
    }
    Ok(key.replace('.', "/"))
}

fn validate_sysctl(
    key: &str,
    value: &str,
    rel: &str,
    namespaces_created: u64,
    hostname: Option<&str>,
    domainname: Option<&str>,
) -> Result<(), SysctlError> {
    if rel.starts_with('/') || rel.split('/').any(|p| p == "..") {
        return Err(SysctlError::Message(format!(
            "the sysctl `{key}` contains an invalid path"
        )));
    }

    if rel.starts_with("fs/mqueue/") {
        if namespaces_created & clone_flags::NEWIPC != 0 {
            return Ok(());
        }
        return Err(SysctlError::Message(format!(
            "the sysctl `{key}` requires a new IPC namespace"
        )));
    }

    if rel.starts_with("kernel/") {
        if SYSCTL_REQUIRING_IPC.iter().any(|k| *k == rel) {
            if namespaces_created & clone_flags::NEWIPC != 0 {
                return Ok(());
            }
            return Err(SysctlError::Message(format!(
                "the sysctl `{key}` requires a new IPC namespace"
            )));
        }
        if rel == "kernel/domainname" {
            if let Some(d) = domainname.filter(|s| !s.is_empty()) {
                if d != value {
                    return Err(SysctlError::Message(format!(
                        "the sysctl `{key}` conflicts with OCI field `domainname`"
                    )));
                }
            }
            if namespaces_created & clone_flags::NEWUTS != 0 {
                return Ok(());
            }
            return Err(SysctlError::Message(format!(
                "the sysctl `{key}` requires a new UTS namespace"
            )));
        }
        if rel == "kernel/hostname" {
            return Err(SysctlError::Message(format!(
                "the sysctl `{key}` conflicts with OCI field `hostname`"
            )));
        }
        let _ = hostname;
    }

    if rel.starts_with("net/") {
        if namespaces_created & clone_flags::NEWNET != 0 {
            return Ok(());
        }
        return Err(SysctlError::Message(format!(
            "the sysctl `{key}` requires a new network namespace"
        )));
    }

    Err(SysctlError::Message(format!(
        "the sysctl `{key}` is not namespaced"
    )))
}

/// Write OCI sysctl key/value pairs under `/proc/sys`.
///
/// `namespaces_created` is the set of namespaces this container unshares
/// (C `libcrun_set_sysctl` / `validate_sysctl`).
pub fn set_sysctl(
    sysctl: &HashMap<String, String>,
    namespaces_created: u64,
    hostname: Option<&str>,
    domainname: Option<&str>,
) -> Result<(), SysctlError> {
    for (key, value) in sysctl {
        let rel = sysctl_to_rel_path(key)?;
        validate_sysctl(key, value, &rel, namespaces_created, hostname, domainname)?;
        let path = format!("/proc/sys/{rel}");
        fs::write(&path, value)
            .map_err(|e| SysctlError::Message(format!("write sysctl `{key}` (`{path}`): {e}")))?;
    }
    Ok(())
}

/// Write `process.oomScoreAdj` to `/proc/self/oom_score_adj`.
pub fn set_oom_score_adj(score: i32) -> Result<(), SysctlError> {
    let path = Path::new("/proc/self/oom_score_adj");
    fs::write(path, score.to_string())
        .map_err(|e| SysctlError::Message(format!("write to `/proc/self/oom_score_adj`: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_conversion() {
        assert_eq!(
            sysctl_to_rel_path("net.ipv4.ip_forward").unwrap(),
            "net/ipv4/ip_forward"
        );
        assert!(sysctl_to_rel_path("../escape").is_err());
        assert!(validate_sysctl("kernel.msgmax", "8192", "kernel/msgmax", 0, None, None).is_err());
        assert!(
            validate_sysctl(
                "kernel.msgmax",
                "8192",
                "kernel/msgmax",
                clone_flags::NEWIPC,
                None,
                None
            )
            .is_ok()
        );
    }
}
