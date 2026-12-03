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

/// C `libcrun_sysctl_key_to_proc_path` (sysctl.d(5) separator rules).
///
/// If the first separator is `/`, the key is already a path form (dots kept).
/// If the first separator is `.`, dots and slashes are interchanged.
pub fn sysctl_key_to_proc_path(key: &str) -> String {
    let Some(sep_idx) = key.find(['.', '/']) else {
        return key.to_string();
    };
    if key.as_bytes()[sep_idx] == b'/' {
        return key.to_string();
    }
    let mut out = String::with_capacity(key.len());
    for b in key.bytes() {
        match b {
            b'.' => out.push('/'),
            b'/' => out.push('.'),
            c => out.push(char::from(c)),
        }
    }
    out
}

fn sysctl_to_rel_path(key: &str) -> Result<String, SysctlError> {
    Ok(sysctl_key_to_proc_path(key))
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
        if SYSCTL_REQUIRING_IPC.contains(&rel) {
            if namespaces_created & clone_flags::NEWIPC != 0 {
                return Ok(());
            }
            return Err(SysctlError::Message(format!(
                "the sysctl `{key}` requires a new IPC namespace"
            )));
        }
        if rel == "kernel/domainname" {
            if let Some(d) = domainname.filter(|s| !s.is_empty())
                && d != value
            {
                return Err(SysctlError::Message(format!(
                    "the sysctl `{key}` conflicts with OCI field `domainname`"
                )));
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

/// C `sysctl_error_reason` — extra hint for common write failures.
fn sysctl_error_reason(key: &str, namespaces_created: u64, errno: i32) -> Option<&'static str> {
    use libcrun_sys::rustix::io::Errno;
    if key == "net.ipv4.ping_group_range"
        && errno == Errno::INVAL.raw_os_error()
        && namespaces_created & clone_flags::NEWUSER != 0
    {
        Some("are all the IDs mapped in the user namespace?")
    } else {
        None
    }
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
    if sysctl.is_empty() {
        return Ok(());
    }
    let dirfd = open_proc_sys()?;
    for (key, value) in sysctl {
        // C: null key/value in the document → EINVAL.
        if key.is_empty() {
            return Err(SysctlError::Message("sysctl value is not specified".into()));
        }
        let rel = sysctl_to_rel_path(key)?;
        validate_sysctl(key, value, &rel, namespaces_created, hostname, domainname)?;
        write_sysctl(&dirfd, key, &rel, value, namespaces_created)?;
    }
    Ok(())
}

/// C `libcrun_open_proc_file(container, "sys", O_DIRECTORY | O_PATH)`: a
/// `/proc/sys` fd verified to be on procfs.
#[cfg(target_os = "linux")]
fn open_proc_sys() -> Result<std::os::fd::OwnedFd, SysctlError> {
    use libcrun_sys::rustix::fs::OFlags;

    let open_error = |e: libcrun_sys::rustix::io::Errno| {
        SysctlError::Message(format!(
            "open `/proc/sys`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    };
    let fd =
        libcrun_sys::open_proc_file("sys", OFlags::DIRECTORY | OFlags::PATH).map_err(open_error)?;
    libcrun_sys::check_proc_super_magic(&fd)
        .map_err(|_| SysctlError::Message("`/proc/sys` is not on a procfs".into()))?;
    Ok(fd)
}

/// Write one sysctl relative to the verified `/proc/sys` fd. `rel` was
/// validated (no leading `/`, no `..`); the file must already exist.
#[cfg(target_os = "linux")]
fn write_sysctl(
    dirfd: &std::os::fd::OwnedFd,
    key: &str,
    rel: &str,
    value: &str,
    namespaces_created: u64,
) -> Result<(), SysctlError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, openat};
    use libcrun_sys::rustix::io::{Errno, write};

    let fd = openat(
        dirfd,
        rel,
        OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| {
        SysctlError::Message(format!(
            "open `/proc/sys/{rel}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let write_error = |errno: i32| {
        let msg = crun_utils::errno_message(errno);
        match sysctl_error_reason(key, namespaces_created, errno) {
            // C: `write to `/proc/sys/%s` (%s)`.
            Some(reason) => {
                SysctlError::Message(format!("write to `/proc/sys/{rel}` ({reason}): {msg}"))
            }
            None => SysctlError::Message(format!("write to `/proc/sys/{rel}`: {msg}")),
        }
    };
    // C: a single TEMP_FAILURE_RETRY write; procfs takes the value at once.
    loop {
        match write(&fd, value.as_bytes()) {
            Ok(_) => return Ok(()),
            Err(e) if e == Errno::INTR => continue,
            Err(e) => return Err(write_error(e.raw_os_error())),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn open_proc_sys() -> Result<std::os::fd::OwnedFd, SysctlError> {
    Err(SysctlError::Message("sysctl requires Linux".into()))
}

#[cfg(not(target_os = "linux"))]
fn write_sysctl(
    _dirfd: &std::os::fd::OwnedFd,
    _key: &str,
    _rel: &str,
    _value: &str,
    _namespaces_created: u64,
) -> Result<(), SysctlError> {
    Err(SysctlError::Message("sysctl requires Linux".into()))
}

/// Write `process.oomScoreAdj` to `/proc/self/oom_score_adj`.
pub fn set_oom_score_adj(score: i32) -> Result<(), SysctlError> {
    let path = Path::new("/proc/self/oom_score_adj");
    fs::write(path, score.to_string()).map_err(|e| {
        SysctlError::Message(format!(
            "write to `/proc/self/oom_score_adj`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_conversion() {
        // Cases from `tests/tests_libcrun_linux.c` `test_sysctl_key_to_proc_path`.
        let cases = [
            ("kernel.shm_rmid_forced", "kernel/shm_rmid_forced"),
            ("kernel/shm_rmid_forced", "kernel/shm_rmid_forced"),
            ("net.ipv4.ip_forward", "net/ipv4/ip_forward"),
            ("net/ipv4/ip_forward", "net/ipv4/ip_forward"),
            (
                "net.ipv4.conf.eno2/100.rp_filter",
                "net/ipv4/conf/eno2.100/rp_filter",
            ),
            (
                "net/ipv4/conf/eno2.100/rp_filter",
                "net/ipv4/conf/eno2.100/rp_filter",
            ),
            (
                "net.ipv6.conf.bond1/340.autoconf",
                "net/ipv6/conf/bond1.340/autoconf",
            ),
            (
                "net/ipv6/conf/bond1.340/autoconf",
                "net/ipv6/conf/bond1.340/autoconf",
            ),
            ("somekey", "somekey"),
            ("", ""),
            ("/net/ipv4/ip_forward", "/net/ipv4/ip_forward"),
            (".net.ipv4.ip_forward", "/net/ipv4/ip_forward"),
        ];
        for (key, path) in cases {
            assert_eq!(sysctl_key_to_proc_path(key), path, "key={key}");
        }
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
        // Leading path / `..` rejected by validate (C `test_sysctl_reject_invalid_path`).
        for key in [
            "net/../kernel/sysrq",
            "net/..//kernel/sysrq",
            "/net/ipv4/ip_forward",
            ".net.ipv4.ip_forward",
        ] {
            let rel = sysctl_key_to_proc_path(key);
            assert!(
                validate_sysctl(key, "1", &rel, clone_flags::NEWNET, None, None).is_err(),
                "expected reject for {key} → {rel}"
            );
        }
    }
}
