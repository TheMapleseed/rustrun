//! CRIU checkpoint/restore options and (eventually) native dump/restore.
//!
//! Milestone 5.1: public option surface matches C
//! `libcrun_checkpoint_restore_options_s`. The native libcriu dump path is
//! gated on feature `native`; without it callers get the same errors as C
//! built without `HAVE_CRIU`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::fmt;
use std::path::{Path, PathBuf};

use libcrun_sys as _;

/// C `enum libcrun_cr_cgroups_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CgroupsMode {
    /// Soft, matching runc / CRIU default.
    #[default]
    Soft,
    Ignore,
    Full,
    Strict,
}

/// C `enum libcrun_cr_network_lock_method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkLockMethod {
    /// Leave CRIU's default (iptables historically).
    #[default]
    Default,
    Iptables,
    Nftables,
    Skip,
}

/// Checkpoint / restore knobs (C `libcrun_checkpoint_restore_options_s`).
#[derive(Debug, Clone, Default)]
pub struct CheckpointRestoreOptions {
    pub image_path: Option<PathBuf>,
    pub work_path: Option<PathBuf>,
    pub parent_path: Option<PathBuf>,
    pub console_socket: Option<PathBuf>,
    pub lsm_profile: Option<String>,
    pub lsm_mount_context: Option<String>,
    pub leave_running: bool,
    pub tcp_established: bool,
    pub tcp_close: bool,
    pub ext_unix_sk: bool,
    pub shell_job: bool,
    pub file_locks: bool,
    pub pre_dump: bool,
    pub detach: bool,
    pub manage_cgroups_mode: Option<CgroupsMode>,
    pub network_lock_method: NetworkLockMethod,
    pub lazy_pages: bool,
    pub page_server_address: Option<String>,
    pub page_server_port: Option<u16>,
    /// `None` when unset; C uses `0` / `-1` equivalently for "not used".
    pub status_fd: Option<i32>,
}

#[derive(Debug)]
pub enum CriuError {
    Message(String),
    Unavailable(&'static str),
}

pub type Result<T> = std::result::Result<T, CriuError>;

impl fmt::Display for CriuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CriuError::Message(m) => write!(f, "{m}"),
            CriuError::Unavailable(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CriuError {}

/// Whether this build linked a native CRIU path (`feature = "native"`).
pub fn criu_available() -> bool {
    cfg!(feature = "native")
}

/// Parse C `--manage-cgroups-mode` values.
pub fn parse_manage_cgroups_mode(param: &str) -> Result<CgroupsMode> {
    match param {
        "soft" => Ok(CgroupsMode::Soft),
        "ignore" => Ok(CgroupsMode::Ignore),
        "full" => Ok(CgroupsMode::Full),
        "strict" => Ok(CgroupsMode::Strict),
        other => Err(CriuError::Message(format!(
            "unknown cgroup mode specified: `{other}`"
        ))),
    }
}

/// Parse C `--network-lock` values.
pub fn parse_network_lock_method(param: &str) -> Result<NetworkLockMethod> {
    match param {
        "iptables" => Ok(NetworkLockMethod::Iptables),
        "nftables" => Ok(NetworkLockMethod::Nftables),
        "skip" => Ok(NetworkLockMethod::Skip),
        other => Err(CriuError::Message(format!(
            "unknown network lock method specified: `{other}`"
        ))),
    }
}

/// Parse C `--page-server ADDRESS:PORT` (IPv6 as `[addr]:port`).
pub fn parse_page_server(arg: &str) -> Result<(String, u16)> {
    let Some(sep) = arg.rfind(':') else {
        return Err(CriuError::Message(
            "use --page-server ADDRESS:PORT to specify page server".into(),
        ));
    };
    if sep == 0 || sep + 1 >= arg.len() {
        return Err(CriuError::Message(
            "use --page-server ADDRESS:PORT to specify page server".into(),
        ));
    }
    let mut address = &arg[..sep];
    let port_s = &arg[sep + 1..];
    if address.len() > 2 && address.starts_with('[') && address.ends_with(']') {
        address = &address[1..address.len() - 1];
    }
    if address.is_empty() {
        return Err(CriuError::Message(
            "use --page-server ADDRESS:PORT to specify page server".into(),
        ));
    }
    let port: i32 = port_s
        .parse()
        .map_err(|_| CriuError::Message("invalid page server port specified".into()))?;
    if !(1..=65535).contains(&port) {
        return Err(CriuError::Message(
            "invalid page server port specified".into(),
        ));
    }
    Ok((address.to_string(), port as u16))
}

/// Default image directory: `$cwd/checkpoint` (C CLI behaviour).
pub fn default_image_path() -> Result<PathBuf> {
    let cwd =
        std::env::current_dir().map_err(|e| CriuError::Message(format!("getcwd failed: {e}")))?;
    Ok(cwd.join("checkpoint"))
}

/// Resolve `image_path`, filling the C default when unset.
pub fn resolve_image_path(opts: &CheckpointRestoreOptions) -> Result<PathBuf> {
    match &opts.image_path {
        Some(p) => Ok(p.clone()),
        None => default_image_path(),
    }
}

/// Checkpoint a running container via CRIU.
///
/// Without feature `native`, matches C `compiled without CRIU support…`.
pub fn checkpoint(
    _container_pid: i32,
    _rootfs: &Path,
    _cgroup_path: &str,
    opts: &CheckpointRestoreOptions,
) -> Result<()> {
    let _image = resolve_image_path(opts)?;
    if !criu_available() {
        return Err(CriuError::Unavailable(
            "compiled without CRIU support. Checkpointing not available",
        ));
    }
    // Native libcriu dump/pre-dump lands in a follow-up (M5.1.4).
    Err(CriuError::Message(
        "CRIU native checkpoint path is not implemented yet".into(),
    ))
}

/// Restore a container from a CRIU image directory.
pub fn restore(_rootfs: &Path, _cgroup_path: &str, opts: &CheckpointRestoreOptions) -> Result<i32> {
    let _image = resolve_image_path(opts)?;
    if !criu_available() {
        return Err(CriuError::Unavailable(
            "compiled without CRIU support. Restore not available",
        ));
    }
    Err(CriuError::Message(
        "CRIU native restore path is not implemented yet".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cgroups_modes() {
        assert_eq!(
            parse_manage_cgroups_mode("soft").unwrap(),
            CgroupsMode::Soft
        );
        assert_eq!(
            parse_manage_cgroups_mode("ignore").unwrap(),
            CgroupsMode::Ignore
        );
        assert_eq!(
            parse_manage_cgroups_mode("full").unwrap(),
            CgroupsMode::Full
        );
        assert_eq!(
            parse_manage_cgroups_mode("strict").unwrap(),
            CgroupsMode::Strict
        );
        assert!(parse_manage_cgroups_mode("bogus").is_err());
    }

    #[test]
    fn parse_network_lock() {
        assert_eq!(
            parse_network_lock_method("iptables").unwrap(),
            NetworkLockMethod::Iptables
        );
        assert_eq!(
            parse_network_lock_method("nftables").unwrap(),
            NetworkLockMethod::Nftables
        );
        assert_eq!(
            parse_network_lock_method("skip").unwrap(),
            NetworkLockMethod::Skip
        );
        assert!(parse_network_lock_method("bogus").is_err());
    }

    #[test]
    fn parse_page_server_ipv4_and_v6() {
        let (a, p) = parse_page_server("127.0.0.1:9999").unwrap();
        assert_eq!(a, "127.0.0.1");
        assert_eq!(p, 9999);
        let (a, p) = parse_page_server("[::1]:1234").unwrap();
        assert_eq!(a, "::1");
        assert_eq!(p, 1234);
        assert!(parse_page_server("no-port").is_err());
        assert!(parse_page_server(":99").is_err());
        assert!(parse_page_server("host:0").is_err());
        assert!(parse_page_server("host:70000").is_err());
    }

    #[test]
    fn unavailable_without_native_feature() {
        let opts = CheckpointRestoreOptions {
            image_path: Some(PathBuf::from("/tmp/crun-criu-test")),
            ..Default::default()
        };
        if criu_available() {
            let err = checkpoint(1, Path::new("/"), "", &opts).unwrap_err();
            assert!(
                matches!(err, CriuError::Message(_)),
                "native feature on should hit stub message, got {err}"
            );
        } else {
            let err = checkpoint(1, Path::new("/"), "", &opts).unwrap_err();
            assert!(matches!(err, CriuError::Unavailable(_)));
            let err = restore(Path::new("/"), "", &opts).unwrap_err();
            assert!(matches!(err, CriuError::Unavailable(_)));
        }
    }
}
