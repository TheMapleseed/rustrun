//! CRIU checkpoint/restore options and native dump/restore.
//!
//! Milestone 5.1: public option surface matches C
//! `libcrun_checkpoint_restore_options_s`. Feature `native` enables dump via
//! the MIT-licensed `rust-criu` RPC client (same model as go-criu). Without
//! it, callers get the C "compiled without CRIU support" errors.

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

/// Inputs for a checkpoint dump beyond CLI options.
#[derive(Debug, Clone)]
pub struct CheckpointRequest {
    pub pid: i32,
    pub rootfs: PathBuf,
    /// Absolute freezer cgroup path for CRIU (`/sys/fs/cgroup/...`).
    pub freezer_cgroup: Option<String>,
    /// JSON array of stdin/stdout/stderr link targets (written to
    /// `descriptors.json` under the image path).
    pub external_descriptors: Option<String>,
    pub opts: CheckpointRestoreOptions,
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

/// Whether this build linked a native CRIU path (`feature = "native"` on Linux).
pub fn criu_available() -> bool {
    cfg!(all(feature = "native", target_os = "linux"))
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
pub fn checkpoint(req: &CheckpointRequest) -> Result<()> {
    if !criu_available() {
        return Err(CriuError::Unavailable(
            "compiled without CRIU support. Checkpointing not available",
        ));
    }
    checkpoint_native(req)
}

/// Restore a container from a CRIU image directory.
///
/// Returns the restored init pid when successful.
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

#[cfg(all(feature = "native", target_os = "linux"))]
fn checkpoint_native(req: &CheckpointRequest) -> Result<()> {
    use std::fs::{self, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;

    use rust_criu::{CgMode, Criu};

    if !is_root() {
        return Err(CriuError::Message("checkpointing requires root".into()));
    }
    if req.opts.pre_dump {
        // rust-criu 0.4 exposes DUMP but not a public PRE_DUMP helper yet.
        return Err(CriuError::Message(
            "pre-dump requires a newer rust-criu; not available in this build".into(),
        ));
    }

    let image_path = resolve_image_path(&req.opts)?;
    fs::create_dir_all(&image_path).map_err(|e| {
        CriuError::Message(format!(
            "error creating checkpoint directory `{}`: {e}",
            image_path.display()
        ))
    })?;
    let _ = fs::set_permissions(&image_path, fs::Permissions::from_mode(0o700));

    let image_dir = OpenOptions::new()
        .read(true)
        .open(&image_path)
        .map_err(|e| {
            CriuError::Message(format!(
                "error opening checkpoint directory `{}`: {e}",
                image_path.display()
            ))
        })?;

    if let Some(ref descriptors) = req.external_descriptors {
        let path = image_path.join("descriptors.json");
        fs::write(&path, descriptors)
            .map_err(|e| CriuError::Message(format!("error saving CRIU descriptors file: {e}")))?;
    }

    let work_dir = match &req.opts.work_path {
        Some(p) => {
            fs::create_dir_all(p).map_err(|e| {
                CriuError::Message(format!(
                    "error creating work directory `{}`: {e}",
                    p.display()
                ))
            })?;
            Some(OpenOptions::new().read(true).open(p).map_err(|e| {
                CriuError::Message(format!(
                    "error opening work directory `{}`: {e}",
                    p.display()
                ))
            })?)
        }
        None => None,
    };

    let mut criu = Criu::new().map_err(|e| CriuError::Message(format!("CRIU init failed: {e}")))?;
    criu.set_images_dir_fd(image_dir.as_raw_fd());
    criu.set_log_level(4);
    criu.set_log_file("dump.log".into());
    criu.set_pid(req.pid);
    criu.set_root(req.rootfs.to_string_lossy().into_owned());
    criu.set_leave_running(req.opts.leave_running);
    criu.set_ext_unix_sk(req.opts.ext_unix_sk);
    criu.set_shell_job(req.opts.shell_job);
    criu.set_tcp_established(req.opts.tcp_established);
    criu.set_file_locks(req.opts.file_locks);
    criu.set_orphan_pts_master(true);
    criu.set_manage_cgroups(true);
    criu.cgroups_mode(
        match req.opts.manage_cgroups_mode.unwrap_or(CgroupsMode::Soft) {
            CgroupsMode::Soft => CgMode::SOFT,
            CgroupsMode::Ignore => CgMode::IGNORE,
            CgroupsMode::Full => CgMode::FULL,
            CgroupsMode::Strict => CgMode::STRICT,
        },
    );

    if let Some(ref work) = work_dir {
        criu.set_work_dir_fd(work.as_raw_fd());
    }
    if let Some(ref freezer) = req.freezer_cgroup {
        if !freezer.is_empty() {
            criu.set_freeze_cgroup(freezer.clone());
        }
    }
    if let Some(ref parent) = req.opts.parent_path {
        let s = parent.to_string_lossy();
        if s.starts_with('/') {
            return Err(CriuError::Message("--parent-path must be relative".into()));
        }
        criu.set_parent_img(s.into_owned());
    }
    if req.opts.lazy_pages {
        criu.set_lazy_pages(true);
    }
    if let (Some(ref addr), Some(port)) = (&req.opts.page_server_address, req.opts.page_server_port)
    {
        criu.set_page_server(addr.clone(), i32::from(port));
    }
    if let Some(fd) = req.opts.status_fd {
        if !req.opts.lazy_pages {
            return Err(CriuError::Message(
                "status fd can only be used with lazy pages".into(),
            ));
        }
        criu.set_status_fd(fd);
    }

    // Keep fds alive across the dump RPC.
    let _image_dir = image_dir;
    let _work_dir = work_dir;

    criu.dump()
        .map_err(|e| CriuError::Message(format!("CRIU checkpoint failed: {e}")))?;
    Ok(())
}

#[cfg(not(all(feature = "native", target_os = "linux")))]
fn checkpoint_native(_req: &CheckpointRequest) -> Result<()> {
    Err(CriuError::Unavailable(
        "compiled without CRIU support. Checkpointing not available",
    ))
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn is_root() -> bool {
    libcrun_sys::rustix::process::getuid().as_raw() == 0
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
        let req = CheckpointRequest {
            pid: 1,
            rootfs: PathBuf::from("/"),
            freezer_cgroup: None,
            external_descriptors: None,
            opts: CheckpointRestoreOptions {
                image_path: Some(PathBuf::from("/tmp/crun-criu-test")),
                ..Default::default()
            },
        };
        if criu_available() {
            // May fail for not-root / missing criu; must not be Unavailable.
            let err = checkpoint(&req).unwrap_err();
            assert!(
                !matches!(err, CriuError::Unavailable(_)),
                "native feature on should not return Unavailable, got {err}"
            );
        } else {
            let err = checkpoint(&req).unwrap_err();
            assert!(matches!(err, CriuError::Unavailable(_)));
            let err = restore(Path::new("/"), "", &req.opts).unwrap_err();
            assert!(matches!(err, CriuError::Unavailable(_)));
        }
    }
}
