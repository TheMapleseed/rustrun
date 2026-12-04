//! CRIU checkpoint/restore options and native dump/restore.
//!
//! The public option surface matches C `libcrun_checkpoint_restore_options_s`.
//! Feature `native` enables dump/restore via the MIT-licensed `rust-criu` RPC
//! client (the same model as go-criu); without it, callers get the C
//! "compiled without CRIU support" errors.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::fmt;
use std::path::PathBuf;

use libcrun_sys as _;

#[cfg(all(feature = "native", target_os = "linux"))]
use std::path::Path;
#[cfg(all(feature = "native", target_os = "linux"))]
use std::sync::atomic::{AtomicI32, Ordering};

/// Restored init pid captured from CRIU `post-restore` notify.
#[cfg(all(feature = "native", target_os = "linux"))]
static RESTORE_PID: AtomicI32 = AtomicI32::new(0);

/// Hook for the restore in progress; the notify callback is a plain `fn`.
#[cfg(all(feature = "native", target_os = "linux"))]
static POST_RESTORE_HOOK: std::sync::Mutex<Option<PostRestoreHook>> = std::sync::Mutex::new(None);

#[cfg(all(feature = "native", target_os = "linux"))]
fn set_post_restore_hook(hook: Option<PostRestoreHook>) {
    match POST_RESTORE_HOOK.lock() {
        Ok(mut g) => *g = hook,
        Err(p) => *p.into_inner() = hook,
    }
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn current_post_restore_hook() -> Option<PostRestoreHook> {
    match POST_RESTORE_HOOK.lock() {
        Ok(g) => g.clone(),
        Err(p) => p.into_inner().clone(),
    }
}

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
    /// External bind mounts for dump (`criu_add_ext_mount`; key/val usually
    /// both the destination-in-rootfs path).
    pub external_mounts: Vec<(String, String)>,
    /// External namespaces for dump (`criu_add_external`), e.g.
    /// `net[<ino>]:extRootNetNS`.
    pub externals: Vec<String>,
    /// Optional CRIU RPC config file (`criu_set_config_file` / `org.criu.config`).
    pub config_file: Option<String>,
    pub opts: CheckpointRestoreOptions,
}

/// One OCI mount used to recreate missing destinations under `criu-root`
/// before CRIU restore (C `prepare_restore_mounts`).
#[derive(Debug, Clone)]
pub struct RestoreMount {
    pub destination: String,
    pub mount_type: Option<String>,
    pub source: Option<String>,
    pub is_bind: bool,
    pub nofollow: bool,
}

/// Called with the restored init pid at CRIU's `post-restore` notification,
/// before the container is resumed. An `Err` aborts the restore.
#[derive(Clone)]
pub struct PostRestoreHook(
    std::sync::Arc<dyn Fn(i32) -> std::result::Result<(), String> + Send + Sync>,
);

impl PostRestoreHook {
    pub fn new(f: impl Fn(i32) -> std::result::Result<(), String> + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(f))
    }

    pub fn call(&self, pid: i32) -> std::result::Result<(), String> {
        (self.0)(pid)
    }
}

impl fmt::Debug for PostRestoreHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PostRestoreHook")
    }
}

/// Inputs for a CRIU restore beyond CLI options.
#[derive(Debug, Clone)]
pub struct RestoreRequest {
    pub bundle: PathBuf,
    /// Container rootfs (absolute or relative to `bundle`).
    pub rootfs: PathBuf,
    /// Absolute freezer cgroup path for CRIU manage/freeze.
    pub freezer_cgroup: Option<String>,
    /// External bind mounts: `(key_in_rootfs, host_source)`.
    pub external_mounts: Vec<(String, String)>,
    /// Inherit-fd pairs for shared namespaces: `(fd, key)` e.g. `extRootNetNS`.
    pub inherit_fds: Vec<(i32, String)>,
    /// Shared time/ipc/uts namespace joins: `(ns, ns_file)` for `criu_join_ns_add`.
    pub join_ns: Vec<(String, String)>,
    /// Optional CRIU RPC config file (`criu_set_config_file` / `org.criu.config`).
    pub config_file: Option<String>,
    /// Mounts used only to ensure destinations exist under the restore root.
    pub prepare_mounts: Vec<RestoreMount>,
    /// Runs at `post-restore` (C `criu_notify` → `libcrun_restrict_mounts_in_container`).
    pub post_restore: Option<PostRestoreHook>,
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
    let cwd = std::env::current_dir().map_err(|e| {
        // C CLI `libcrun_fail_with_error (errno, "getcwd failed")`.
        CriuError::Message(format!(
            "getcwd failed: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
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
/// Returns the restored init pid when successful: the pid in CRIU's RESTORE
/// response (C `criu_restore_child`), or the one from its `post-restore`
/// notify when the response carries none.
pub fn restore(req: &RestoreRequest) -> Result<i32> {
    if !criu_available() {
        return Err(CriuError::Unavailable(
            "compiled without CRIU support. Restore not available",
        ));
    }
    restore_native(req)
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn apply_network_lock(criu: &mut rust_criu::Criu, method: NetworkLockMethod) {
    use rust_criu::rust_criu_protobuf::rpc::Criu_network_lock_method;
    let lock = match method {
        NetworkLockMethod::Default => return,
        NetworkLockMethod::Iptables => Criu_network_lock_method::IPTABLES,
        NetworkLockMethod::Nftables => Criu_network_lock_method::NFTABLES,
        NetworkLockMethod::Skip => Criu_network_lock_method::SKIP,
    };
    criu.set_network_lock(lock);
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn checkpoint_native(req: &CheckpointRequest) -> Result<()> {
    use std::fs::{self, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;

    use rust_criu::CgMode;

    if !is_root() {
        return Err(CriuError::Message("checkpointing requires root".into()));
    }

    let image_path = resolve_image_path(&req.opts)?;
    fs::create_dir_all(&image_path).map_err(|e| {
        CriuError::Message(format!(
            "error creating checkpoint directory `{}`: {}",
            image_path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    fs::set_permissions(&image_path, fs::Permissions::from_mode(0o700)).map_err(|e| {
        CriuError::Message(format!(
            "error setting permissions of checkpoint directory `{}`: {}",
            image_path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;

    let image_dir = OpenOptions::new()
        .read(true)
        .open(&image_path)
        .map_err(|e| {
            CriuError::Message(format!(
                "error opening checkpoint directory `{}`: {}",
                image_path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;

    // C writes `descriptors.json` only for a real dump (restore needs it to
    // reconnect stdio); a pre-dump returns before that step.
    if !req.opts.pre_dump
        && let Some(ref descriptors) = req.external_descriptors
    {
        let path = image_path.join("descriptors.json");
        fs::write(&path, descriptors).map_err(|e| {
            CriuError::Message(format!(
                "error saving CRIU descriptors file: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }

    let work_dir = match &req.opts.work_path {
        Some(p) => {
            fs::create_dir_all(p).map_err(|e| {
                CriuError::Message(format!(
                    "error creating CRIU work directory `{}`: {}",
                    p.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
            Some(OpenOptions::new().read(true).open(p).map_err(|e| {
                CriuError::Message(format!(
                    "error opening CRIU work directory `{}`: {}",
                    p.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?)
        }
        None => None,
    };

    let mut criu = new_criu()?;
    criu.set_images_dir_fd(image_dir.as_raw_fd());
    criu.set_log_level(4);
    criu.set_log_file("dump.log".into());
    criu.set_pid(req.pid);
    criu.set_root(req.rootfs.to_string_lossy().into_owned());
    criu.set_leave_running(req.opts.leave_running);
    criu.set_ext_unix_sk(req.opts.ext_unix_sk);
    criu.set_shell_job(req.opts.shell_job);
    criu.set_tcp_established(req.opts.tcp_established);
    if req.opts.tcp_close {
        criu.set_tcp_close(true);
    }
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
    apply_network_lock(&mut criu, req.opts.network_lock_method);

    if let Some(ref work) = work_dir {
        criu.set_work_dir_fd(work.as_raw_fd());
    }
    if let Some(ref freezer) = req.freezer_cgroup
        && !freezer.is_empty()
    {
        criu.set_freeze_cgroup(freezer.clone());
    }
    let mut mem_track_checked = false;
    // C: a parent path (second pre-dump, or the final dump after a pre-dump)
    // needs memory tracking so CRIU can tell which pages changed since then.
    if let Some(ref parent) = req.opts.parent_path {
        let supported = criu
            .check_mem_track()
            .map_err(|e| CriuError::Message(format!("CRIU feature checking failed: {e}")))?;
        if !supported {
            return Err(CriuError::Message(
                "CRIU memory tracking not supported".into(),
            ));
        }
        mem_track_checked = true;
        criu.set_track_mem(true);

        let s = parent.to_string_lossy();
        // Relative to the image path (something like `../previous-dump`).
        if s.starts_with('/') {
            return Err(CriuError::Message("--parent-path must be relative".into()));
        }
        match fs::metadata(image_path.join(parent)) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(CriuError::Message(format!(
                    "invalid --parent-path: {}",
                    crun_utils::errno_message(
                        libcrun_sys::rustix::io::Errno::NOTDIR.raw_os_error()
                    )
                )));
            }
            Err(e) => {
                return Err(CriuError::Message(format!(
                    "invalid --parent-path: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                )));
            }
        }
        criu.set_parent_img(s.into_owned());
    }
    if req.opts.lazy_pages {
        criu.set_lazy_pages(true);
    }
    if let (Some(addr), Some(port)) = (&req.opts.page_server_address, req.opts.page_server_port) {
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
    for (key, val) in &req.external_mounts {
        criu.set_external_mount(key.clone(), val.clone());
    }
    for external in &req.externals {
        criu.add_external(external.clone());
    }
    if let Some(ref config_file) = req.config_file {
        criu.set_config_file(config_file.clone());
    }

    // Keep fds alive across the dump RPC.
    let _image_dir = image_dir;
    let _work_dir = work_dir;

    if req.opts.pre_dump {
        // C: criu_check_mem_track() then criu_set_track_mem(true) before pre_dump.
        // Feature-check uses a separate swrk session and does not clear dump opts.
        if !mem_track_checked {
            let supported = criu
                .check_mem_track()
                .map_err(|e| CriuError::Message(format!("CRIU feature checking failed: {e}")))?;
            if !supported {
                return Err(CriuError::Message(
                    "CRIU memory tracking not supported".into(),
                ));
            }
        }
        criu.set_track_mem(true);
        criu.pre_dump()
            .map_err(|e| CriuError::Message(format!("CRIU pre-dump failed: {e}")))?;
    } else {
        criu.dump()
            .map_err(|e| CriuError::Message(format!("CRIU checkpoint failed: {e}")))?;
    }
    Ok(())
}

#[cfg(not(all(feature = "native", target_os = "linux")))]
fn checkpoint_native(_req: &CheckpointRequest) -> Result<()> {
    Err(CriuError::Unavailable(
        "compiled without CRIU support. Checkpointing not available",
    ))
}

/// Send the restored pty master to the console socket (C `send_fd_to_socket`).
/// Without a console socket the master is simply dropped, as in C.
#[cfg(all(feature = "native", target_os = "linux"))]
fn forward_console_master(
    console_socket: Option<&std::path::Path>,
    master: &std::os::fd::OwnedFd,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    let Some(path) = console_socket else {
        return Ok(());
    };
    let stream = UnixStream::connect(path).map_err(|e| {
        CriuError::Message(format!("connect console socket `{}`: {e}", path.display()))
    })?;
    libcrun_sys::send_fd_as(&stream, master.as_raw_fd(), &[]).map_err(|e| {
        CriuError::Message(format!(
            "send console master to `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn restore_notify_cb(
    script: &str,
    notify: &rust_criu::rust_criu_protobuf::rpc::Criu_notify,
    _fd: Option<std::os::fd::BorrowedFd<'_>>,
) -> i32 {
    if notify.has_pid()
        && notify.pid() > 0
        && (script == "post-restore" || RESTORE_PID.load(Ordering::SeqCst) <= 0)
    {
        RESTORE_PID.store(notify.pid(), Ordering::SeqCst);
    }
    if script == "post-restore"
        && let Some(hook) = current_post_restore_hook()
    {
        // The container is not resumed until we acknowledge this notification.
        if let Err(e) = hook.call(notify.pid()) {
            eprintln!("cannot set the flags of the restored mounts: {e}");
            return -1;
        }
    }
    0
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn restore_native(req: &RestoreRequest) -> Result<i32> {
    use std::fs::{self, OpenOptions};
    use std::os::fd::AsRawFd;

    use rust_criu::CgMode;

    if !is_root() {
        return Err(CriuError::Message("restoring requires root".into()));
    }

    let image_path = resolve_image_path(&req.opts)?;
    let image_dir = OpenOptions::new()
        .read(true)
        .open(&image_path)
        .map_err(|e| {
            CriuError::Message(format!(
                "error opening checkpoint directory `{}`: {}",
                image_path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;

    let work_dir = match &req.opts.work_path {
        Some(p) => {
            fs::create_dir_all(p).map_err(|e| {
                CriuError::Message(format!(
                    "error creating CRIU work directory `{}`: {}",
                    p.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
            Some(OpenOptions::new().read(true).open(p).map_err(|e| {
                CriuError::Message(format!(
                    "error opening CRIU work directory `{}`: {}",
                    p.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?)
        }
        None => None,
    };

    let rootfs_abs = if req.rootfs.is_absolute() {
        req.rootfs.clone()
    } else {
        req.bundle.join(&req.rootfs)
    };

    // C: mount rootfs at `$bundle/criu-root` for the restore.
    let criu_root = req.bundle.join("criu-root");
    fs::create_dir_all(&criu_root).map_err(|e| {
        CriuError::Message(format!(
            "error creating restore directory `{}`: {}",
            criu_root.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    libcrun_sys::rustix::mount::mount_bind_recursive(&rootfs_abs, &criu_root).map_err(|e| {
        CriuError::Message(format!(
            "error mounting restore directory `{}`: {}",
            criu_root.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    // Undo the bind mount and remove the temporary directory once the
    // restore is done; failures here do not change the restore's outcome.
    let cleanup_criu_root = |criu_root: &Path| {
        use libcrun_sys::rustix::mount::{UnmountFlags, unmount};
        let _ = unmount(criu_root, UnmountFlags::DETACH);
        let _ = fs::remove_dir(criu_root);
    };

    let result = (|| {
        prepare_restore_mounts(&criu_root, &req.prepare_mounts)?;

        let mut criu = new_criu()?;
        criu.set_images_dir_fd(image_dir.as_raw_fd());
        criu.set_log_level(4);
        criu.set_log_file("restore.log".into());
        criu.set_root(criu_root.to_string_lossy().into_owned());
        criu.set_ext_unix_sk(req.opts.ext_unix_sk);
        criu.set_shell_job(req.opts.shell_job);
        criu.set_tcp_established(req.opts.tcp_established);
        if req.opts.tcp_close {
            criu.set_tcp_close(true);
        }
        criu.set_file_locks(req.opts.file_locks);
        criu.set_orphan_pts_master(true);
        criu.set_manage_cgroups(true);
        criu.set_rst_sibling(true);
        criu.cgroups_mode(
            match req.opts.manage_cgroups_mode.unwrap_or(CgroupsMode::Soft) {
                CgroupsMode::Soft => CgMode::SOFT,
                CgroupsMode::Ignore => CgMode::IGNORE,
                CgroupsMode::Full => CgMode::FULL,
                CgroupsMode::Strict => CgMode::STRICT,
            },
        );
        apply_network_lock(&mut criu, req.opts.network_lock_method);
        if let Some(ref work) = work_dir {
            criu.set_work_dir_fd(work.as_raw_fd());
        }
        if let Some(ref freezer) = req.freezer_cgroup
            && !freezer.is_empty()
        {
            criu.set_freeze_cgroup(freezer.clone());
        }
        if req.opts.lazy_pages {
            let supported = criu
                .check_lazy_pages()
                .map_err(|e| CriuError::Message(format!("CRIU feature checking failed: {e}")))?;
            if !supported {
                return Err(CriuError::Message("CRIU lazy pages not supported".into()));
            }
            criu.set_lazy_pages(true);
        }
        if let Some(ref profile) = req.opts.lsm_profile {
            criu.set_lsm_profile(profile.clone());
        }
        if let Some(ref ctx) = req.opts.lsm_mount_context {
            criu.set_lsm_mount_context(ctx.clone());
        }
        if let Some(ref config_file) = req.config_file {
            criu.set_config_file(config_file.clone());
        }
        for (key, source) in &req.external_mounts {
            criu.set_external_mount(key.clone(), source.clone());
        }
        for (fd, key) in &req.inherit_fds {
            criu.add_inherit_fd(*fd, key.clone()).map_err(|e| {
                // C `CRIU: failed adding fd` with libcriu `-ret` errno.
                CriuError::Message(format!("CRIU: failed adding fd: {e}"))
            })?;
        }
        for (ns, ns_file) in &req.join_ns {
            criu.join_ns_add(ns.clone(), ns_file.clone(), None);
        }

        apply_descriptors_inherit(&image_path, &mut criu)?;

        RESTORE_PID.store(0, Ordering::SeqCst);
        criu.set_notify_scripts(true);
        criu.set_notify_cb(restore_notify_cb);

        let _image_dir = image_dir;
        let _work_dir = work_dir;

        set_post_restore_hook(req.post_restore.clone());
        let restored = criu.restore();
        set_post_restore_hook(None);
        let reported_pid =
            restored.map_err(|e| CriuError::Message(format!("CRIU restoring failed: {e}")))?;

        // C `orphan-pts-master`: hand the restored pty master to `--console-socket`.
        if let Some(master) = criu.take_orphan_pts_master_fd() {
            forward_console_master(req.opts.console_socket.as_deref(), &master)?;
        }

        // C `criu_restore_child` returns the pid from CRIU's RESTORE response;
        // the notify-reported pid only stands in when the response has none.
        let pid = reported_pid.unwrap_or_else(|| RESTORE_PID.load(Ordering::SeqCst));
        if pid <= 0 {
            return Err(CriuError::Message(
                "CRIU restore succeeded but restored pid was not reported".into(),
            ));
        }
        Ok(pid)
    })();

    cleanup_criu_root(&criu_root);
    result
}

/// Recreate missing mount destinations under the restore root (C
/// `prepare_restore_mounts`). Temporary bind mounts are undone before return.
#[cfg(all(feature = "native", target_os = "linux"))]
fn prepare_restore_mounts(root: &Path, mounts: &[RestoreMount]) -> Result<()> {
    use std::os::fd::AsRawFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::mount::{UnmountFlags, mount_bind, unmount};

    let root_s = root.to_string_lossy().into_owned();
    let root_fd = open(root, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).map_err(|e| {
        CriuError::Message(format!(
            "error opening container root directory `{root_s}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let path_error = |e: crun_utils::PathError| CriuError::Message(e.to_string());

    let mut mounted: Vec<&str> = Vec::new();
    let mut result = (|| {
        for m in mounts {
            if matches!(m.mount_type.as_deref(), Some("cgroup") | Some("cgroup2")) {
                continue;
            }
            if destination_on_tmpfs(&m.destination, mounts) {
                continue;
            }
            validate_destination(&m.destination)?;
            let mut is_dir = true;
            if m.is_bind {
                if m.nofollow {
                    return Err(CriuError::Message(
                        "CRIU does not support `src-nofollow` for bind mounts".into(),
                    ));
                }
                if let Some(src) = m.source.as_deref() {
                    is_dir = crun_utils::dir_p(src, false).map_err(path_error)?;
                }
            }
            let mode = Mode::from_bits_truncate(0o755);
            if is_dir {
                crun_utils::safe_ensure_directory_at(&root_fd, &root_s, &m.destination, mode)
            } else {
                crun_utils::safe_ensure_file_at(&root_fd, &root_s, &m.destination, mode)
            }
            .map_err(path_error)?;

            // Mount a bind source now so the mountpoints of nested mounts are
            // created in the source, where CRIU expects them. Not recursive:
            // the source might contain the root itself.
            if m.is_bind
                && let Some(source) = m.source.as_deref()
            {
                let dst_fd = crun_utils::safe_openat(
                    &root_fd,
                    Some(&root_s),
                    &m.destination,
                    OFlags::PATH | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(path_error)?;
                let fd_path = format!("/proc/self/fd/{}", dst_fd.as_raw_fd());
                mount_bind(source, fd_path.as_str()).map_err(|e| {
                    CriuError::Message(format!(
                        "bind mount `{source}` to `{}`: {}",
                        m.destination,
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                mounted.push(&m.destination);
            }
        }
        Ok(())
    })();

    // The bind mounts are only needed to create the mountpoints; CRIU restores
    // the mounts itself, so undo them in reverse order.
    for dest in mounted.iter().rev() {
        let Ok(dst_fd) = crun_utils::safe_openat(
            &root_fd,
            Some(&root_s),
            dest,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let fd_path = format!("/proc/self/fd/{}", dst_fd.as_raw_fd());
        if let Err(e) = unmount(fd_path.as_str(), UnmountFlags::DETACH)
            && result.is_ok()
        {
            result = Err(CriuError::Message(format!(
                "unmount `{dest}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            )));
        }
    }
    result
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn destination_on_tmpfs(dest: &str, mounts: &[RestoreMount]) -> bool {
    let dest_len = dest.len();
    for other in mounts {
        if other.mount_type.as_deref() != Some("tmpfs") {
            continue;
        }
        let mount_len = other.destination.len();
        if mount_len < dest_len
            && dest.as_bytes().get(mount_len) == Some(&b'/')
            && dest.starts_with(&other.destination)
        {
            return true;
        }
    }
    false
}

/// Reject destinations that climb above the root lexically; symlinks are
/// confined by the in-root `safe_*` resolution.
#[cfg(all(feature = "native", target_os = "linux"))]
fn validate_destination(dest: &str) -> Result<()> {
    let mut depth = 0_i32;
    for comp in Path::new(dest.trim_start_matches('/')).components() {
        match comp {
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(CriuError::Message(format!(
                        "invalid mount destination `{dest}`"
                    )));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn apply_descriptors_inherit(image_path: &Path, criu: &mut rust_criu::Criu) -> Result<()> {
    use std::fs;

    let path = image_path.join("descriptors.json");
    let Ok(body) = fs::read_to_string(&path) else {
        return Ok(());
    };
    let Ok(values) = serde_json::from_str::<Vec<String>>(&body) else {
        return Ok(());
    };
    for (i, target) in values.iter().enumerate() {
        if !target.starts_with("pipe:") {
            continue;
        }
        let fd = i as i32;
        // Stdio fds are typically 0/1/2 without CLOEXEC.
        if fd > 2 {
            continue;
        }
        criu.add_inherit_fd(fd, target.clone()).map_err(|e| {
            // C `CRIU: failed adding fd` with libcriu `-ret` errno.
            CriuError::Message(format!("CRIU: failed adding fd: {e}"))
        })?;
    }
    Ok(())
}

#[cfg(not(all(feature = "native", target_os = "linux")))]
fn restore_native(_req: &RestoreRequest) -> Result<i32> {
    Err(CriuError::Unavailable(
        "compiled without CRIU support. Restore not available",
    ))
}

#[cfg(all(feature = "native", target_os = "linux"))]
fn is_root() -> bool {
    libcrun_sys::rustix::process::getuid().as_raw() == 0
}

/// `PATH` used when the environment has none (the usual root search order).
#[cfg(all(feature = "native", target_os = "linux"))]
const DEFAULT_CRIU_SEARCH_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[cfg(all(feature = "native", target_os = "linux"))]
fn new_criu() -> Result<rust_criu::Criu> {
    let binary = criu_binary()?;
    rust_criu::Criu::new_with_criu_path(binary.to_string_lossy().into_owned())
        .map_err(|e| CriuError::Message(format!("CRIU init failed: {e}")))
}

/// Locate `criu` the way libcriu does (the first executable `criu` on
/// `PATH`), but only run it if nobody other than root or the caller could
/// have replaced it: it runs with the caller's full privileges. Relative
/// `PATH` entries are skipped, since they would resolve against the bundle.
#[cfg(all(feature = "native", target_os = "linux"))]
fn criu_binary() -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let search = std::env::var_os("PATH")
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| DEFAULT_CRIU_SEARCH_PATH.into());
    for dir in std::env::split_paths(&search) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join("criu");
        match std::fs::metadata(&candidate) {
            Ok(meta) if meta.is_file() && meta.permissions().mode() & 0o111 != 0 => {
                return trusted_executable(&candidate);
            }
            _ => continue,
        }
    }
    Err(CriuError::Message("cannot find `criu` in PATH".into()))
}

/// Resolve `candidate` to its real path and require that the file and every
/// directory above it is owned by root or the caller and not writable by
/// others (nor by a group other than root). The resolved path is what gets
/// executed, so a symlink in a less trusted directory cannot be swapped later.
#[cfg(all(feature = "native", target_os = "linux"))]
fn trusted_executable(candidate: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;

    let real = std::fs::canonicalize(candidate).map_err(|e| {
        CriuError::Message(format!(
            "cannot resolve `{}`: {}",
            candidate.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let euid = libcrun_sys::rustix::process::geteuid().as_raw();
    let mut next = Some(real.as_path());
    while let Some(path) = next {
        let meta = std::fs::metadata(path).map_err(|e| {
            CriuError::Message(format!(
                "cannot stat `{}`: {}",
                path.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        if meta.uid() != 0 && meta.uid() != euid {
            return Err(CriuError::Message(format!(
                "refusing to run `{}`: `{}` is owned by uid {}",
                candidate.display(),
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.mode();
        if mode & 0o002 != 0 || (mode & 0o020 != 0 && meta.gid() != 0) {
            return Err(CriuError::Message(format!(
                "refusing to run `{}`: `{}` is writable by other users",
                candidate.display(),
                path.display()
            )));
        }
        next = path.parent();
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "native", target_os = "linux"))]
    #[test]
    fn trusted_executable_accepts_system_binary() {
        let real = trusted_executable(Path::new("/bin/sh")).unwrap();
        assert!(real.is_absolute());
    }

    #[cfg(all(feature = "native", target_os = "linux"))]
    #[test]
    fn trusted_executable_rejects_world_writable_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("criu-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let bin = dir.join("criu");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let err = trusted_executable(&bin).unwrap_err().to_string();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(err.contains("writable by other users"), "{err}");
    }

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
            external_mounts: Vec::new(),
            externals: Vec::new(),
            config_file: None,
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
            let restore_req = RestoreRequest {
                bundle: PathBuf::from("/tmp"),
                rootfs: PathBuf::from("rootfs"),
                freezer_cgroup: None,
                external_mounts: Vec::new(),
                inherit_fds: Vec::new(),
                join_ns: Vec::new(),
                config_file: None,
                prepare_mounts: Vec::new(),
                post_restore: None,
                opts: req.opts.clone(),
            };
            let err = restore(&restore_req).unwrap_err();
            assert!(matches!(err, CriuError::Unavailable(_)));
        }
    }
}
