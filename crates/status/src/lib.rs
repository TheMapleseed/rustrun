//! On-disk status and container listing.
//!
//! See `docs/status-layout.md` for the wire format under `<state_root>/<id>/`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// On-disk `status` file contents (`libcrun_write_container_status`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusFile {
    pub pid: i64,
    #[serde(rename = "process-start-time")]
    pub process_start_time: u64,
    #[serde(rename = "cgroup-path", default)]
    pub cgroup_path: String,
    #[serde(default)]
    pub scope: String,
    pub rootfs: String,
    #[serde(rename = "systemd-cgroup", default)]
    pub systemd_cgroup: bool,
    pub bundle: String,
    pub created: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub detached: bool,
    #[serde(rename = "no-new-keyring", default)]
    pub no_new_keyring: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_descriptors: Option<String>,
    #[serde(
        rename = "rootfs-mount-id",
        default,
        skip_serializing_if = "is_zero_u64"
    )]
    pub rootfs_mount_id: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

impl StatusFile {
    pub fn from_json(data: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(data)
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// OCI / crun container lifecycle string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    Creating,
    Created,
    Running,
    Stopped,
    Paused,
}

impl ContainerState {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerState::Creating => "creating",
            ContainerState::Created => "created",
            ContainerState::Running => "running",
            ContainerState::Stopped => "stopped",
            ContainerState::Paused => "paused",
        }
    }
}

#[derive(Debug)]
pub enum StatusError {
    InvalidId(String),
    Io(io::Error),
    Json(serde_json::Error),
    NotFound(String),
    Message(String),
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StatusError::InvalidId(id) => write!(f, "invalid container ID `{id}`"),
            StatusError::Io(e) => write!(
                f,
                "{}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ),
            StatusError::Json(e) => write!(f, "{e}"),
            StatusError::NotFound(id) => write!(f, "container `{id}` does not exist"),
            StatusError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for StatusError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StatusError::Io(e) => Some(e),
            StatusError::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for StatusError {
    fn from(value: io::Error) -> Self {
        StatusError::Io(value)
    }
}

impl From<serde_json::Error> for StatusError {
    fn from(value: serde_json::Error) -> Self {
        StatusError::Json(value)
    }
}

fn is_valid_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+')
}

/// Match C `validate_id`.
pub fn validate_id(id: &str) -> Result<(), StatusError> {
    if id.is_empty() {
        return Err(StatusError::Message("empty container ID".into()));
    }
    if id.starts_with('.') {
        return Err(StatusError::InvalidId(id.to_string()));
    }
    if let Some(bad) = id.chars().find(|c| !is_valid_id_char(*c)) {
        return Err(StatusError::Message(format!(
            "invalid character `{bad}` in the container ID `{id}`"
        )));
    }
    Ok(())
}

/// Resolve the run directory the same way as C `get_run_directory`.
pub fn resolve_run_directory(state_root: Option<&str>) -> PathBuf {
    if let Some(root) = state_root
        && !root.is_empty()
    {
        return PathBuf::from(root);
    }
    PathBuf::from(default_run_directory(
        std::env::var("XDG_RUNTIME_DIR").ok().as_deref(),
    ))
}

/// Default OCI runtime state root.
///
/// Stays under `…/crun` so `rustrun` remains a drop-in for Podman/CRI-O/containerd
/// that already expect the historic crun state directory layout.
pub fn default_run_directory(xdg_runtime_dir: Option<&str>) -> String {
    match xdg_runtime_dir {
        Some(dir) if !dir.is_empty() => format!("{dir}/crun"),
        _ => "/run/crun".to_string(),
    }
}

/// C `libcrun_get_state_directory`: `<run_dir>/<id>` for a validated id.
pub fn container_state_directory(run_dir: &Path, id: &str) -> Result<PathBuf, StatusError> {
    validate_id(id)?;
    Ok(run_dir.join(id))
}

pub fn container_status_path(run_dir: &Path, id: &str) -> Result<PathBuf, StatusError> {
    Ok(container_state_directory(run_dir, id)?.join("status"))
}

/// C `get_shared_empty_directory_path` path component under the run dir.
pub fn shared_empty_directory_path(run_dir: &Path) -> PathBuf {
    run_dir.join(".empty-directory")
}

/// Ensure `<run_dir>/.empty-directory` exists at mode `0555` (C
/// `get_shared_empty_directory_path`).
pub fn ensure_shared_empty_directory(run_dir: &Path) -> Result<PathBuf, StatusError> {
    let path = shared_empty_directory_path(run_dir);
    let s = path.to_string_lossy();
    crun_utils::ensure_directory(
        s.as_ref(),
        libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o555),
        false,
    )
    .map_err(|e| StatusError::Message(e.to_string()))?;
    Ok(path)
}

/// State root + helpers for one runtime instance.
#[derive(Debug, Clone)]
pub struct StatusStore {
    pub run_dir: PathBuf,
}

impl StatusStore {
    pub fn new(state_root: Option<&str>) -> Self {
        Self {
            run_dir: resolve_run_directory(state_root),
        }
    }

    pub fn ensure_run_dir(&self) -> Result<(), StatusError> {
        // C `crun_ensure_directory(root, 0700, false)`.
        let path = self.run_dir.to_string_lossy();
        crun_utils::ensure_directory(
            path.as_ref(),
            libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o700),
            false,
        )
        .map_err(|e| StatusError::Message(e.to_string()))?;
        Ok(())
    }

    /// C `get_shared_empty_directory_path` using this store's run dir.
    pub fn ensure_shared_empty_directory(&self) -> Result<PathBuf, StatusError> {
        ensure_shared_empty_directory(&self.run_dir)
    }

    pub fn state_dir(&self, id: &str) -> Result<PathBuf, StatusError> {
        container_state_directory(&self.run_dir, id)
    }

    pub fn status_path(&self, id: &str) -> Result<PathBuf, StatusError> {
        container_status_path(&self.run_dir, id)
    }

    /// C `libcrun_status_check_directories`: atomically reserve the id by
    /// creating its state directory with mode `0700`.
    pub fn create_state_dir(&self, id: &str) -> Result<PathBuf, StatusError> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = self.state_dir(id)?;
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(StatusError::Message(
                format!("container `{id}` already exists"),
            )),
            Err(e) => Err(StatusError::Message(format!(
                "cannot create state directory for `{id}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))),
        }
    }

    pub fn read_status(&self, id: &str) -> Result<StatusFile, StatusError> {
        let path = self.status_path(id)?;
        match fs::read_to_string(&path) {
            Ok(data) => Ok(StatusFile::from_json(&data)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(StatusError::NotFound(id.to_string()))
            }
            Err(e) => Err(StatusError::Io(e)),
        }
    }

    /// Atomic write via `status.tmp` then rename (matches C).
    pub fn write_status(&self, id: &str, status: &StatusFile) -> Result<(), StatusError> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = self.state_dir(id)?;
        let path = dir.join("status");
        let tmp = dir.join("status.tmp");
        let body = status.to_json_pretty()?;
        {
            // C: `open (file_tmp, O_CREAT | O_WRONLY | O_CLOEXEC, 0700)`.
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o700)
                .custom_flags(libcrun_sys::rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Remove `<run_dir>/<id>/` entirely (C `libcrun_container_delete_status`).
    ///
    /// Uses a path-stack walk that only keeps one `readdir` fd open at a time
    /// so deeply nested state dirs still delete under a low `RLIMIT_NOFILE`
    /// (C `rmdirfd`).
    pub fn delete_status(&self, id: &str) -> Result<(), StatusError> {
        let dir = self.state_dir(id)?;
        if !dir.exists() {
            return Err(StatusError::NotFound(id.to_string()));
        }
        remove_dir_tree_low_fd(&dir).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                StatusError::NotFound(id.to_string())
            } else {
                StatusError::Io(e)
            }
        })?;
        Ok(())
    }

    /// Container IDs that have a `status` file under the run directory.
    pub fn list_ids(&self) -> Result<Vec<String>, StatusError> {
        let mut ids = Vec::new();
        let entries = match fs::read_dir(&self.run_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ids),
            Err(e) => {
                // C `libcrun_get_containers_list` → `cannot opendir `%s``.
                return Err(StatusError::Message(format!(
                    "cannot opendir `{}`: {}",
                    self.run_dir.display(),
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                )));
            }
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            if entry.path().join("status").is_file() {
                ids.push(name.to_string());
            }
        }
        ids.sort();
        Ok(ids)
    }
}

/// Remove a directory tree while holding at most one `readdir` fd (C `rmdirfd`).
fn remove_dir_tree_low_fd(root: &Path) -> io::Result<()> {
    let mut dirs = vec![root.to_path_buf()];
    let mut files = Vec::new();
    let mut i = 0;
    while i < dirs.len() {
        let dir = dirs[i].clone();
        match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    let path = entry.path();
                    let file_type = match entry.file_type() {
                        Ok(t) => t,
                        Err(_) => continue,
                    };
                    if file_type.is_dir() {
                        dirs.push(path);
                    } else {
                        files.push(path);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        i += 1;
    }
    for path in files {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    for path in dirs.into_iter().rev() {
        match fs::remove_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Parsed subset of `/proc/<pid>/stat` (C `struct pid_stat`).
#[derive(Debug, Clone, Copy)]
pub struct PidStat {
    pub state: char,
    pub num_threads: i64,
    pub starttime: u64,
}

/// Read state / num_threads / starttime from `/proc/<pid>/stat`.
///
/// C `read_pid_stat`: `ENOENT`/`ESRCH` on open return a zeroed stat so callers
/// treat the process as already exited (do not hard-error).
pub fn read_pid_stat(pid: i64) -> Result<PidStat, StatusError> {
    if pid <= 0 {
        return Err(StatusError::Message(format!("invalid pid `{pid}`")));
    }
    let path = Path::new("/proc").join(pid.to_string()).join("stat");
    let buffer = match fs::read_to_string(&path) {
        Ok(b) => b,
        Err(e) => {
            let errno = e.raw_os_error().unwrap_or(0);
            // C: ENOENT / ESRCH → memset(st,0); return 0.
            if e.kind() == io::ErrorKind::NotFound || errno == libc_esrch() {
                return Ok(PidStat {
                    state: '\0',
                    num_threads: 0,
                    starttime: 0,
                });
            }
            return Err(StatusError::Message(format!(
                "open state file `{}`: {}",
                path.display(),
                crun_utils::errno_message(errno)
            )));
        }
    };
    parse_pid_stat(&buffer)
}

fn libc_esrch() -> i32 {
    #[cfg(unix)]
    {
        libcrun_sys::rustix::io::Errno::SRCH.raw_os_error()
    }
    #[cfg(not(unix))]
    {
        3
    }
}

fn parse_pid_stat(buffer: &str) -> Result<PidStat, StatusError> {
    // Comm may contain spaces/`()`; take everything after the last ')'.
    let Some(after_comm) = buffer.rsplit_once(')').map(|(_, rest)| rest) else {
        return Err(StatusError::Message("could not read process state".into()));
    };
    let s = after_comm.trim_start();
    let mut chars = s.chars();
    let Some(state) = chars.next() else {
        return Err(StatusError::Message("could not read process state".into()));
    };
    let mut rest = chars.as_str();
    let mut num_threads = 0_i64;
    let mut starttime_str = None;
    for i in 0..19 {
        let Some(idx) = rest.find(' ') else {
            return Err(StatusError::Message(
                "could not read process start time".into(),
            ));
        };
        rest = &rest[idx + 1..];
        if i == 16 {
            num_threads = rest
                .split_whitespace()
                .next()
                .and_then(|t| t.parse().ok())
                .unwrap_or(0);
        }
        if i == 18 {
            starttime_str = rest.split_whitespace().next();
        }
    }
    let starttime = starttime_str
        .ok_or_else(|| StatusError::Message("could not read process start time".into()))?
        .parse::<u64>()
        .map_err(|_| StatusError::Message("parse process start time".into()))?;
    Ok(PidStat {
        state,
        num_threads,
        starttime,
    })
}

/// True if the status pid still refers to the same process (C `libcrun_check_pid_valid`).
///
/// `process_start_time == 0` means legacy status without start time → accept if `/proc` exists.
/// Stat read errors are treated as not valid (use [`check_pid_valid_result`] to propagate).
pub fn check_pid_valid(status: &StatusFile) -> bool {
    check_pid_valid_result(status).unwrap_or(false)
}

/// Like [`check_pid_valid`], but `/proc` stat read failures propagate (C return -1).
pub fn check_pid_valid_result(status: &StatusFile) -> Result<bool, StatusError> {
    if status.pid <= 0 {
        return Ok(false);
    }
    if status.process_start_time == 0 {
        return Ok(Path::new("/proc").join(status.pid.to_string()).exists());
    }
    let st = read_pid_stat(status.pid)?;
    if status.process_start_time != st.starttime || st.state == 'X' {
        return Ok(false);
    }
    // Leader zombie with no other threads → stopped.
    if st.state == 'Z' && st.num_threads <= 1 {
        return Ok(false);
    }
    Ok(true)
}

/// Whether the container init is still running (C `libcrun_is_container_running`).
///
/// `kill(pid, 0)` first: `ESRCH` → not running; other errors propagate; success
/// then confirms starttime via [`check_pid_valid_result`].
pub fn is_container_running(status: &StatusFile) -> Result<bool, StatusError> {
    if status.pid <= 0 {
        return Ok(false);
    }
    let Some(pid) = libcrun_sys::rustix::process::Pid::from_raw(status.pid as i32) else {
        return Ok(false);
    };
    match libcrun_sys::rustix::process::test_kill_process(pid) {
        Ok(()) => check_pid_valid_result(status),
        Err(e) if e == libcrun_sys::rustix::io::Errno::SRCH => Ok(false),
        Err(e) => Err(StatusError::Message(format!(
            "kill container process {}: {}",
            status.pid,
            crun_utils::errno_message(e.raw_os_error())
        ))),
    }
}

/// Whether the container cgroup is frozen (C `libcrun_cgroup_is_container_paused`).
///
/// Missing cgroup (ENOENT/ENODEV) propagates as an error — callers like `exec`
/// must not treat a gone cgroup as “not paused”.
pub fn is_container_paused(status: &StatusFile) -> Result<bool, StatusError> {
    match cgroup_pause_probe(status) {
        PauseProbe::Paused => Ok(true),
        PauseProbe::NotPaused => Ok(false),
        PauseProbe::Gone => Err(StatusError::Message(format!(
            "cgroup `{}` no longer exists",
            status.cgroup_path
        ))),
    }
}

pub fn exec_fifo_path(state_dir: &Path) -> PathBuf {
    state_dir.join("exec.fifo")
}

fn has_exec_fifo(store: &StatusStore, id: &str) -> bool {
    store
        .state_dir(id)
        .map(|d| exec_fifo_path(&d).exists())
        .unwrap_or(false)
}

/// Create the OCI `exec.fifo` used to gate `start` (C `libcrun_container_create`).
pub fn create_exec_fifo(state_dir: &Path) -> Result<(), StatusError> {
    let path = exec_fifo_path(state_dir);
    if path.exists() {
        return Ok(());
    }
    #[cfg(all(
        unix,
        not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos"
        ))
    ))]
    {
        use libcrun_sys::rustix::fs::{self, CWD, Mode, OFlags};
        // C `libcrun_status_create_exec_fifo`: mkfifo(..., 0600) then
        // open(O_NONBLOCK|O_CLOEXEC) — validate the pipe early.
        match fs::mkfifoat(CWD, &path, Mode::from_raw_mode(0o600)) {
            Ok(()) => {}
            Err(e) if e == libcrun_sys::rustix::io::Errno::EXIST => {}
            Err(e) => {
                return Err(StatusError::Message(format!(
                    "mkfifo: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
        match fs::openat(
            CWD,
            &path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                drop(fd);
                Ok(())
            }
            Err(e) => Err(StatusError::Message(format!(
                "cannot open pipe `{}`: {}",
                path.display(),
                crun_utils::errno_message(e.raw_os_error())
            ))),
        }
    }
    // Apple / other: rustix has no mkfifoat; shell out to `mkfifo`.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        not(unix)
    ))]
    {
        let status = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("0600")
            .arg(&path)
            .status()
            .map_err(|e| {
                StatusError::Message(format!(
                    "mkfifo: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        if status.success() {
            Ok(())
        } else {
            Err(StatusError::Message("mkfifo".into()))
        }
    }
}

/// Result of probing whether a container cgroup is frozen.
enum PauseProbe {
    Paused,
    NotPaused,
    /// Cgroup vanished (C `libcrun_cgroup_is_container_paused` ENOENT/ENODEV).
    Gone,
}

/// Best-effort pause probe: cgroup v2 `cgroup.freeze` or v1 `freezer.state`.
///
/// When every candidate path is missing with ENOENT/ENODEV (cgroup cleaned up
/// while the pid still looks alive), returns [`PauseProbe::Gone`] so
/// `resolve_state` can report `stopped` like C.
fn cgroup_pause_probe(status: &StatusFile) -> PauseProbe {
    if status.cgroup_path.is_empty() {
        return PauseProbe::NotPaused;
    }
    let path = status.cgroup_path.trim_start_matches('/');
    let candidates = [
        (format!("/sys/fs/cgroup/{path}/cgroup.freeze"), "1"),
        (
            format!("/sys/fs/cgroup{}/cgroup.freeze", status.cgroup_path),
            "1",
        ),
        (
            format!("/sys/fs/cgroup/freezer/{path}/freezer.state"),
            "FROZEN",
        ),
        (
            format!("/sys/fs/cgroup/freezer{}/freezer.state", status.cgroup_path),
            "FROZEN",
        ),
    ];
    // `Gone` means the cgroup directory itself is missing. A cgroup that exists
    // but has no freezer control file (root cgroup, v1 without a freezer
    // controller) is simply not paused.
    let mut saw_dir = false;
    for (file, marker) in &candidates {
        match fs::read_to_string(file) {
            Ok(data) => {
                if data.contains(marker) {
                    return PauseProbe::Paused;
                }
                saw_dir = true;
            }
            Err(e) => {
                let errno = e.raw_os_error();
                let missing = e.kind() == io::ErrorKind::NotFound
                    || errno == Some(libcrun_sys::rustix::io::Errno::NOENT.raw_os_error())
                    || errno == Some(libcrun_sys::rustix::io::Errno::NODEV.raw_os_error());
                let cgroup_dir_exists = Path::new(file).parent().is_some_and(Path::is_dir);
                if !missing || cgroup_dir_exists {
                    saw_dir = true;
                }
            }
        }
    }
    if saw_dir {
        PauseProbe::NotPaused
    } else {
        PauseProbe::Gone
    }
}

/// Resolve lifecycle string (C `libcrun_get_container_state_string`).
///
/// Propagates `is_container_running` failures (e.g. non-ESRCH `kill(2)` /
/// `/proc` stat errors). Prefer this for `state` / delete gates.
pub fn resolve_state_result(
    store: &StatusStore,
    id: &str,
    status: &StatusFile,
) -> Result<ContainerState, StatusError> {
    if !is_container_running(status)? {
        return Ok(ContainerState::Stopped);
    }
    if has_exec_fifo(store, id) {
        return Ok(ContainerState::Created);
    }
    Ok(match cgroup_pause_probe(status) {
        PauseProbe::Paused => ContainerState::Paused,
        PauseProbe::Gone => ContainerState::Stopped,
        PauseProbe::NotPaused => ContainerState::Running,
    })
}

/// Best-effort state for listing: running-check errors map to `stopped`.
pub fn resolve_state(store: &StatusStore, id: &str, status: &StatusFile) -> ContainerState {
    resolve_state_result(store, id, status).unwrap_or(ContainerState::Stopped)
}

/// OCI `state` command JSON object.
///
/// `annotations` come from the container `config.json` (C
/// `read_container_config_from_state` + `gen_annotations`), not the status file.
pub fn state_json(
    id: &str,
    status: &StatusFile,
    state: ContainerState,
    annotations: Option<&Map<String, Value>>,
) -> Value {
    let running = !matches!(state, ContainerState::Stopped);
    let mut map = Map::new();
    map.insert("ociVersion".into(), json!("1.0.0"));
    map.insert("id".into(), json!(id));
    map.insert("pid".into(), json!(if running { status.pid } else { 0 }));
    map.insert("status".into(), json!(state.as_str()));
    map.insert("bundle".into(), json!(status.bundle));
    map.insert("rootfs".into(), json!(status.rootfs));
    map.insert("created".into(), json!(status.created));
    if !status.scope.is_empty() {
        map.insert("systemd-scope".into(), json!(status.scope));
    }
    if let Some(ref owner) = status.owner {
        map.insert("owner".into(), json!(owner));
    }
    if let Some(anns) = annotations.filter(|a| !a.is_empty()) {
        map.insert("annotations".into(), Value::Object(anns.clone()));
    }
    Value::Object(map)
}

/// One row for `list` JSON.
pub fn list_entry_json(id: &str, status: &StatusFile, state: ContainerState) -> Value {
    let running = !matches!(state, ContainerState::Stopped);
    json!({
        "id": id,
        "pid": if running { status.pid } else { 0 },
        "status": state.as_str(),
        "bundle": status.bundle,
        "created": status.created,
        "owner": status.owner.clone().unwrap_or_default(),
    })
}

pub fn list_json(store: &StatusStore) -> Result<Value, StatusError> {
    let mut rows = Vec::new();
    for id in store.list_ids()? {
        match store.read_status(&id) {
            Ok(status) => {
                let state = resolve_state(store, &id, &status);
                rows.push(list_entry_json(&id, &status, state));
            }
            Err(StatusError::NotFound(_)) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Value::Array(rows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn status_roundtrip_minimal() {
        let raw = r#"{
  "pid": 42,
  "process-start-time": 12345,
  "cgroup-path": "",
  "scope": "",
  "rootfs": "/rootfs",
  "systemd-cgroup": false,
  "bundle": "/bundle",
  "created": "2026-01-01T00:00:00Z",
  "detached": true,
  "no-new-keyring": false
}"#;
        let st = StatusFile::from_json(raw).expect("parse");
        assert_eq!(st.pid, 42);
        let out = st.to_json_pretty().expect("serialize");
        let again = StatusFile::from_json(&out).expect("reparse");
        assert_eq!(st, again);
    }

    #[test]
    fn validate_id_rules() {
        assert!(validate_id("ok-1_2").is_ok());
        assert!(validate_id("").is_err());
        assert!(validate_id(".hidden").is_err());
        assert!(validate_id("bad/id").is_err());
        let run = Path::new("/run/crun");
        assert!(container_state_directory(run, "../etc").is_err());
        assert!(container_status_path(run, "a/b").is_err());
        assert_eq!(
            container_state_directory(run, "ok").unwrap(),
            run.join("ok")
        );
    }

    #[test]
    fn store_write_read_list_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("crun-status-test-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let store = StatusStore {
            run_dir: dir.clone(),
        };
        let status = StatusFile {
            pid: 1,
            process_start_time: 1,
            rootfs: "/r".into(),
            bundle: "/b".into(),
            created: "t".into(),
            ..StatusFile::default()
        };
        let state_dir = store.create_state_dir("demo").expect("reserve");
        assert!(matches!(
            store.create_state_dir("demo"),
            Err(StatusError::Message(m)) if m == "container `demo` already exists"
        ));
        store.write_status("demo", &status).expect("write");
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&state_dir), 0o700);
            assert_eq!(mode(&state_dir.join("status")), 0o700);
        }
        let loaded = store.read_status("demo").expect("read");
        assert_eq!(loaded.bundle, "/b");
        let ids = store.list_ids().expect("list");
        assert_eq!(ids, vec!["demo".to_string()]);

        let state = resolve_state(&store, "demo", &loaded);
        // pid 1 may or may not be visible depending on the host; just ensure JSON builds.
        let v = state_json("demo", &loaded, state, None);
        assert_eq!(v["id"], "demo");
        assert_eq!(v["bundle"], "/b");

        let mut anns = Map::new();
        anns.insert("test.annotation.key".into(), json!("test-value"));
        let v2 = state_json("demo", &loaded, state, Some(&anns));
        assert_eq!(v2["annotations"]["test.annotation.key"], "test-value");

        store.delete_status("demo").expect("delete");
        assert!(matches!(
            store.read_status("demo"),
            Err(StatusError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_status("demo"),
            Err(StatusError::NotFound(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_directory_defaults() {
        assert_eq!(default_run_directory(None), "/run/crun");
        assert_eq!(
            default_run_directory(Some("/run/user/1000")),
            "/run/user/1000/crun"
        );
    }

    #[test]
    fn shared_empty_directory_under_run_dir() {
        let dir = std::env::temp_dir().join(format!("crun-empty-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let empty = ensure_shared_empty_directory(&dir).expect("create");
        assert_eq!(empty, dir.join(".empty-directory"));
        assert!(empty.is_dir());
        // Idempotent.
        let again = ensure_shared_empty_directory(&dir).expect("again");
        assert_eq!(again, empty);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_pid_stat_fields() {
        // pid, (comm with spaces), state, then fields 4..=22 (num_threads=8, starttime=99999).
        let line = "42 (my cmd) R 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 8 21 99999";
        let st = parse_pid_stat(line).expect("parse");
        assert_eq!(st.state, 'R');
        assert_eq!(st.num_threads, 8);
        assert_eq!(st.starttime, 99999);
    }

    #[test]
    fn check_pid_valid_legacy_zero_start() {
        let status = StatusFile {
            pid: 1,
            process_start_time: 0,
            ..StatusFile::default()
        };
        // Only asserts the legacy branch doesn't panic; result is host-dependent.
        let _ = check_pid_valid(&status);
    }
}
