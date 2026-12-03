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

/// Contents of `<state_dir>/status`, written once the container exists.
///
/// The key names are the on-disk format shared with crun.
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

/// Container lifecycle state as reported by `state` and `list`.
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

/// A container id must be non-empty, must not start with `.` (it names a
/// directory under the state root) and may only use `[A-Za-z0-9_.+-]`.
///
/// C counterpart: `validate_id` (`tests/libcrun/status.c`).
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

/// The state root: `--root` when given, otherwise [`default_run_directory`].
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

/// `<run_dir>/<id>`, after checking that `id` cannot escape `run_dir`.
pub fn container_state_directory(run_dir: &Path, id: &str) -> Result<PathBuf, StatusError> {
    validate_id(id)?;
    Ok(run_dir.join(id))
}

pub fn container_status_path(run_dir: &Path, id: &str) -> Result<PathBuf, StatusError> {
    Ok(container_state_directory(run_dir, id)?.join("status"))
}

/// An always-empty directory shared by all containers under `run_dir`, used
/// as the bind source when a path has to be masked with a directory.
pub fn shared_empty_directory_path(run_dir: &Path) -> PathBuf {
    run_dir.join(".empty-directory")
}

/// Create [`shared_empty_directory_path`] (mode `0555`) if it is missing.
pub fn ensure_shared_empty_directory(run_dir: &Path) -> Result<PathBuf, StatusError> {
    let path = shared_empty_directory_path(run_dir);
    crun_utils::ensure_directory(
        &path.to_string_lossy(),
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

    /// Create the state root (mode `0700`: it holds every container's state).
    pub fn ensure_run_dir(&self) -> Result<(), StatusError> {
        crun_utils::ensure_directory(
            &self.run_dir.to_string_lossy(),
            libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o700),
            false,
        )
        .map_err(|e| StatusError::Message(e.to_string()))
    }

    pub fn ensure_shared_empty_directory(&self) -> Result<PathBuf, StatusError> {
        ensure_shared_empty_directory(&self.run_dir)
    }

    pub fn state_dir(&self, id: &str) -> Result<PathBuf, StatusError> {
        container_state_directory(&self.run_dir, id)
    }

    pub fn status_path(&self, id: &str) -> Result<PathBuf, StatusError> {
        container_status_path(&self.run_dir, id)
    }

    /// Reserve `id` by creating its state directory (mode `0700`). `mkdir` is
    /// atomic, so of two concurrent creates with the same id exactly one wins.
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

    /// Write the status file through `status.tmp` and a rename, so readers
    /// see either the old file or the complete new one.
    pub fn write_status(&self, id: &str, status: &StatusFile) -> Result<(), StatusError> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = self.state_dir(id)?;
        let path = dir.join("status");
        let tmp = dir.join("status.tmp");
        let body = status.to_json_pretty()?;
        {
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

    /// Remove the container's state directory and everything in it.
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

/// Remove a directory tree with at most one directory open at a time, so a
/// deeply nested tree still goes away under a low `RLIMIT_NOFILE`.
///
/// Collects every path breadth-first, then removes the files and the
/// directories deepest first. Entries that vanish meanwhile are not errors.
fn remove_dir_tree_low_fd(root: &Path) -> io::Result<()> {
    let mut dirs = vec![root.to_path_buf()];
    let mut files = Vec::new();
    let mut next = 0;
    while let Some(dir) = dirs.get(next).cloned() {
        next += 1;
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

/// The fields of `/proc/<pid>/stat` the runtime needs.
#[derive(Debug, Clone, Copy)]
pub struct PidStat {
    pub state: char,
    pub num_threads: i64,
    /// Clock ticks after boot; with the pid it identifies one process.
    pub starttime: u64,
}

/// Read [`PidStat`] for `pid`.
///
/// A process that is already gone (`ENOENT`, `ESRCH`) gives a zeroed stat
/// rather than an error, so callers see a start time that matches nothing.
pub fn read_pid_stat(pid: i64) -> Result<PidStat, StatusError> {
    if pid <= 0 {
        return Err(StatusError::Message(format!("invalid pid `{pid}`")));
    }
    let path = Path::new("/proc").join(pid.to_string()).join("stat");
    let buffer = match fs::read_to_string(&path) {
        Ok(buffer) => buffer,
        Err(e) => {
            let errno = e.raw_os_error().unwrap_or(0);
            let gone = e.kind() == io::ErrorKind::NotFound
                || errno == libcrun_sys::rustix::io::Errno::SRCH.raw_os_error();
            if gone {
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

/// Parse a `/proc/<pid>/stat` line.
///
/// Field 2 (the command name, in parentheses) may itself contain spaces and
/// `)`, so the fields are counted from the last `)`: what follows is field 3
/// (state) onwards, see `proc(5)`.
fn parse_pid_stat(buffer: &str) -> Result<PidStat, StatusError> {
    const FIRST_FIELD: usize = 3;
    const NUM_THREADS: usize = 20 - FIRST_FIELD;
    const STARTTIME: usize = 22 - FIRST_FIELD;

    let fields: Vec<&str> = buffer
        .rsplit_once(')')
        .map(|(_, after_comm)| after_comm.split_whitespace().collect())
        .unwrap_or_default();
    let Some(state) = fields.first().and_then(|field| field.chars().next()) else {
        return Err(StatusError::Message("could not read process state".into()));
    };
    let num_threads = fields
        .get(NUM_THREADS)
        .and_then(|field| field.parse().ok())
        .unwrap_or(0);
    let starttime = fields
        .get(STARTTIME)
        .ok_or_else(|| StatusError::Message("could not read process start time".into()))?
        .parse::<u64>()
        .map_err(|_| StatusError::Message("parse process start time".into()))?;
    Ok(PidStat {
        state,
        num_threads,
        starttime,
    })
}

/// Whether `status.pid` is still the process the status file was written for,
/// rather than a later process that reused the pid. Errors count as "no"; see
/// [`check_pid_valid_result`].
pub fn check_pid_valid(status: &StatusFile) -> bool {
    check_pid_valid_result(status).unwrap_or(false)
}

/// Like [`check_pid_valid`], but a failure to read `/proc` is an error.
///
/// A status file without a start time (written by an older version) only
/// checks that the pid exists. A dead process (`X`) or a zombie leader with
/// no threads left counts as gone.
pub fn check_pid_valid_result(status: &StatusFile) -> Result<bool, StatusError> {
    if status.pid <= 0 {
        return Ok(false);
    }
    if status.process_start_time == 0 {
        return Ok(Path::new("/proc").join(status.pid.to_string()).exists());
    }
    let stat = read_pid_stat(status.pid)?;
    if status.process_start_time != stat.starttime || stat.state == 'X' {
        return Ok(false);
    }
    if stat.state == 'Z' && stat.num_threads <= 1 {
        return Ok(false);
    }
    Ok(true)
}

/// Whether the container init is still running: `kill(pid, 0)` succeeds and
/// the pid is still the same process. `ESRCH` means stopped; any other
/// failure is an error.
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

/// Whether the container's cgroup is frozen.
///
/// A cgroup that no longer exists is an error, not "not paused": `exec`
/// must not go ahead in a container whose cgroup is gone.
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

/// The fifo that holds a created container's init until `start` opens it.
pub fn exec_fifo_path(state_dir: &Path) -> PathBuf {
    state_dir.join("exec.fifo")
}

fn has_exec_fifo(store: &StatusStore, id: &str) -> bool {
    store
        .state_dir(id)
        .map(|dir| exec_fifo_path(&dir).exists())
        .unwrap_or(false)
}

/// Create [`exec_fifo_path`] (mode `0600`) and check right away that it can
/// be opened, so a broken fifo fails `create` rather than `start`.
pub fn create_exec_fifo(state_dir: &Path) -> Result<(), StatusError> {
    let path = exec_fifo_path(state_dir);
    if path.exists() {
        return Ok(());
    }
    make_fifo(&path)?;
    open_fifo_nonblocking(&path)
}

#[cfg(not(target_vendor = "apple"))]
fn make_fifo(path: &Path) -> Result<(), StatusError> {
    use libcrun_sys::rustix::fs::{CWD, Mode, mkfifoat};
    use libcrun_sys::rustix::io::Errno;

    match mkfifoat(CWD, path, Mode::from_raw_mode(0o600)) {
        Ok(()) => Ok(()),
        Err(e) if e == Errno::EXIST => Ok(()),
        Err(e) => Err(StatusError::Message(format!(
            "mkfifo: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))),
    }
}

/// rustix has no `mkfifoat` on Apple targets; this only lets the crate's
/// tests run on a macOS development machine.
#[cfg(target_vendor = "apple")]
fn make_fifo(path: &Path) -> Result<(), StatusError> {
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "0600"])
        .arg(path)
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

/// Open the fifo without a writer (`O_NONBLOCK`, so this does not wait) and
/// close it again.
fn open_fifo_nonblocking(path: &Path) -> Result<(), StatusError> {
    use libcrun_sys::rustix::fs::{CWD, Mode, OFlags, openat};

    openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(drop)
    .map_err(|e| {
        StatusError::Message(format!(
            "cannot open pipe `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

/// Result of probing whether a container cgroup is frozen.
enum PauseProbe {
    Paused,
    NotPaused,
    /// The cgroup directory no longer exists.
    Gone,
}

/// Read the freezer state of the container's cgroup: `cgroup.freeze` on
/// cgroup v2, `freezer.state` in the v1 freezer hierarchy.
///
/// A cgroup that exists but has no freezer file (the root cgroup, v1 without
/// a freezer controller) is simply not paused; [`PauseProbe::Gone`] means no
/// candidate cgroup directory exists at all.
fn cgroup_pause_probe(status: &StatusFile) -> PauseProbe {
    use libcrun_sys::rustix::io::Errno;

    if status.cgroup_path.is_empty() {
        return PauseProbe::NotPaused;
    }
    let path = status.cgroup_path.trim_start_matches('/');
    let candidates = [
        (format!("/sys/fs/cgroup/{path}/cgroup.freeze"), "1"),
        (
            format!("/sys/fs/cgroup/freezer/{path}/freezer.state"),
            "FROZEN",
        ),
    ];
    let mut cgroup_exists = false;
    for (file, frozen_marker) in &candidates {
        match fs::read_to_string(file) {
            Ok(data) if data.contains(frozen_marker) => return PauseProbe::Paused,
            Ok(_) => cgroup_exists = true,
            Err(e) => {
                let missing = matches!(
                    e.raw_os_error(),
                    Some(errno) if errno == Errno::NOENT.raw_os_error()
                        || errno == Errno::NODEV.raw_os_error()
                );
                if !missing || Path::new(file).parent().is_some_and(Path::is_dir) {
                    cgroup_exists = true;
                }
            }
        }
    }
    if cgroup_exists {
        PauseProbe::NotPaused
    } else {
        PauseProbe::Gone
    }
}

/// The container's lifecycle state.
///
/// `stopped` once the init is gone (or its cgroup is), `created` while the
/// exec fifo still exists, then `paused` or `running` from the freezer.
/// Failing to tell whether the init runs is an error; see [`resolve_state`]
/// for listings.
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

/// [`resolve_state_result`] for listings, where a container whose state
/// cannot be read is shown as `stopped` instead of failing the whole list.
pub fn resolve_state(store: &StatusStore, id: &str, status: &StatusFile) -> ContainerState {
    resolve_state_result(store, id, status).unwrap_or(ContainerState::Stopped)
}

/// The JSON object printed by `state`.
///
/// `annotations` come from the container's saved `config.json`; the status
/// file does not carry them.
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

/// One container in the JSON printed by `list --format json`.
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

/// Every container under the store's state root; one removed while listing
/// is skipped.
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
    fn parse_pid_stat_comm_with_parenthesis() {
        let line = "42 (a) b (c)) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 3 21 777 23";
        let st = parse_pid_stat(line).expect("parse");
        assert_eq!(st.state, 'S');
        assert_eq!(st.num_threads, 3);
        assert_eq!(st.starttime, 777);
    }

    #[test]
    fn parse_pid_stat_truncated() {
        assert!(parse_pid_stat("42 (x").is_err());
        assert!(parse_pid_stat("42 (x) R 4 5 6").is_err());
        assert!(
            parse_pid_stat("42 (x) R 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 1 21 nan").is_err()
        );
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
