//! User namespace uid/gid map setup (parent writes `/proc/<pid>/{uid,gid}_map`).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use crun_oci_spec::{IdMapping, Linux, Process};

#[derive(Debug)]
pub enum UsernsError {
    Message(String),
}

impl std::fmt::Display for UsernsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UsernsError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for UsernsError {}

/// C `get_root_in_the_userns` — host uid/gid mapped to container root.
///
/// Returns [`None`] when the caller is not host root, either mapping is
/// missing, or both equal `host_uid`/`host_gid` (C clears to `-1` — no chown).
pub fn get_root_in_the_userns(
    linux: Option<&Linux>,
    host_uid: u32,
    host_gid: u32,
) -> Option<(u32, u32)> {
    if host_uid != 0 {
        return None;
    }
    let linux = linux?;
    let uid = linux
        .uid_mappings
        .as_deref()?
        .iter()
        .find(|m| m.container_id.unwrap_or(u32::MAX) == 0)
        .and_then(|m| m.host_id)?;
    let gid = linux
        .gid_mappings
        .as_deref()?
        .iter()
        .find(|m| m.container_id.unwrap_or(u32::MAX) == 0)
        .and_then(|m| m.host_id)?;
    if uid == host_uid && gid == host_gid {
        return None;
    }
    Some((uid, gid))
}

/// C `get_id_in_user_namespace` — map a container id to a host id via
/// `uidMappings` / `gidMappings`, else the kernel overflow id.
pub fn get_id_in_user_namespace(id: u32, maps: Option<&[IdMapping]>, is_uid: bool) -> u32 {
    if let Some(maps) = maps {
        for m in maps {
            let container_id = m.container_id.unwrap_or(0);
            let host_id = m.host_id.unwrap_or(0);
            let size = m.size.unwrap_or(0);
            if size == 0 {
                continue;
            }
            if container_id <= id && id < container_id.saturating_add(size) {
                return id - container_id + host_id;
            }
        }
    }
    if is_uid {
        crun_utils::get_overflow_uid()
    } else {
        crun_utils::get_overflow_gid()
    }
}

fn format_mappings(maps: &[IdMapping]) -> Result<String, UsernsError> {
    let mut out = String::new();
    for m in maps {
        let container_id = m.container_id.unwrap_or(0);
        let host_id = m.host_id.unwrap_or(0);
        let size = m.size.unwrap_or(0);
        if size == 0 {
            return Err(UsernsError::Message("id mapping size is 0".into()));
        }
        out.push_str(&format!("{container_id} {host_id} {size}\n"));
    }
    Ok(out)
}

/// Fallback single-entry map when subuid/subgid is unavailable.
///
/// C `format_mount_mapping(0, host_id, host_id + 1)` — for root (`host_id == 0`)
/// that is `0 0 1`; otherwise a contiguous range of length `host_id + 1`.
fn single_id_mapping(host_id: u32) -> Vec<IdMapping> {
    vec![IdMapping {
        container_id: Some(0),
        host_id: Some(host_id),
        size: Some(host_id.saturating_add(1)),
    }]
}

/// Look up username for `uid` from `/etc/passwd` (C `getpwuid_r` subset).
fn username_for_uid(uid: u32) -> Option<String> {
    let Ok(data) = fs::read_to_string("/etc/passwd") else {
        return None;
    };
    for line in data.lines() {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _passwd = parts.next()?;
        let id: u32 = parts.next()?.parse().ok()?;
        if id == uid {
            return Some(name.to_string());
        }
    }
    None
}

/// Read first matching range from `/etc/subuid` or `/etc/subgid` (C `getsubidrange`).
fn getsubidrange(host_uid: u32, is_uid: bool) -> Option<(u32, u32)> {
    let name = username_for_uid(host_uid)?;
    let path = if is_uid { "/etc/subuid" } else { "/etc/subgid" };
    let Ok(data) = fs::read_to_string(path) else {
        return None;
    };
    let prefix = format!("{name}:");
    for line in data.lines() {
        let Some(rest) = line.strip_prefix(&prefix) else {
            continue;
        };
        let mut it = rest.split(':');
        let from: u32 = it.next()?.parse().ok()?;
        let len: u32 = it.next()?.parse().ok()?;
        return Some((from, len));
    }
    None
}

/// C `format_default_id_mapping` → OCI `IdMapping` list.
///
/// When `/etc/subuid`/`subgid` has no range for `host_uid`, returns `None`
/// (caller falls back to a single `0 host 1` map).
pub fn format_default_id_mapping(
    container_id: u32,
    host_uid: u32,
    host_id: u32,
    is_uid: bool,
) -> Option<Vec<IdMapping>> {
    let (mut from, mut available) = getsubidrange(host_uid, is_uid)?;
    let mut maps = Vec::new();
    if container_id > 0 {
        let used = container_id.min(available);
        maps.push(IdMapping {
            container_id: Some(0),
            host_id: Some(from),
            size: Some(used),
        });
        from = from.saturating_add(used);
        available = available.saturating_sub(used);
    }
    maps.push(IdMapping {
        container_id: Some(container_id),
        host_id: Some(host_id),
        size: Some(1),
    });
    if available > 0 {
        maps.push(IdMapping {
            container_id: Some(container_id.saturating_add(1)),
            host_id: Some(from),
            size: Some(available),
        });
    }
    Some(maps)
}

fn current_uid() -> u32 {
    libcrun_sys::rustix::process::getuid().as_raw()
}

fn current_gid() -> u32 {
    libcrun_sys::rustix::process::getgid().as_raw()
}

/// Flatten map body into `newuidmap`/`newgidmap` argv tokens (pid already added).
fn map_body_to_args(body: &str) -> Vec<String> {
    body.split([' ', '\n'])
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// Try `newuidmap` / `newgidmap` (C `uidgidmap_helper`). Returns `Ok(true)` on success.
fn try_uidgidmap_helper(helper: &str, pid: i32, body: &str) -> Result<bool, UsernsError> {
    let mut cmd = Command::new(helper);
    cmd.arg(pid.to_string());
    for tok in map_body_to_args(body) {
        cmd.arg(tok);
    }
    match cmd.status() {
        Ok(st) if st.success() => Ok(true),
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(UsernsError::Message(format!(
            "run `{helper}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))),
    }
}

fn write_map_file(proc: &Path, name: &str, body: &str) -> Result<(), UsernsError> {
    // C `libcrun_open_proc_pid_file` → `openat `/proc/<pid>/<name>``.
    let path = proc.join(name);
    let rel = path
        .strip_prefix("/proc/")
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| {
            format!(
                "{}/{}",
                proc.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("?"),
                name
            )
        });
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| {
            UsernsError::Message(format!(
                "openat `/proc/{rel}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    // C `safe_write` → `write to `<fname>`` with fname = map name.
    f.write_all(body.as_bytes()).map_err(|e| {
        UsernsError::Message(format!(
            "write to `{name}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok(())
}

/// C `is_single_mapping` — one entry mapping `host_id` ↔ `container_id` size 1.
fn is_single_mapping(maps: &[IdMapping], host_id: u32, container_id: u32) -> bool {
    if maps.len() != 1 {
        return false;
    }
    let m = &maps[0];
    m.size.unwrap_or(0) == 1
        && m.container_id.unwrap_or(u32::MAX) == container_id
        && m.host_id.unwrap_or(u32::MAX) == host_id
}

/// C `write_id_map` `/proc` half: try full map; fallback to single mapping only
/// when OCI maps are empty or already a single host↔container entry.
fn write_one_map(
    proc: &Path,
    name: &str,
    body: &str,
    orig_maps: &[IdMapping],
    host_id: u32,
    container_id: u32,
    skip_if_setgroups_denied: bool,
    denied: &mut bool,
) -> Result<(), UsernsError> {
    match write_map_file(proc, name, body) {
        Ok(()) => return Ok(()),
        Err(e) => {
            if !(orig_maps.is_empty() || is_single_mapping(orig_maps, host_id, container_id)) {
                return Err(e);
            }
        }
    }
    if !skip_if_setgroups_denied || !*denied {
        // C `deny_setgroups` → `write to `/proc/<pid>/setgroups``.
        let setgroups = proc.join("setgroups");
        fs::write(&setgroups, b"deny").map_err(|e| {
            UsernsError::Message(format!(
                "write to `{}`: {}",
                setgroups.display(),
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        *denied = true;
    }
    let single = format!("{container_id} {host_id} 1\n");
    write_map_file(proc, name, &single)
}

/// Write uid/gid maps for `pid` after it has unshared a user namespace.
///
/// When `uid_mappings` / `gid_mappings` are empty, builds defaults via
/// [`format_default_id_mapping`] (C `libcrun_set_usernamespace`).
///
/// When the caller is not root (`euid != 0`), tries `newuidmap`/`newgidmap`
/// first and falls back to direct `/proc` writes.
pub fn write_id_mappings(
    pid: i32,
    uid_mappings: &[IdMapping],
    gid_mappings: &[IdMapping],
) -> Result<(), UsernsError> {
    write_id_mappings_with_ids(pid, uid_mappings, gid_mappings, None, None, 0, 0)
}

/// Like [`write_id_mappings`], with explicit host/container ids for defaults.
pub fn write_id_mappings_with_host(
    pid: i32,
    uid_mappings: &[IdMapping],
    gid_mappings: &[IdMapping],
    host_uid: Option<u32>,
    host_gid: Option<u32>,
) -> Result<(), UsernsError> {
    write_id_mappings_with_ids(pid, uid_mappings, gid_mappings, host_uid, host_gid, 0, 0)
}

/// Full C `libcrun_set_usernamespace` id inputs for default maps.
pub fn write_id_mappings_with_ids(
    pid: i32,
    uid_mappings: &[IdMapping],
    gid_mappings: &[IdMapping],
    host_uid: Option<u32>,
    host_gid: Option<u32>,
    container_uid: u32,
    container_gid: u32,
) -> Result<(), UsernsError> {
    let host_uid = host_uid.unwrap_or_else(current_uid);
    let host_gid = host_gid.unwrap_or_else(current_gid);
    let euid = current_uid();

    let uid_owned;
    let gid_owned;
    let uids: &[IdMapping] = if uid_mappings.is_empty() {
        // C: try subuid-based default; else `0 host_uid (host_uid+1)`.
        uid_owned = format_default_id_mapping(container_uid, host_uid, host_uid, true)
            .unwrap_or_else(|| single_id_mapping(host_uid));
        &uid_owned
    } else {
        uid_mappings
    };
    let gids: &[IdMapping] = if gid_mappings.is_empty() {
        gid_owned = format_default_id_mapping(container_gid, host_uid, host_gid, false)
            .unwrap_or_else(|| single_id_mapping(host_gid));
        &gid_owned
    } else {
        gid_mappings
    };

    let uid_body = format_mappings(uids)?;
    let gid_body = format_mappings(gids)?;
    let proc = Path::new("/proc").join(pid.to_string());

    // Rootless: prefer the setuid helpers when present (C `write_id_map`).
    if euid != 0 {
        let gid_ok = try_uidgidmap_helper("newgidmap", pid, &gid_body)?;
        let uid_ok = try_uidgidmap_helper("newuidmap", pid, &uid_body)?;
        if gid_ok && uid_ok {
            return Ok(());
        }
        // C `warn_on_failure` when OCI omitted uid maps (`!uid_mappings_len`).
        if uid_mappings.is_empty() {
            if !gid_ok {
                eprintln!(
                    "unable to invoke `newgidmap`, will try creating a user namespace with single mapping as an alternative"
                );
            }
            if !uid_ok {
                eprintln!(
                    "unable to invoke `newuidmap`, will try creating a user namespace with single mapping as an alternative"
                );
            }
        }
    }

    // C `write_id_map`: try the full mapping first. Fallback only when OCI
    // maps are empty or a single host↔container entry (use orig slices, not
    // expanded defaults). Deny setgroups on fallback; uid may skip if already
    // denied (C `skip_if_setgroups_denied`). Multi-map write failure is hard.
    let mut denied = false;
    write_one_map(
        &proc,
        "gid_map",
        &gid_body,
        gid_mappings,
        host_gid,
        container_gid,
        false,
        &mut denied,
    )?;
    write_one_map(
        &proc,
        "uid_map",
        &uid_body,
        uid_mappings,
        host_uid,
        container_uid,
        true,
        &mut denied,
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn root_mapped_in_container(maps: &[IdMapping]) -> bool {
    maps.iter()
        .any(|m| m.container_id.unwrap_or(u32::MAX) == 0 && m.size.unwrap_or(0) > 0)
}

/// C `set_id_init`: after entering a user namespace, switch to container root
/// (or the process user when uid/gid 0 is not mapped) so filesystem ops on a
/// rootfs owned by the mapped user do not fail with `EOVERFLOW`.
#[cfg(target_os = "linux")]
pub fn set_id_init(linux: Option<&Linux>, process: Option<&Process>) -> Result<(), UsernsError> {
    use libcrun_sys::rustix::process::{Gid, Uid};
    use libcrun_sys::rustix::thread::{set_thread_res_gid, set_thread_res_uid};

    let mut uid: u32 = 0;
    let mut gid: u32 = 0;
    if let (Some(linux), Some(process)) = (linux, process)
        && let Some(user) = process.user.as_ref()
    {
        if let Some(maps) = linux.uid_mappings.as_deref()
            && !maps.is_empty()
            && !root_mapped_in_container(maps)
        {
            uid = user.uid.unwrap_or(0);
        }
        if let Some(maps) = linux.gid_mappings.as_deref()
            && !maps.is_empty()
            && !root_mapped_in_container(maps)
        {
            gid = user.gid.unwrap_or(0);
        }
    }
    if uid == u32::MAX || gid == u32::MAX {
        return Err(UsernsError::Message(format!("invalid user `{uid}:{gid}`")));
    }
    // C order: setresuid then setresgid (capabilities remain until later).
    let u = Uid::from_raw(uid);
    let g = Gid::from_raw(gid);
    set_thread_res_uid(u, u, u).map_err(|e| {
        UsernsError::Message(format!(
            "setresuid to `{uid}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    set_thread_res_gid(g, g, g).map_err(|e| {
        UsernsError::Message(format!(
            "setresgid to `{gid}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_id_init(_linux: Option<&Linux>, _process: Option<&Process>) -> Result<(), UsernsError> {
    Ok(())
}

/// Initial user-ns inode in the root namespace (C `PROC_USER_INIT_INO`).
#[cfg(target_os = "linux")]
const PROC_USER_INIT_INO: u64 = 0xEFFF_FFFD;

/// OpenVZ host exposes `/proc/bc`; containers only get `/proc/vz` (systemd detection).
#[cfg(target_os = "linux")]
fn running_in_openvz() -> bool {
    use std::path::Path;
    if !Path::new("/proc/vz").exists() {
        return false;
    }
    !Path::new("/proc/bc").exists()
}

/// uid_map fallback: initial ns lists full range `4294967295` (C).
#[cfg(target_os = "linux")]
fn check_running_in_user_namespace_uid_map() -> Result<bool, UsernsError> {
    match fs::read_to_string("/proc/self/uid_map") {
        Ok(buf) => Ok(!buf.contains("4294967295")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(UsernsError::Message(format!(
            "reading file `/proc/self/uid_map`: {e}"
        ))),
    }
}

/// C `check_running_in_user_namespace` — cached, inode-first, OpenVZ-aware.
#[cfg(target_os = "linux")]
pub fn check_running_in_user_namespace() -> Result<bool, UsernsError> {
    use std::sync::atomic::{AtomicI8, Ordering};

    static CACHED: AtomicI8 = AtomicI8::new(-1);
    let cached = CACHED.load(Ordering::Relaxed);
    if cached >= 0 {
        return Ok(cached != 0);
    }

    match fs::metadata("/proc/self/ns/user") {
        Ok(st) => {
            use std::os::unix::fs::MetadataExt;
            if st.ino() == PROC_USER_INIT_INO {
                CACHED.store(0, Ordering::Relaxed);
                return Ok(false);
            }
            if !running_in_openvz() {
                CACHED.store(1, Ordering::Relaxed);
                return Ok(true);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(UsernsError::Message(format!(
                "stat `/proc/self/ns/user`: {e}"
            )));
        }
    }

    let in_userns = check_running_in_user_namespace_uid_map()?;
    CACHED.store(i8::from(in_userns), Ordering::Relaxed);
    Ok(in_userns)
}

#[cfg(not(target_os = "linux"))]
pub fn check_running_in_user_namespace() -> Result<bool, UsernsError> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_mapping_line() {
        let maps = vec![IdMapping {
            container_id: Some(0),
            host_id: Some(1000),
            size: Some(1),
        }];
        assert_eq!(format_mappings(&maps).unwrap(), "0 1000 1\n");
    }

    #[test]
    fn splits_map_body_for_helper() {
        let args = map_body_to_args("0 1000 1\n1 1001 10\n");
        assert_eq!(args, vec!["0", "1000", "1", "1", "1001", "10"]);
    }

    #[test]
    fn userns_detect_does_not_panic() {
        let _ = check_running_in_user_namespace();
    }

    #[test]
    fn default_mapping_with_container_id() {
        // Synthesize the three-line shape C produces when container_id > 0
        // and a subordinate range is available (unit-level, no /etc dependency).
        let maps = {
            let container_id = 1000u32;
            let host_id = 1000u32;
            let mut from = 100000u32;
            let mut available = 65536u32;
            let mut out = Vec::new();
            let used = container_id.min(available);
            out.push(IdMapping {
                container_id: Some(0),
                host_id: Some(from),
                size: Some(used),
            });
            from += used;
            available -= used;
            out.push(IdMapping {
                container_id: Some(container_id),
                host_id: Some(host_id),
                size: Some(1),
            });
            out.push(IdMapping {
                container_id: Some(container_id + 1),
                host_id: Some(from),
                size: Some(available),
            });
            out
        };
        let body = format_mappings(&maps).unwrap();
        assert!(body.starts_with("0 "));
        assert!(body.contains("1000 1000 1\n"));
        assert_eq!(body.matches('\n').count(), 3);
    }
}
