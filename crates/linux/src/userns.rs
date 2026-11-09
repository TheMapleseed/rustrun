//! User namespace uid/gid map setup (parent writes `/proc/<pid>/{uid,gid}_map`).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

use crun_oci_spec::IdMapping;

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

/// Default single-entry map when OCI omits mappings (C `format_default_id_mapping` subset).
fn default_id_mapping(host_id: u32) -> Vec<IdMapping> {
    vec![IdMapping {
        container_id: Some(0),
        host_id: Some(host_id),
        size: Some(1),
    }]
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
        Err(e) => Err(UsernsError::Message(format!("run `{helper}`: {e}"))),
    }
}

fn write_map_file(proc: &Path, name: &str, body: &str) -> Result<(), UsernsError> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(proc.join(name))
        .map_err(|e| UsernsError::Message(format!("open `{name}`: {e}")))?;
    f.write_all(body.as_bytes())
        .map_err(|e| UsernsError::Message(format!("write `{name}`: {e}")))?;
    Ok(())
}

/// Write uid/gid maps for `pid` after it has unshared a user namespace.
///
/// When `uid_mappings` / `gid_mappings` are empty, writes a default `0 host 1`
/// mapping using the current process uid/gid (C `libcrun_set_usernamespace`).
///
/// When the caller is not root (`euid != 0`), tries `newuidmap`/`newgidmap`
/// first and falls back to direct `/proc` writes.
pub fn write_id_mappings(
    pid: i32,
    uid_mappings: &[IdMapping],
    gid_mappings: &[IdMapping],
) -> Result<(), UsernsError> {
    write_id_mappings_with_host(pid, uid_mappings, gid_mappings, None, None)
}

/// Like [`write_id_mappings`], with explicit host ids for default maps.
pub fn write_id_mappings_with_host(
    pid: i32,
    uid_mappings: &[IdMapping],
    gid_mappings: &[IdMapping],
    host_uid: Option<u32>,
    host_gid: Option<u32>,
) -> Result<(), UsernsError> {
    let host_uid = host_uid.unwrap_or_else(current_uid);
    let host_gid = host_gid.unwrap_or_else(current_gid);
    let euid = current_uid();

    let uid_owned;
    let gid_owned;
    let uids: &[IdMapping] = if uid_mappings.is_empty() {
        uid_owned = default_id_mapping(host_uid);
        &uid_owned
    } else {
        uid_mappings
    };
    let gids: &[IdMapping] = if gid_mappings.is_empty() {
        gid_owned = default_id_mapping(host_gid);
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
    }

    fs::write(proc.join("setgroups"), b"deny")
        .map_err(|e| UsernsError::Message(format!("write setgroups: {e}")))?;
    write_map_file(&proc, "gid_map", &gid_body)?;
    write_map_file(&proc, "uid_map", &uid_body)?;
    Ok(())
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
}
