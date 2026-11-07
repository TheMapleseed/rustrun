//! User namespace uid/gid map setup (parent writes `/proc/<pid>/{uid,gid}_map`).

use std::fs;
use std::io::Write;
use std::path::Path;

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

/// Write uid/gid maps for `pid` after it has unshared a user namespace.
pub fn write_id_mappings(
    pid: i32,
    uid_mappings: &[IdMapping],
    gid_mappings: &[IdMapping],
) -> Result<(), UsernsError> {
    let proc = Path::new("/proc").join(pid.to_string());
    if !gid_mappings.is_empty() {
        let setgroups = proc.join("setgroups");
        fs::write(&setgroups, b"deny")
            .map_err(|e| UsernsError::Message(format!("write setgroups: {e}")))?;
        let body = format_mappings(gid_mappings)?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(proc.join("gid_map"))
            .map_err(|e| UsernsError::Message(format!("open gid_map: {e}")))?;
        f.write_all(body.as_bytes())
            .map_err(|e| UsernsError::Message(format!("write gid_map: {e}")))?;
    }
    if !uid_mappings.is_empty() {
        let body = format_mappings(uid_mappings)?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(proc.join("uid_map"))
            .map_err(|e| UsernsError::Message(format!("open uid_map: {e}")))?;
        f.write_all(body.as_bytes())
            .map_err(|e| UsernsError::Message(format!("write uid_map: {e}")))?;
    }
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
}
