//! OCI `linux.sysctl` and `process.oomScoreAdj`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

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

fn sysctl_to_path(key: &str) -> Result<String, SysctlError> {
    if key.contains("..") || key.starts_with('/') || key.contains('\\') {
        return Err(SysctlError::Message(format!(
            "the sysctl `{key}` contains an invalid path"
        )));
    }
    let path = key.replace('.', "/");
    Ok(format!("/proc/sys/{path}"))
}

/// Write OCI sysctl key/value pairs under `/proc/sys`.
pub fn set_sysctl(sysctl: &HashMap<String, String>) -> Result<(), SysctlError> {
    for (key, value) in sysctl {
        let path = sysctl_to_path(key)?;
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
            sysctl_to_path("net.ipv4.ip_forward").unwrap(),
            "/proc/sys/net/ipv4/ip_forward"
        );
        assert!(sysctl_to_path("../escape").is_err());
    }
}
