//! Run host networking tools (`ip`, `nft`).

use std::process::Command;

use crate::error::NetError;

pub(crate) fn run(cmd: &str, args: &[&str]) -> Result<String, NetError> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| NetError::Command {
            cmd: format!("{cmd} {}", args.join(" ")),
            detail: e.to_string(),
        })?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let out_s = String::from_utf8_lossy(&out.stdout);
    Err(NetError::Command {
        cmd: format!("{cmd} {}", args.join(" ")),
        detail: format!("{}{}", err.trim(), {
            if out_s.trim().is_empty() {
                String::new()
            } else {
                format!(" / {}", out_s.trim())
            }
        }),
    })
}

pub(crate) fn run_ok(cmd: &str, args: &[&str]) -> Result<(), NetError> {
    run(cmd, args).map(|_| ())
}

/// Ignore failure (idempotent teardown).
pub(crate) fn run_ignore(cmd: &str, args: &[&str]) {
    let _ = Command::new(cmd).args(args).output();
}
