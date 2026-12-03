//! Run host networking tools (`ip`, `nft`).
//!
//! [`ip`] and [`nft`] take the whole argument list as one string split on
//! whitespace, so rules read as they would be typed. Every value formatted
//! into them is an address, port, protocol, interface name or validated
//! container id, none of which contain blanks.

use std::process::Command;

use crate::error::NetError;

/// Run `cmd` and return its trimmed stdout; a non-zero exit is an error that
/// carries stderr (and stdout, when there is any).
pub(crate) fn run(cmd: &str, args: &[&str]) -> Result<String, NetError> {
    let command_line = || format!("{cmd} {}", args.join(" "));
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| NetError::Command {
            cmd: command_line(),
            detail: e.to_string(),
        })?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let detail = if stdout.is_empty() {
        stderr
    } else {
        format!("{stderr} / {stdout}")
    };
    Err(NetError::Command {
        cmd: command_line(),
        detail,
    })
}

pub(crate) fn ip(args: &str) -> Result<String, NetError> {
    run("ip", &args.split_whitespace().collect::<Vec<_>>())
}

pub(crate) fn nft(args: &str) -> Result<String, NetError> {
    run("nft", &args.split_whitespace().collect::<Vec<_>>())
}

/// Run `ip` where failure is expected and harmless: deleting something that
/// may already be gone.
pub(crate) fn ip_ignore_failure(args: &str) {
    let _ = ip(args);
}
