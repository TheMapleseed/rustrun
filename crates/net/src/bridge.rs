//! Engine bridge (`rustrun0`) lifecycle.

use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use ipnet::Ipv4Net;

use crate::error::NetError;
use crate::exec::{ip, ip_ignore_failure};

pub const BRIDGE_NAME: &str = "rustrun0";

/// Make sure the bridge exists, is up and carries the gateway address, and
/// that the host forwards IPv4. Safe to call repeatedly.
pub fn ensure_bridge(subnet: Ipv4Net, gateway: Ipv4Addr) -> Result<(), NetError> {
    if !link_exists(BRIDGE_NAME) {
        ip(&format!("link add name {BRIDGE_NAME} type bridge"))?;
    }
    match ip(&format!(
        "addr add {gateway}/{} dev {BRIDGE_NAME}",
        subnet.prefix_len()
    )) {
        Ok(_) => {}
        Err(NetError::Command { detail, .. })
            if detail.contains("exists") || detail.contains("Address already assigned") => {}
        Err(e) => return Err(e),
    }
    ip(&format!("link set {BRIDGE_NAME} up"))?;
    enable_sysctl("/proc/sys/net/ipv4/ip_forward")
}

pub fn link_exists(name: &str) -> bool {
    ip(&format!("link show dev {name}")).is_ok()
}

/// Set a boolean sysctl to 1 when the kernel has it. Best effort: a host
/// that does not allow the write keeps its current setting.
pub(crate) fn enable_sysctl(path: &str) -> Result<(), NetError> {
    let path = Path::new(path);
    if path.exists() {
        let _ = fs::write(path, b"1");
    }
    Ok(())
}

/// Remove the engine bridge, for cleaning up a host; containers create it
/// again on demand.
pub fn delete_bridge() {
    ip_ignore_failure(&format!("link delete {BRIDGE_NAME}"));
}
