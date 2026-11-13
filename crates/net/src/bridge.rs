//! Engine bridge (`rustrun0`) lifecycle.

use std::net::Ipv4Addr;
use std::path::Path;

use ipnet::Ipv4Net;

use crate::error::NetError;
use crate::exec::{run, run_ignore, run_ok};

pub const BRIDGE_NAME: &str = "rustrun0";

/// Ensure the bridge exists, is up, and has the gateway address.
pub fn ensure_bridge(subnet: Ipv4Net, gateway: Ipv4Addr) -> Result<(), NetError> {
    if !link_exists(BRIDGE_NAME)? {
        run_ok(
            "ip",
            &["link", "add", "name", BRIDGE_NAME, "type", "bridge"],
        )?;
    }
    let cidr = format!("{gateway}/{}", subnet.prefix_len());
    // Add address if missing (ignore "File exists").
    match run("ip", &["addr", "add", &cidr, "dev", BRIDGE_NAME]) {
        Ok(_) => {}
        Err(NetError::Command { detail, .. })
            if detail.contains("File exists")
                || detail.contains("exists")
                || detail.contains("Address already assigned") => {}
        Err(e) => return Err(e),
    }
    run_ok("ip", &["link", "set", BRIDGE_NAME, "up"])?;
    enable_ip_forward()?;
    Ok(())
}

pub fn link_exists(name: &str) -> Result<bool, NetError> {
    match run("ip", &["link", "show", "dev", name]) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

fn enable_ip_forward() -> Result<(), NetError> {
    let path = Path::new("/proc/sys/net/ipv4/ip_forward");
    if path.exists() {
        let _ = std::fs::write(path, b"1");
    }
    Ok(())
}

/// Best-effort bridge delete (unused in normal path).
#[allow(dead_code)]
pub fn delete_bridge() {
    run_ignore("ip", &["link", "delete", BRIDGE_NAME]);
}
