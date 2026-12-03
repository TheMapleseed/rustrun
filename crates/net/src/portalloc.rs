//! Host port allocation for `-P` / `--publish-all`.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use crate::error::NetError;
use crate::publish::{PortPublish, Proto};

const ALLOC_FILE: &str = "published-ports.json";

/// Allocate an ephemeral host port and build a `PortPublish`.
pub fn allocate_host_port(
    store_root: &Path,
    container_port: u16,
    protocol: Proto,
) -> Result<PortPublish, NetError> {
    let host_port = find_free_port()?;
    record_alloc(store_root, host_port)?;
    Ok(PortPublish {
        host_ip: None,
        host_port,
        container_port,
        protocol,
    })
}

/// A port the kernel reports free right now (bind to port 0, read it back).
fn find_free_port() -> Result<u16, NetError> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| NetError::Msg(format!("allocate host port: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| NetError::Msg(format!("allocate host port: {e}")))?
        .port();
    drop(listener);
    Ok(port)
}

fn alloc_path(store_root: &Path) -> PathBuf {
    store_root.join("network").join(ALLOC_FILE)
}

fn record_alloc(store_root: &Path, port: u16) -> Result<(), NetError> {
    let path = alloc_path(store_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut ports: Vec<u16> = if path.exists() {
        serde_json::from_slice(&fs::read(&path)?).unwrap_or_default()
    } else {
        Vec::new()
    };
    ports.push(port);
    fs::write(path, serde_json::to_vec_pretty(&ports)?)?;
    Ok(())
}

/// Parse image ExposedPorts keys (`80/tcp`, `53/udp`) into container-side ports.
pub fn parse_expose_key(key: &str) -> Result<(u16, Proto), NetError> {
    let (port_s, proto) = if let Some((p, rest)) = key.split_once('/') {
        let protocol = match rest.to_ascii_lowercase().as_str() {
            "tcp" | "" => Proto::Tcp,
            "udp" => Proto::Udp,
            _ => return Err(NetError::BadPublish(key.to_string())),
        };
        (p, protocol)
    } else {
        (key, Proto::Tcp)
    };
    let port: u16 = port_s
        .parse()
        .map_err(|_| NetError::BadPublish(key.to_string()))?;
    Ok((port, proto))
}
