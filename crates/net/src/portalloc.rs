//! Host port allocation for `-P` / `--publish-all`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use fs2::FileExt;

use crate::error::NetError;
use crate::publish::{PortPublish, Proto};

const ALLOC_FILE: &str = "published-ports.json";
const ALLOC_LOCK: &str = "published-ports.lock";

/// Maximum attempts to bind an ephemeral port that is not already reserved
/// in the store's allocation table.
const ALLOC_ATTEMPTS: u32 = 64;

/// Allocate an ephemeral host port, reserve it for `container_id`, and build
/// a [`PortPublish`].
///
/// The kernel's bind-to-0 only proves the port is free for an instant; after
/// the listener is dropped another allocator could grab it before DNAT is
/// installed. Reservations in `published-ports.json` are consulted under an
/// exclusive flock so concurrent `-P` allocators cannot claim the same port.
pub fn allocate_host_port(
    store_root: &Path,
    container_id: &str,
    container_port: u16,
    protocol: Proto,
) -> Result<PortPublish, NetError> {
    let host_port = reserve_free_port(store_root, container_id)?;
    Ok(PortPublish {
        host_ip: None,
        host_port,
        container_port,
        protocol,
    })
}

/// Drop every host-port reservation owned by `container_id`.
pub fn release_ports_for_container(store_root: &Path, container_id: &str) -> Result<(), NetError> {
    let path = alloc_path(store_root);
    let _guard = AllocLock::acquire(store_root)?;
    if !path.exists() {
        return Ok(());
    }
    let mut table = load_table(&path)?;
    let before = table.len();
    table.retain(|_, owner| owner != container_id);
    if table.len() != before {
        save_table(&path, &table)?;
    }
    Ok(())
}

fn reserve_free_port(store_root: &Path, container_id: &str) -> Result<u16, NetError> {
    let path = alloc_path(store_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _guard = AllocLock::acquire(store_root)?;
    for _ in 0..ALLOC_ATTEMPTS {
        let candidate = find_free_port()?;
        let mut table = load_table(&path)?;
        if table.contains_key(&candidate) {
            continue;
        }
        table.insert(candidate, container_id.to_string());
        save_table(&path, &table)?;
        return Ok(candidate);
    }
    Err(NetError::Msg(
        "allocate host port: no free unreserved port after retries".into(),
    ))
}

/// Exclusive flock covering read-modify-write of `published-ports.json`.
struct AllocLock {
    file: File,
}

impl AllocLock {
    fn acquire(store_root: &Path) -> Result<Self, NetError> {
        let path = store_root.join("network").join(ALLOC_LOCK);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| NetError::Msg(format!("open {}: {e}", path.display())))?;
        file.lock_exclusive()
            .map_err(|e| NetError::Msg(format!("lock {}: {e}", path.display())))?;
        Ok(Self { file })
    }
}

impl Drop for AllocLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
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

/// Table format: `{ "8080": "container-id", … }`. Legacy bare arrays from
/// older builds are treated as empty so a new reservation can proceed.
/// Any other unparsable content fails closed — treating corrupt data as empty
/// would allow double-allocate over forgotten reservations.
fn load_table(path: &Path) -> Result<BTreeMap<u16, String>, NetError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let bytes = fs::read(path)?;
    if bytes.is_empty() {
        return Ok(BTreeMap::new());
    }
    if let Ok(map) = serde_json::from_slice::<BTreeMap<u16, String>>(&bytes) {
        return Ok(map);
    }
    // Previous format was a JSON array of ports with no owner; discard it
    // so reservations are re-established under the map schema.
    if serde_json::from_slice::<Vec<u16>>(&bytes).is_ok() {
        return Ok(BTreeMap::new());
    }
    Err(NetError::Msg(format!(
        "corrupt port allocation table `{}`: refuse to allocate over unknown data",
        path.display()
    )))
}

fn save_table(path: &Path, table: &BTreeMap<u16, String>) -> Result<(), NetError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Temp + rename under the caller's flock so a crash cannot leave a
    // truncated JSON that the next allocator would then reject or misread.
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(table)?)?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        NetError::Msg(format!("rename port allocation table: {e}"))
    })?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_root() -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("rustrun-portalloc-{n}"))
    }

    #[test]
    fn reservation_skips_already_recorded_port() {
        let root = tmp_root();
        let path = alloc_path(&root);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let a = allocate_host_port(&root, "ctr-a", 80, Proto::Tcp).unwrap();
        let b = allocate_host_port(&root, "ctr-b", 80, Proto::Tcp).unwrap();
        assert_ne!(a.host_port, b.host_port);
        let table = load_table(&path).unwrap();
        assert_eq!(table.get(&a.host_port).map(String::as_str), Some("ctr-a"));
        assert_eq!(table.get(&b.host_port).map(String::as_str), Some("ctr-b"));
        release_ports_for_container(&root, "ctr-a").unwrap();
        let table = load_table(&path).unwrap();
        assert!(!table.contains_key(&a.host_port));
        assert!(table.contains_key(&b.host_port));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn load_table_ignores_legacy_array() {
        let root = tmp_root();
        let path = alloc_path(&root);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"[8080,8081]").unwrap();
        assert!(load_table(&path).unwrap().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn load_table_rejects_corrupt_json() {
        let root = tmp_root();
        let path = alloc_path(&root);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{not-json").unwrap();
        assert!(load_table(&path).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
