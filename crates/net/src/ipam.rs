//! Simple file-backed IPAM for the engine bridge subnet.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::error::NetError;

const LEASES_FILE: &str = "ipam-leases.json";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct LeaseFile {
    /// container id → ipv4 string
    leases: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct Ipam {
    path: PathBuf,
    subnet: Ipv4Net,
    gateway: Ipv4Addr,
}

impl Ipam {
    pub fn open(
        dir: impl Into<PathBuf>,
        subnet: Ipv4Net,
        gateway: Ipv4Addr,
    ) -> Result<Self, NetError> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir.join(LEASES_FILE),
            subnet,
            gateway,
        })
    }

    #[allow(dead_code)]
    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    #[allow(dead_code)]
    pub fn subnet(&self) -> Ipv4Net {
        self.subnet
    }

    pub fn allocate(&self, container_id: &str) -> Result<Ipv4Addr, NetError> {
        let mut file = self.load()?;
        if let Some(existing) = file.leases.get(container_id) {
            return Ok(existing
                .parse()
                .map_err(|e| NetError::Msg(format!("corrupt lease for {container_id}: {e}")))?);
        }
        let used: std::collections::BTreeSet<Ipv4Addr> = file
            .leases
            .values()
            .filter_map(|s| s.parse().ok())
            .collect();
        for ip in self.subnet.hosts() {
            if ip == self.gateway {
                continue;
            }
            if !used.contains(&ip) {
                file.leases.insert(container_id.to_string(), ip.to_string());
                self.save(&file)?;
                return Ok(ip);
            }
        }
        Err(NetError::IpamExhausted(self.subnet.to_string()))
    }

    pub fn release(&self, container_id: &str) -> Result<(), NetError> {
        let mut file = self.load()?;
        if file.leases.remove(container_id).is_some() {
            self.save(&file)?;
        }
        Ok(())
    }

    fn load(&self) -> Result<LeaseFile, NetError> {
        if !self.path.exists() {
            return Ok(LeaseFile::default());
        }
        let data = fs::read(&self.path)?;
        Ok(serde_json::from_slice(&data)?)
    }

    fn save(&self, file: &LeaseFile) -> Result<(), NetError> {
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(file)?)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// Default engine bridge network: `10.89.0.0/16`, gateway `.1`.
pub fn default_subnet() -> (Ipv4Net, Ipv4Addr) {
    let net: Ipv4Net = "10.89.0.0/16".parse().expect("static subnet");
    let gw = Ipv4Addr::new(10, 89, 0, 1);
    (net, gw)
}

pub fn state_dir(store_root: &Path) -> PathBuf {
    store_root.join("network")
}
