//! Per-container netns + veth attachment to the engine bridge.

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use ipnet::Ipv4Net;

use crate::bridge::{self, BRIDGE_NAME};
use crate::dns::{inject_hosts, inject_resolv_conf};
use crate::error::NetError;
use crate::exec::{run_ignore, run_ok};
use crate::ipam::{self, Ipam};
use crate::nat::{self, publish_ports, unpublish_ports};
use crate::publish::PortPublish;

/// How the engine should attach networking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkMode {
    /// Bridge + NAT (default for engine run).
    #[default]
    Bridge,
    /// Share the host network namespace.
    Host,
    /// Isolated netns with only loopback.
    None,
    /// Rootless userspace stack via host `pasta` (or slirp4netns fallback).
    Pasta,
}

impl NetworkMode {
    pub fn parse(s: &str) -> Result<Self, NetError> {
        match s {
            "bridge" | "" => Ok(Self::Bridge),
            "host" => Ok(Self::Host),
            "none" => Ok(Self::None),
            "pasta" | "slirp4netns" => Ok(Self::Pasta),
            other => Err(NetError::Msg(format!("unknown network mode `{other}`"))),
        }
    }
}

/// Result of setting up bridge networking for one container.
#[derive(Debug, Clone)]
pub struct ContainerNet {
    pub mode: NetworkMode,
    pub netns_path: Option<PathBuf>,
    pub container_ip: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub host_veth: Option<String>,
    pub container_id: String,
}

/// Network controller rooted at the image/engine store.
#[derive(Debug, Clone)]
pub struct NetworkEngine {
    store_root: PathBuf,
    subnet: Ipv4Net,
    gateway: Ipv4Addr,
}

impl NetworkEngine {
    pub fn open(store_root: impl Into<PathBuf>) -> Result<Self, NetError> {
        let store_root = store_root.into();
        let (subnet, gateway) = ipam::default_subnet();
        Ok(Self {
            store_root,
            subnet,
            gateway,
        })
    }

    fn ipam(&self) -> Result<Ipam, NetError> {
        Ipam::open(ipam::state_dir(&self.store_root), self.subnet, self.gateway)
    }

    fn netns_dir(&self) -> PathBuf {
        self.store_root.join("network").join("netns")
    }

    /// Set up networking before OCI create/run. Patches are applied by caller
    /// (`netns_path` → config.json; DNS files into rootfs).
    pub fn setup(
        &self,
        container_id: &str,
        mode: NetworkMode,
        rootfs: &Path,
        ports: &[PortPublish],
        progress: &mut dyn FnMut(&str),
    ) -> Result<ContainerNet, NetError> {
        // The id ends up inside nft rule text, which nft parses as a command
        // line: a `;` or blank there would start another command.
        let usable = !container_id.is_empty()
            && container_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        if !usable {
            return Err(NetError::Msg(format!(
                "container id `{container_id}` cannot be used in network rules"
            )));
        }
        match mode {
            NetworkMode::Host => Ok(ContainerNet {
                mode,
                netns_path: None,
                container_ip: None,
                gateway: None,
                host_veth: None,
                container_id: container_id.to_string(),
            }),
            NetworkMode::None => {
                let ns = self.create_netns(container_id)?;
                progress(&format!("network=none netns {}", ns.display()));
                // lo will be brought up by the runtime when it joins/creates netns;
                // with path join, ensure lo inside netns.
                let ns_name = netns_name(container_id);
                run_ok("ip", &["-n", &ns_name, "link", "set", "lo", "up"])?;
                inject_hosts(rootfs, Ipv4Addr::LOCALHOST, "rustrun")?;
                Ok(ContainerNet {
                    mode,
                    netns_path: Some(ns),
                    container_ip: None,
                    gateway: None,
                    host_veth: None,
                    container_id: container_id.to_string(),
                })
            }
            NetworkMode::Pasta => self.setup_pasta(container_id, rootfs, progress),
            NetworkMode::Bridge => self.setup_bridge(container_id, rootfs, ports, progress),
        }
    }

    fn setup_pasta(
        &self,
        container_id: &str,
        rootfs: &Path,
        progress: &mut dyn FnMut(&str),
    ) -> Result<ContainerNet, NetError> {
        let ns_path = self.create_netns(container_id)?;
        let ns_name = netns_name(container_id);
        run_ok("ip", &["-n", &ns_name, "link", "set", "lo", "up"])?;
        // pasta --config-net attaches userspace networking into an existing netns.
        let pasta_bin = ["/usr/bin/pasta", "/usr/local/bin/pasta"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .unwrap_or("pasta");
        let ns_str = ns_path.to_string_lossy();
        progress(&format!("network=pasta netns {}", ns_path.display()));
        // Long-lived userspace stack attached to the netns (Podman-style).
        let child = std::process::Command::new(pasta_bin)
            .args(["--config-net", "--netns", ns_str.as_ref()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        match child {
            Ok(_child) => {
                // Detach: pasta keeps the netns alive while the container runs.
                // Teardown deletes the netns which drops pasta's attachment.
            }
            Err(e) => {
                return Err(NetError::Msg(format!(
                    "pasta not available ({e}); install pasta or use --network=host"
                )));
            }
        }
        inject_hosts(rootfs, Ipv4Addr::LOCALHOST, "rustrun")?;
        // Copy host resolv.conf for userspace DNS.
        let host_resolv = Path::new("/etc/resolv.conf");
        if host_resolv.exists() {
            let _ = fs::copy(host_resolv, rootfs.join("etc/resolv.conf"));
        }
        Ok(ContainerNet {
            mode: NetworkMode::Pasta,
            netns_path: Some(ns_path),
            container_ip: None,
            gateway: None,
            host_veth: None,
            container_id: container_id.to_string(),
        })
    }

    fn setup_bridge(
        &self,
        container_id: &str,
        rootfs: &Path,
        ports: &[PortPublish],
        progress: &mut dyn FnMut(&str),
    ) -> Result<ContainerNet, NetError> {
        bridge::ensure_bridge(self.subnet, self.gateway)?;
        nat::ensure_nat(self.subnet)?;

        let ns_path = self.create_netns(container_id)?;
        let ns_name = netns_name(container_id);
        let ip = self.ipam()?.allocate(container_id)?;
        let host_veth = host_veth_name(container_id);
        // Peer must not be named `eth0` on the host (often already exists).
        let peer_tmp = format!("c{host_veth}");
        let cont_veth = "eth0";

        progress(&format!(
            "network=bridge {host_veth}<->{cont_veth} ip={ip}/{} gw={}",
            self.subnet.prefix_len(),
            self.gateway
        ));

        // Create veth pair in host, move peer into netns, rename to eth0.
        run_ignore("ip", &["link", "delete", &host_veth]);
        run_ignore("ip", &["link", "delete", &peer_tmp]);
        run_ok(
            "ip",
            &[
                "link", "add", &host_veth, "type", "veth", "peer", "name", &peer_tmp,
            ],
        )?;
        run_ok("ip", &["link", "set", &peer_tmp, "netns", &ns_name])?;
        run_ok(
            "ip",
            &["-n", &ns_name, "link", "set", &peer_tmp, "name", cont_veth],
        )?;
        run_ok("ip", &["link", "set", &host_veth, "master", BRIDGE_NAME])?;
        run_ok("ip", &["link", "set", &host_veth, "up"])?;

        let cidr = format!("{ip}/{}", self.subnet.prefix_len());
        run_ok("ip", &["-n", &ns_name, "link", "set", "lo", "up"])?;
        run_ok(
            "ip",
            &["-n", &ns_name, "addr", "add", &cidr, "dev", cont_veth],
        )?;
        run_ok("ip", &["-n", &ns_name, "link", "set", cont_veth, "up"])?;
        let gw = self.gateway.to_string();
        run_ok(
            "ip",
            &[
                "-n", &ns_name, "route", "add", "default", "via", &gw, "dev", cont_veth,
            ],
        )?;

        inject_resolv_conf(rootfs, self.gateway)?;
        inject_hosts(rootfs, ip, "rustrun")?;

        if !ports.is_empty() {
            publish_ports(container_id, ip, self.gateway, ports)?;
            progress(&format!("published {} port(s)", ports.len()));
        }

        Ok(ContainerNet {
            mode: NetworkMode::Bridge,
            netns_path: Some(ns_path),
            container_ip: Some(ip),
            gateway: Some(self.gateway),
            host_veth: Some(host_veth),
            container_id: container_id.to_string(),
        })
    }

    fn create_netns(&self, container_id: &str) -> Result<PathBuf, NetError> {
        let dir = self.netns_dir();
        fs::create_dir_all(&dir)?;
        // Prefer ip-netns so `ip -n` works; also bind our own path for OCI join.
        let name = netns_name(container_id);
        run_ignore("ip", &["netns", "delete", &name]);
        run_ok("ip", &["netns", "add", &name])?;
        // Canonical path from iproute.
        let path = PathBuf::from(format!("/var/run/netns/{name}"));
        if !path.exists() {
            // Some systems use /run/netns
            let alt = PathBuf::from(format!("/run/netns/{name}"));
            if alt.exists() {
                return Ok(alt);
            }
            return Err(NetError::Msg(format!(
                "netns created but path missing for {name}"
            )));
        }
        // Keep a copy/link under store for teardown bookkeeping.
        let link = dir.join(&name);
        let _ = fs::remove_file(&link);
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(&path, &link);
        }
        Ok(path)
    }

    /// Tear down networking after container exit/rm.
    pub fn teardown(&self, net: &ContainerNet) -> Result<(), NetError> {
        unpublish_ports(&net.container_id);
        if let Some(veth) = &net.host_veth {
            run_ignore("ip", &["link", "delete", veth]);
        }
        let name = netns_name(&net.container_id);
        run_ignore("ip", &["netns", "delete", &name]);
        let _ = self.ipam()?.release(&net.container_id);
        Ok(())
    }
}

/// Stable `ip netns` name for a container id (used by setup and teardown).
pub fn netns_name(container_id: &str) -> String {
    // ip netns names: keep short and safe.
    let s: String = container_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let s = if s.len() > 12 {
        s[s.len() - 12..].to_string()
    } else {
        s
    };
    format!("rr-{s}")
}

fn host_veth_name(container_id: &str) -> String {
    let mut s: String = container_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if s.len() > 8 {
        s = s[s.len() - 8..].to_string();
    }
    format!("veth{s}")
}

/// Patch an OCI config JSON value: set network namespace path / host / none.
pub fn apply_network_to_config(
    config: &mut serde_json::Value,
    net: &ContainerNet,
) -> Result<(), NetError> {
    let linux = config
        .get_mut("linux")
        .ok_or_else(|| NetError::Msg("config.json missing linux".into()))?;
    let namespaces = linux
        .get_mut("namespaces")
        .and_then(|n| n.as_array_mut())
        .ok_or_else(|| NetError::Msg("config.json missing linux.namespaces".into()))?;

    // Remove existing network entries.
    namespaces.retain(|n| n.get("type").and_then(|t| t.as_str()) != Some("network"));

    match net.mode {
        NetworkMode::Host => {
            // No network namespace → share host.
        }
        NetworkMode::None | NetworkMode::Bridge | NetworkMode::Pasta => {
            let path = net
                .netns_path
                .as_ref()
                .ok_or_else(|| NetError::Msg("missing netns path".into()))?;
            namespaces.push(serde_json::json!({
                "type": "network",
                "path": path
            }));
        }
    }
    Ok(())
}
