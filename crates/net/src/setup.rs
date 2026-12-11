//! Per-container netns + veth attachment to the engine bridge.

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ipnet::Ipv4Net;

use crate::bridge::{self, BRIDGE_NAME};
use crate::dns::{inject_hosts, inject_resolv_conf};
use crate::error::NetError;
use crate::exec::{ip, ip_ignore_failure};
use crate::ipam::{self, Ipam};
use crate::nat::{self, publish_ports, unpublish_ports};
use crate::publish::PortPublish;

/// Hostname written into the container's `/etc/hosts`.
const HOSTNAME: &str = "rustrun";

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

/// Result of setting up networking for one container.
#[derive(Debug, Clone)]
pub struct ContainerNet {
    pub mode: NetworkMode,
    pub netns_path: Option<PathBuf>,
    pub container_ip: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub host_veth: Option<String>,
    pub container_id: String,
}

impl ContainerNet {
    /// A container with no address of its own on the bridge.
    fn unaddressed(mode: NetworkMode, netns_path: Option<PathBuf>, container_id: &str) -> Self {
        Self {
            mode,
            netns_path,
            container_ip: None,
            gateway: None,
            host_veth: None,
            container_id: container_id.to_string(),
        }
    }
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
        let (subnet, gateway) = ipam::default_subnet();
        Ok(Self {
            store_root: store_root.into(),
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

    /// Set up networking for a container about to be created, and write its
    /// `/etc/hosts` (and `/etc/resolv.conf`, where the mode needs one) into
    /// `rootfs`. The caller puts [`ContainerNet::netns_path`] into the
    /// config with [`apply_network_to_config`].
    pub fn setup(
        &self,
        container_id: &str,
        mode: NetworkMode,
        rootfs: &Path,
        ports: &[PortPublish],
        progress: &mut dyn FnMut(&str),
    ) -> Result<ContainerNet, NetError> {
        check_container_id(container_id)?;
        let net = match mode {
            NetworkMode::Host => Ok(ContainerNet::unaddressed(mode, None, container_id)),
            NetworkMode::None => self.setup_loopback_only(container_id, rootfs, progress),
            NetworkMode::Pasta => self.setup_pasta(container_id, rootfs, progress),
            NetworkMode::Bridge => self.setup_bridge(container_id, rootfs, ports, progress),
        };
        if net.is_err() {
            // The setup error is the one to report.
            let _ = self.teardown(container_id);
        }
        net
    }

    fn setup_loopback_only(
        &self,
        container_id: &str,
        rootfs: &Path,
        progress: &mut dyn FnMut(&str),
    ) -> Result<ContainerNet, NetError> {
        let netns = self.create_netns(container_id)?;
        progress(&format!("network=none netns {}", netns.display()));
        inject_hosts(rootfs, Ipv4Addr::LOCALHOST, HOSTNAME)?;
        Ok(ContainerNet::unaddressed(
            NetworkMode::None,
            Some(netns),
            container_id,
        ))
    }

    /// Attach a `pasta` userspace network stack to a fresh netns.
    fn setup_pasta(
        &self,
        container_id: &str,
        rootfs: &Path,
        progress: &mut dyn FnMut(&str),
    ) -> Result<ContainerNet, NetError> {
        let netns = self.create_netns(container_id)?;
        progress(&format!("network=pasta netns {}", netns.display()));
        let pasta = ["/usr/bin/pasta", "/usr/local/bin/pasta"]
            .into_iter()
            .find(|path| Path::new(path).is_file())
            .unwrap_or("pasta");
        // pasta moves itself into the background and stays attached to the
        // netns until the netns is deleted at teardown, so it is not waited
        // for here.
        Command::new(pasta)
            .arg("--config-net")
            .arg("--netns")
            .arg(&netns)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                NetError::Msg(format!(
                    "pasta not available ({e}); install pasta or use --network=host"
                ))
            })?;
        inject_hosts(rootfs, Ipv4Addr::LOCALHOST, HOSTNAME)?;
        // pasta forwards DNS to the host's resolvers. Without a copy the
        // image's own resolv.conf stays, which may still work.
        let host_resolv = Path::new("/etc/resolv.conf");
        if host_resolv.exists() {
            let _ = fs::copy(host_resolv, rootfs.join("etc/resolv.conf"));
        }
        Ok(ContainerNet::unaddressed(
            NetworkMode::Pasta,
            Some(netns),
            container_id,
        ))
    }

    /// Lease an address, plug a veth pair into the engine bridge (`eth0` in
    /// the container, default route via the gateway) and publish `ports`.
    fn setup_bridge(
        &self,
        container_id: &str,
        rootfs: &Path,
        ports: &[PortPublish],
        progress: &mut dyn FnMut(&str),
    ) -> Result<ContainerNet, NetError> {
        bridge::ensure_bridge(self.subnet, self.gateway)?;
        nat::ensure_nat(self.subnet)?;

        let netns_path = self.create_netns(container_id)?;
        let netns = netns_name(container_id);
        let container_ip = self.ipam()?.allocate(container_id)?;
        let gateway = self.gateway;
        let prefix = self.subnet.prefix_len();
        let host_veth = host_veth_name(container_id);
        // The peer is created on the host side first, where `eth0` is
        // usually taken, and renamed once it is inside the netns.
        let peer = format!("c{host_veth}");

        progress(&format!(
            "network=bridge {host_veth}<->eth0 ip={container_ip}/{prefix} gw={gateway}"
        ));

        ip_ignore_failure(&format!("link delete {host_veth}"));
        ip_ignore_failure(&format!("link delete {peer}"));
        ip(&format!("link add {host_veth} type veth peer name {peer}"))?;
        ip(&format!("link set {peer} netns {netns}"))?;
        ip(&format!("-n {netns} link set {peer} name eth0"))?;
        ip(&format!("link set {host_veth} master {BRIDGE_NAME}"))?;
        ip(&format!("link set {host_veth} up"))?;

        ip(&format!(
            "-n {netns} addr add {container_ip}/{prefix} dev eth0"
        ))?;
        ip(&format!("-n {netns} link set eth0 up"))?;
        ip(&format!(
            "-n {netns} route add default via {gateway} dev eth0"
        ))?;

        inject_resolv_conf(rootfs, gateway)?;
        inject_hosts(rootfs, container_ip, HOSTNAME)?;

        if !ports.is_empty() {
            publish_ports(container_id, container_ip, gateway, ports)?;
            progress(&format!("published {} port(s)", ports.len()));
        }

        Ok(ContainerNet {
            mode: NetworkMode::Bridge,
            netns_path: Some(netns_path),
            container_ip: Some(container_ip),
            gateway: Some(gateway),
            host_veth: Some(host_veth),
            container_id: container_id.to_string(),
        })
    }

    /// Create the named netns for `container_id`, replacing a stale one, with
    /// loopback up. The runtime joins it by path and configures nothing in
    /// it itself.
    fn create_netns(&self, container_id: &str) -> Result<PathBuf, NetError> {
        let dir = self.netns_dir();
        fs::create_dir_all(&dir)?;
        let name = netns_name(container_id);
        ip_ignore_failure(&format!("netns delete {name}"));
        ip(&format!("netns add {name}"))?;
        let path = ["/var/run/netns", "/run/netns"]
            .into_iter()
            .map(|netns_dir| Path::new(netns_dir).join(&name))
            .find(|path| path.exists())
            .ok_or_else(|| NetError::Msg(format!("netns created but path missing for {name}")))?;
        ip(&format!("-n {name} link set lo up"))?;
        // A link under the store records which namespaces the engine made;
        // nothing reads it, so failing to make it is not an error.
        let link = dir.join(&name);
        let _ = fs::remove_file(&link);
        let _ = std::os::unix::fs::symlink(&path, &link);
        Ok(path)
    }

    /// Remove what [`Self::setup`] created for `container_id`, whatever the
    /// mode was: published port rules, the host veth, the netns and the
    /// address lease. Parts that are already gone, or were never made, are
    /// skipped, so this is safe to call more than once.
    pub fn teardown(&self, container_id: &str) -> Result<(), NetError> {
        check_container_id(container_id)?;
        unpublish_ports(container_id);
        // Free `-P` host-port reservations so the next publish-all can reuse them.
        // Finish the rest of teardown even if release fails, then surface it —
        // a silent miss permanently DoS's that host port in the alloc table.
        let release_err =
            crate::portalloc::release_ports_for_container(&self.store_root, container_id);
        ip_ignore_failure(&format!("link delete {}", host_veth_name(container_id)));
        let name = netns_name(container_id);
        ip_ignore_failure(&format!("netns delete {name}"));
        // Only a record; see create_netns.
        let _ = fs::remove_file(self.netns_dir().join(&name));
        let ipam_err = self.ipam()?.release(container_id);
        match (release_err, ipam_err) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(e), Ok(())) => Err(e),
            (Ok(()), Err(e)) => Err(e),
            (Err(e), Err(ipam)) => Err(NetError::Msg(format!(
                "{e}; also failed to release IPAM lease: {ipam}"
            ))),
        }
    }
}

/// The id ends up inside nft rule text, which nft parses as a command line:
/// a `;` or blank there would start another command.
fn check_container_id(container_id: &str) -> Result<(), NetError> {
    let usable = !container_id.is_empty()
        && container_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if usable {
        Ok(())
    } else {
        Err(NetError::Msg(format!(
            "container id `{container_id}` cannot be used in network rules"
        )))
    }
}

/// `ip netns` name for a container: `rr-` plus the last 12 characters of the
/// id, with anything but ASCII letters and digits turned into `-`.
pub fn netns_name(container_id: &str) -> String {
    let safe: String = container_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("rr-{}", last_chars(&safe, 12))
}

/// `veth` plus the last 8 letters and digits of the id, which keeps the name
/// within the kernel's 15-character interface name limit.
fn host_veth_name(container_id: &str) -> String {
    let safe: String = container_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    format!("veth{}", last_chars(&safe, 8))
}

/// The last `n` characters of an ASCII string.
fn last_chars(ascii: &str, n: usize) -> &str {
    &ascii[ascii.len().saturating_sub(n)..]
}

/// Point the config's network namespace at `net`: no entry for host
/// networking, a `path` entry to the prepared netns otherwise.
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

    namespaces.retain(|n| n.get("type").and_then(|t| t.as_str()) != Some("network"));

    match net.mode {
        NetworkMode::Host => {}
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_names_are_short_and_safe() {
        assert_eq!(netns_name("web"), "rr-web");
        assert_eq!(netns_name("rustrun-18a2b3c4d5e6f7"), "rr-a2b3c4d5e6f7");
        assert_eq!(netns_name("db_1.x"), "rr-db-1-x");
        assert_eq!(host_veth_name("rustrun-18a2b3c4d5e6f7"), "vethc4d5e6f7");
        assert!(host_veth_name("a-very-long-container-name").len() <= 15);
    }
}
