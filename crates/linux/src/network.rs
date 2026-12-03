//! Network namespace helpers (loopback up + `linux.netDevices` move).

use std::collections::HashMap;

use crun_oci_spec::LinuxNetDevice;

#[derive(Debug)]
pub enum NetworkError {
    Message(String),
}

impl std::fmt::Display for NetworkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetworkError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for NetworkError {}

/// If the container created a new network namespace, bring up `lo`.
#[cfg(target_os = "linux")]
pub fn configure_network(created_netns: bool) -> Result<(), NetworkError> {
    if !created_netns {
        return Ok(());
    }
    libcrun_sys::set_loopback_up().map_err(|(e, op)| {
        NetworkError::Message(format!(
            "{op}: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn configure_network(_created_netns: bool) -> Result<(), NetworkError> {
    Ok(())
}

/// Move host interfaces listed in OCI `linux.netDevices` into `pid`'s netns.
///
/// Matches C `move_network_device`: snapshot permanent global addresses, move
/// the link, then restore addresses and bring the interface up in the target
/// netns.
#[cfg(target_os = "linux")]
pub fn move_network_devices(
    net_devices: &HashMap<String, Option<LinuxNetDevice>>,
    pid: i32,
) -> Result<(), NetworkError> {
    use std::os::fd::{AsFd, AsRawFd};
    use std::path::Path;

    if net_devices.is_empty() {
        return Ok(());
    }

    let ns_path = format!("/proc/{pid}/ns/net");
    if !Path::new(&ns_path).exists() {
        return Err(NetworkError::Message(format!(
            "network namespace not found for pid {pid}"
        )));
    }
    let netns = std::fs::File::open(&ns_path).map_err(|e| {
        NetworkError::Message(format!(
            "open `{ns_path}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let netns_fd = netns.as_raw_fd();

    let sock = libcrun_sys::open_netlink_route().map_err(|e| {
        NetworkError::Message(format!(
            "open netlink: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    for (host_name, entry) in net_devices {
        let new_name = entry
            .as_ref()
            .and_then(|e| e.name.as_deref())
            .filter(|n| !n.is_empty())
            .unwrap_or(host_name.as_str());

        let ifindex = libcrun_sys::if_nametoindex(host_name).map_err(|e| {
            NetworkError::Message(format!(
                "if_nametoindex `{host_name}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;

        let addrs =
            libcrun_sys::get_permanent_global_addrs(sock.as_fd(), ifindex).map_err(|e| {
                NetworkError::Message(format!(
                    "get addresses `{host_name}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;

        libcrun_sys::move_link_to_netns(sock.as_fd(), ifindex, netns_fd, new_name).map_err(
            |e| {
                NetworkError::Message(format!(
                    "move `{host_name}` → netns as `{new_name}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            },
        )?;

        setup_device_in_netns(&ns_path, new_name, &addrs)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn move_network_devices(
    _net_devices: &HashMap<String, Option<LinuxNetDevice>>,
    _pid: i32,
) -> Result<(), NetworkError> {
    Err(NetworkError::Message(
        "move_network_devices requires Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
fn setup_device_in_netns(
    ns_path: &str,
    ifname: &str,
    addrs: &[libcrun_sys::SavedIfAddr],
) -> Result<(), NetworkError> {
    use libcrun_sys::rustix::process::{WaitOptions, waitpid};
    use libcrun_sys::{ForkResult, fork};

    use crate::namespace::{NamespaceSpec, clone_flags, enter_namespace_paths};

    let ifname = ifname.to_string();
    let ns_path = ns_path.to_string();
    let addrs = addrs.to_vec();

    match fork().map_err(|e| {
        NetworkError::Message(format!(
            "fork: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })? {
        ForkResult::Parent(child) => loop {
            match waitpid(Some(child), WaitOptions::empty()) {
                Ok(Some((_pid, status))) => {
                    if let Some(code) = status.exit_status() {
                        if code == 0 {
                            return Ok(());
                        }
                        return Err(NetworkError::Message(format!(
                            "netns setup helper exited with status {code}"
                        )));
                    }
                    if let Some(sig) = status.terminating_signal() {
                        return Err(NetworkError::Message(format!(
                            "netns setup helper killed by signal {sig}"
                        )));
                    }
                    return Ok(());
                }
                Ok(None) => continue,
                Err(e) if e == libcrun_sys::rustix::io::Errno::INTR => continue,
                Err(e) => {
                    return Err(NetworkError::Message(format!(
                        "waitpid: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            }
        },
        ForkResult::Child => {
            let result = (|| -> Result<(), NetworkError> {
                use std::os::fd::AsFd;

                let specs = [NamespaceSpec {
                    type_name: "network".into(),
                    flags: clone_flags::NEWNET,
                    path: Some(ns_path),
                }];
                enter_namespace_paths(&specs).map_err(|e| NetworkError::Message(e.to_string()))?;
                let sock = libcrun_sys::open_netlink_route().map_err(|e| {
                    NetworkError::Message(format!(
                        "open netlink in ns: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                let new_index = libcrun_sys::if_nametoindex(&ifname).map_err(|e| {
                    NetworkError::Message(format!(
                        "if_nametoindex `{ifname}`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                if !addrs.is_empty() {
                    libcrun_sys::configure_saved_addrs(sock.as_fd(), new_index, &addrs).map_err(
                        |e| {
                            NetworkError::Message(format!(
                                "restore addresses `{ifname}`: {}",
                                crun_utils::errno_message(e.raw_os_error())
                            ))
                        },
                    )?;
                }
                libcrun_sys::set_named_interface_up(&ifname).map_err(|e| {
                    NetworkError::Message(format!(
                        "bring up `{ifname}`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
                Ok(())
            })();
            match result {
                Ok(()) => libcrun_sys::exit_immediately(0),
                Err(e) => {
                    eprintln!("crun netns helper: {e}");
                    libcrun_sys::exit_immediately(1);
                }
            }
        }
    }
}
