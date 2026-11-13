//! nftables NAT / DNAT for the engine bridge.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

use crate::bridge::BRIDGE_NAME;
use crate::error::NetError;
use crate::exec::{run, run_ignore, run_ok};
use crate::publish::PortPublish;

const TABLE: &str = "rustrun";

/// Ensure base nat table + postrouting masquerade for the bridge subnet.
pub fn ensure_nat(subnet: Ipv4Net) -> Result<(), NetError> {
    if run("nft", &["list", "table", "inet", TABLE]).is_err() {
        run_ok("nft", &["add", "table", "inet", TABLE])?;
    }
    ensure_chain(
        "postrouting",
        &[
            "{",
            "type",
            "nat",
            "hook",
            "postrouting",
            "priority",
            "srcnat;",
            "}",
        ],
    )?;
    ensure_chain(
        "prerouting",
        &[
            "{",
            "type",
            "nat",
            "hook",
            "prerouting",
            "priority",
            "dstnat;",
            "}",
        ],
    )?;
    ensure_chain(
        "output",
        &[
            "{", "type", "nat", "hook", "output", "priority", "dstnat;", "}",
        ],
    )?;

    let listed = run("nft", &["list", "chain", "inet", TABLE, "postrouting"]).unwrap_or_default();
    if !listed.contains("masquerade") {
        run_ok(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                TABLE,
                "postrouting",
                "ip",
                "saddr",
                &subnet.to_string(),
                "oifname",
                "!=",
                BRIDGE_NAME,
                "masquerade",
            ],
        )?;
    }
    Ok(())
}

fn ensure_chain(name: &str, def: &[&str]) -> Result<(), NetError> {
    if run("nft", &["list", "chain", "inet", TABLE, name]).is_ok() {
        return Ok(());
    }
    let mut args = vec!["add", "chain", "inet", TABLE, name];
    args.extend_from_slice(def);
    run_ok("nft", &args)
}

/// Install DNAT rules for published ports to `container_ip`.
///
/// Also installs hairpin SNAT (host→container via published port) so replies
/// return to the gateway rather than 127.0.0.1 inside the netns, and ensures
/// bridge forward accepts for the engine table.
pub fn publish_ports(
    container_id: &str,
    container_ip: Ipv4Addr,
    gateway: Ipv4Addr,
    ports: &[PortPublish],
) -> Result<(), NetError> {
    ensure_forward_accept()?;
    enable_route_localnet()?;
    for (i, p) in ports.iter().enumerate() {
        let comment = format!("rustrun-{container_id}-{i}");
        let proto = p.protocol.as_str();
        let dport = p.host_port.to_string();
        let cport = p.container_port.to_string();
        let to = format!("{container_ip}:{}", p.container_port);

        add_dnat(
            "prerouting",
            proto,
            &dport,
            p.host_ip.map(|ip| ip.to_string()),
            &to,
            &comment,
        )?;
        add_dnat(
            "output",
            proto,
            &dport,
            p.host_ip.map(|ip| ip.to_string()),
            &to,
            &comment,
        )?;
        // Hairpin: rewrite source so the container can reply to host-originated
        // connections that DNATed through 127.0.0.1 / localhost.
        add_hairpin_snat(
            proto,
            &container_ip.to_string(),
            &cport,
            &gateway.to_string(),
            &comment,
        )?;
    }
    Ok(())
}

fn ensure_forward_accept() -> Result<(), NetError> {
    ensure_chain(
        "forward",
        &[
            "{", "type", "filter", "hook", "forward", "priority", "filter;", "}",
        ],
    )?;
    let listed = run("nft", &["list", "chain", "inet", TABLE, "forward"]).unwrap_or_default();
    if !listed.contains(BRIDGE_NAME) {
        run_ok(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                TABLE,
                "forward",
                "ct",
                "state",
                "related,established",
                "accept",
            ],
        )?;
        run_ok(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                TABLE,
                "forward",
                "iifname",
                BRIDGE_NAME,
                "accept",
            ],
        )?;
        run_ok(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                TABLE,
                "forward",
                "oifname",
                BRIDGE_NAME,
                "accept",
            ],
        )?;
    }
    Ok(())
}

fn enable_route_localnet() -> Result<(), NetError> {
    for path in [
        "/proc/sys/net/ipv4/conf/all/route_localnet",
        &format!("/proc/sys/net/ipv4/conf/{BRIDGE_NAME}/route_localnet"),
    ] {
        let p = std::path::Path::new(path);
        if p.exists() {
            let _ = std::fs::write(p, b"1");
        }
    }
    Ok(())
}

fn add_hairpin_snat(
    proto: &str,
    container_ip: &str,
    cport: &str,
    gateway: &str,
    comment: &str,
) -> Result<(), NetError> {
    run_ok(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            TABLE,
            "postrouting",
            "ip",
            "daddr",
            container_ip,
            proto,
            "dport",
            cport,
            "snat",
            "ip",
            "to",
            gateway,
            "comment",
            comment,
        ],
    )
}

fn add_dnat(
    chain: &str,
    proto: &str,
    dport: &str,
    host_ip: Option<String>,
    to: &str,
    comment: &str,
) -> Result<(), NetError> {
    let mut args = vec![
        "add".into(),
        "rule".into(),
        "inet".into(),
        TABLE.into(),
        chain.into(),
    ];
    if let Some(ip) = &host_ip {
        args.extend(["ip".into(), "daddr".into(), ip.clone()]);
    }
    args.extend([
        proto.into(),
        "dport".into(),
        dport.into(),
        "dnat".into(),
        "ip".into(),
        "to".into(),
        to.into(),
        "comment".into(),
        comment.into(),
    ]);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_ok("nft", &arg_refs)
}

/// Remove DNAT rules tagged with this container id.
pub fn unpublish_ports(container_id: &str) {
    let needle = format!("rustrun-{container_id}-");
    for chain in ["prerouting", "output", "postrouting"] {
        let Ok(listed) = run("nft", &["-a", "list", "chain", "inet", TABLE, chain]) else {
            continue;
        };
        for line in listed.lines() {
            if !line.contains(&needle) || !line.contains("handle") {
                continue;
            }
            if let Some(rest) = line.split("handle").nth(1) {
                let h = rest.trim().split_whitespace().next().unwrap_or("");
                if !h.is_empty() {
                    run_ignore(
                        "nft",
                        &["delete", "rule", "inet", TABLE, chain, "handle", h],
                    );
                }
            }
        }
    }
}
