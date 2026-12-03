//! nftables NAT / DNAT for the engine bridge, all in table `inet rustrun`.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

use crate::bridge::{BRIDGE_NAME, enable_sysctl};
use crate::error::NetError;
use crate::exec::nft;
use crate::publish::PortPublish;

const TABLE: &str = "rustrun";

/// Create the table and its NAT chains, and masquerade traffic leaving the
/// bridge subnet for anywhere but the bridge. Safe to call repeatedly.
pub fn ensure_nat(subnet: Ipv4Net) -> Result<(), NetError> {
    if nft(&format!("list table inet {TABLE}")).is_err() {
        nft(&format!("add table inet {TABLE}"))?;
    }
    ensure_chain(
        "postrouting",
        "{ type nat hook postrouting priority srcnat; }",
    )?;
    ensure_chain(
        "prerouting",
        "{ type nat hook prerouting priority dstnat; }",
    )?;
    ensure_chain("output", "{ type nat hook output priority dstnat; }")?;

    let rules = nft(&format!("list chain inet {TABLE} postrouting")).unwrap_or_default();
    if !rules.contains("masquerade") {
        nft(&format!(
            "add rule inet {TABLE} postrouting ip saddr {subnet} oifname != {BRIDGE_NAME} masquerade"
        ))?;
    }
    Ok(())
}

fn ensure_chain(name: &str, definition: &str) -> Result<(), NetError> {
    if nft(&format!("list chain inet {TABLE} {name}")).is_ok() {
        return Ok(());
    }
    nft(&format!("add chain inet {TABLE} {name} {definition}")).map(drop)
}

/// Forward each published port to `container_ip`.
///
/// Per port: DNAT in `prerouting` (traffic from outside) and `output`
/// (traffic from the host itself), plus a hairpin SNAT to the gateway so a
/// connection the host made to its own published port gets the reply back
/// through the bridge. Every rule is tagged with [`rule_comment`] so it can
/// be removed again.
pub fn publish_ports(
    container_id: &str,
    container_ip: Ipv4Addr,
    gateway: Ipv4Addr,
    ports: &[PortPublish],
) -> Result<(), NetError> {
    ensure_forward_accept()?;
    // Lets host traffic to 127.0.0.1:<published port> be DNATed onto the
    // bridge instead of being dropped as a martian.
    enable_sysctl("/proc/sys/net/ipv4/conf/all/route_localnet")?;
    enable_sysctl(&format!(
        "/proc/sys/net/ipv4/conf/{BRIDGE_NAME}/route_localnet"
    ))?;

    for (index, port) in ports.iter().enumerate() {
        let comment = rule_comment(container_id, index);
        let proto = port.protocol.as_str();
        let host_port = port.host_port;
        let container_port = port.container_port;
        let only_to = port
            .host_ip
            .map(|ip| format!("ip daddr {ip} "))
            .unwrap_or_default();
        for chain in ["prerouting", "output"] {
            nft(&format!(
                "add rule inet {TABLE} {chain} {only_to}{proto} dport {host_port} \
                 dnat ip to {container_ip}:{container_port} comment {comment}"
            ))?;
        }
        nft(&format!(
            "add rule inet {TABLE} postrouting ip daddr {container_ip} {proto} dport {container_port} \
             snat ip to {gateway} comment {comment}"
        ))?;
    }
    Ok(())
}

/// Let established traffic and anything to or from the bridge through the
/// forward hook (added once, with the first published port).
fn ensure_forward_accept() -> Result<(), NetError> {
    ensure_chain("forward", "{ type filter hook forward priority filter; }")?;
    let rules = nft(&format!("list chain inet {TABLE} forward")).unwrap_or_default();
    if !rules.contains(BRIDGE_NAME) {
        nft(&format!(
            "add rule inet {TABLE} forward ct state related,established accept"
        ))?;
        nft(&format!(
            "add rule inet {TABLE} forward iifname {BRIDGE_NAME} accept"
        ))?;
        nft(&format!(
            "add rule inet {TABLE} forward oifname {BRIDGE_NAME} accept"
        ))?;
    }
    Ok(())
}

/// The comment tagging the rules for port `index` of `container_id`.
fn rule_comment(container_id: &str, index: usize) -> String {
    format!("rustrun-{container_id}-{index}")
}

/// Remove every rule [`publish_ports`] added for `container_id`. Rules that
/// are already gone are not an error.
pub fn unpublish_ports(container_id: &str) {
    for chain in ["prerouting", "output", "postrouting"] {
        let Ok(rules) = nft(&format!("-a list chain inet {TABLE} {chain}")) else {
            continue;
        };
        for handle in rules
            .lines()
            .filter(|line| is_rule_of(line, container_id))
            .filter_map(rule_handle)
        {
            let _ = nft(&format!("delete rule inet {TABLE} {chain} handle {handle}"));
        }
    }
}

/// Whether a `nft -a list` line is one of `container_id`'s rules: its
/// comment must be exactly [`rule_comment`] for some port index, so the
/// rules of `web-1` are not taken for those of `web`.
fn is_rule_of(line: &str, container_id: &str) -> bool {
    let Some(comment) = line
        .split_once("comment \"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(comment, _)| comment)
    else {
        return false;
    };
    comment
        .strip_prefix("rustrun-")
        .and_then(|rest| rest.strip_prefix(container_id))
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|index| !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()))
}

/// The handle `nft -a` prints at the end of a rule line (`… # handle 12`).
fn rule_handle(line: &str) -> Option<&str> {
    let (_, handle) = line.rsplit_once("# handle ")?;
    let handle = handle.trim();
    (!handle.is_empty() && handle.bytes().all(|b| b.is_ascii_digit())).then_some(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = r#"
        tcp dport 8080 dnat ip to 10.89.0.2:80 comment "rustrun-web-0" # handle 7
        tcp dport 8081 dnat ip to 10.89.0.3:80 comment "rustrun-db-0" # handle 9"#;

    #[test]
    fn rules_are_found_by_comment_and_handle() {
        let handles: Vec<_> = LISTING
            .lines()
            .filter(|line| is_rule_of(line, "web"))
            .filter_map(rule_handle)
            .collect();
        assert_eq!(handles, ["7"]);
    }

    #[test]
    fn rules_of_a_longer_name_are_not_matched() {
        let web_1 =
            r#"tcp dport 9090 dnat ip to 10.89.0.4:80 comment "rustrun-web-1-0" # handle 11"#;
        assert!(!is_rule_of(web_1, "web"));
        assert!(is_rule_of(web_1, "web-1"));
    }

    #[test]
    fn handle_is_read_from_the_end_of_the_line() {
        let line = r#"tcp dport 80 dnat ip to 10.89.0.5:80 comment "rustrun-handle-0" # handle 13"#;
        assert!(is_rule_of(line, "handle"));
        assert_eq!(rule_handle(line), Some("13"));
    }
}
