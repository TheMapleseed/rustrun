//! Engine networking for rustrun (bridge / host / none / pasta, published
//! ports, DNS files).
//!
//! Drives the host `ip` and `nft` tools, as many CNI plugins do; a netlink
//! implementation could replace them behind the same API.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod bridge;
mod dns;
mod error;
mod exec;
mod ipam;
mod nat;
mod portalloc;
mod publish;
mod setup;

pub use bridge::delete_bridge;
pub use error::NetError;
pub use ipam::{default_subnet, state_dir};
pub use portalloc::{allocate_host_port, parse_expose_key, release_ports_for_container};
pub use publish::{PortPublish, Proto};
pub use setup::{ContainerNet, NetworkEngine, NetworkMode, apply_network_to_config, netns_name};
