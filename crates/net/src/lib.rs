//! Engine networking for rustrun (bridge / host / none, publish, DNS files).
//!
//! First cut uses host `ip` and `nft` CLIs (same practical surface as many
//! CNI plugins). Netlink-native replacements can land behind the same API.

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

pub use error::NetError;
pub use ipam::{default_subnet, state_dir};
pub use portalloc::{allocate_host_port, parse_expose_key};
pub use publish::{PortPublish, Proto};
pub use setup::{ContainerNet, NetworkEngine, NetworkMode, apply_network_to_config, netns_name};
