//! Daemonless engine orchestration for rustrun (pull / unpack / run / compose).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod bundle;
mod compose;
mod error;
mod lifecycle;
mod run;
mod state;
mod unpack;
mod volumes;

pub use bundle::{Bundle, materialize_bundle};
pub use compose::{ComposeFile, ComposeService, find_compose_file, load_compose, parse_kdl};
pub use error::EngineError;
pub use lifecycle::{inspect_container_json, print_ps, read_logs};
#[cfg(target_os = "linux")]
pub use lifecycle::{remove_container, stop_container};
pub use run::{EngineRunOptions, pull_image};
#[cfg(target_os = "linux")]
pub use run::{prepare_run, run_image, run_shim};
pub use state::{ContainerRecord, ContainerStatus, ContainerStore};
pub use unpack::unpack_layers;
pub use volumes::{VolumeMount, VolumeStore};

pub use rustrun_image_store::{ImageStore, TagEntry, default_store_root};
pub use rustrun_registry::{AuthConfig, PullResult, Reference, RegistryClient};

#[cfg(target_os = "linux")]
pub use rustrun_net::{NetworkMode, PortPublish};
