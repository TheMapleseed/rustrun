//! libcrun — safe Rust library API for the product `crun` binary.
//!
//! No `unsafe`, no FFI into crun C. See `RUST_CONVERSION.md` / `RUST_CODING.md`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod annotations;
mod checkpoint;
mod container_api;
mod create;
mod error;
mod exec;
mod features;
mod hooks;
mod lifecycle;
mod mounts;
mod runtime;
mod spec;
mod start;

pub use annotations::{
    delegate_cgroup, find_annotation, force_cgroup_v1, force_cgroup_v1_dest, handler_name,
    mount_context_type, seccomp_fail_unknown_syscall, seccomp_plugins, seccomp_receiver,
    systemd_subgroup,
};
pub use container_api::{Container, LoadError};
pub use create::CreateResult;
pub use crun_criu::{
    CgroupsMode, CheckpointRequest, CheckpointRestoreOptions, CriuError, NetworkLockMethod,
    RestoreRequest, parse_manage_cgroups_mode, parse_network_lock_method, parse_page_server,
};
pub use error::{Error, Result};
pub use exec::ExecOptions;
pub use features::{FeaturesConfig, features_json, features_value};
pub use runtime::{ListRow, RuntimeContext};
pub use spec::default_spec_json;

pub use crun_handlers::{
    ConfigureCtx, ConfigurePhase, Handler, HandlerContainerView, HandlerError, HandlerInstance,
    HandlerManager, wasm_can_handle_container,
};
pub use crun_oci_spec as oci_spec;
pub use crun_status as status;

use crun_seccomp as _;
use crun_utils as _;
use libcrun_sys as _;
