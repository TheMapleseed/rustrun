//! libcrun — safe Rust library API for the product `crun` binary.
//!
//! No `unsafe`, no FFI into crun C. See `RUST_CONVERSION.md` / `RUST_CODING.md`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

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

pub use container_api::{Container, LoadError};
pub use error::{Error, Result};
pub use exec::ExecOptions;
pub use features::{FeaturesConfig, features_json, features_value};
pub use runtime::{ListRow, RuntimeContext};
pub use spec::default_spec_json;

pub use crun_oci_spec as oci_spec;
pub use crun_status as status;

use crun_criu as _;
use crun_handlers as _;
use crun_seccomp as _;
use crun_utils as _;
use libcrun_sys as _;
