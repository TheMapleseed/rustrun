//! C ABI matching [`tests/libcrun/libcrun.h`](../../../tests/libcrun/libcrun.h).
//!
//! This is the **only** first-party crate allowed to use `unsafe` for exporting
//! `extern "C"` symbols consumed by Python/Lua bindings and C unit tests.
//! Business logic stays in `libcrun` (`#![forbid(unsafe_code)]`).
//!
//! Variadic `make_error` / log printers are pure Rust (`vararg` module;
//! requires Rust ≥ 1.99 `c_variadic`) and call into `crun_capi_*_str` helpers.

#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod checkpoint;
mod container;
mod context;
mod error;
mod lifecycle;
mod logging;
mod scaffold;
mod status;
mod util;
mod vararg;

pub use checkpoint::*;
pub use container::*;
pub use context::*;
pub use error::*;
pub use lifecycle::*;
pub use logging::*;
pub use scaffold::*;
pub use status::*;
