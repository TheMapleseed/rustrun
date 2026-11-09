//! Shared utilities for the crun Rust conversion.
//!
//! Path and fd helpers that touch the rootfs (threat-model: rootfs is hostile).
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod chroot_realpath;
mod path;
mod ring_buffer;

pub use chroot_realpath::chroot_realpath;
pub use path::{PathError, join_under, open_cwd, openat_beneath, validate_relative_components};
pub use ring_buffer::RingBuffer;

use libcrun_sys as _;
