//! CRIU checkpoint/restore (Milestone 5).
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use libcrun_sys as _;
