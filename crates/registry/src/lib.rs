//! OCI Distribution Spec client for rustrun (HTTPS / rustls via ureq).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod auth;
mod client;
mod error;
mod reference;

pub use auth::AuthConfig;
pub use client::{
    MEDIA_MANIFEST_LIST, MEDIA_MANIFEST_V2, MEDIA_OCI_INDEX, MEDIA_OCI_MANIFEST, PullResult,
    RegistryClient,
};
pub use error::RegistryError;
pub use reference::{Reference, ReferenceError};
