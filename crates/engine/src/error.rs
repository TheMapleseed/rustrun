//! Engine errors.

use thiserror::Error;

use rustrun_image_store::StoreError;
use rustrun_registry::RegistryError;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("image `{0}` not found in local store (pull first)")]
    ImageNotFound(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("{0}")]
    Msg(String),
}

#[cfg(target_os = "linux")]
impl From<rustrun_net::NetError> for EngineError {
    fn from(e: rustrun_net::NetError) -> Self {
        Self::Network(e.to_string())
    }
}
