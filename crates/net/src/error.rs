//! Networking errors.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("command failed: {cmd}: {detail}")]
    Command { cmd: String, detail: String },
    #[error("ipam exhausted in {0}")]
    IpamExhausted(String),
    #[error("invalid port publish `{0}`")]
    BadPublish(String),
    #[error("{0}")]
    Msg(String),
}
