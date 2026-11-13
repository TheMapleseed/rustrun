//! Store errors.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Image store failure.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("io error: {0}")]
    IoSimple(#[from] io::Error),
    #[error("invalid digest `{0}`")]
    InvalidDigest(String),
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("blob not found: {0}")]
    BlobNotFound(String),
    #[error("tag not found: {0}")]
    TagNotFound(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("store lock poisoned or unavailable: {0}")]
    Lock(String),
    #[error("{0}")]
    Msg(String),
}

impl StoreError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
