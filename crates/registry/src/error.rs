//! Registry client errors.

use thiserror::Error;

use rustrun_image_store::StoreError;

use crate::reference::ReferenceError;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error(transparent)]
    Reference(#[from] ReferenceError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("http error: {0}")]
    Http(String),
    #[error("registry returned status {status}: {body}")]
    Status { status: u16, body: String },
    #[error("unsupported media type `{0}`")]
    UnsupportedMediaType(String),
    #[error("no matching platform in image index")]
    NoPlatformMatch,
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Msg(String),
}

impl RegistryError {
    pub(crate) fn from_ureq(err: ureq::Error) -> Self {
        match err {
            ureq::Error::Status(code, resp) => {
                let body = resp.into_string().unwrap_or_else(|_| String::new());
                Self::Status {
                    status: code,
                    body: body.chars().take(512).collect(),
                }
            }
            other => Self::Http(other.to_string()),
        }
    }
}
