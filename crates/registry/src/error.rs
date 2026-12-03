//! Registry client errors.

use std::io::Read;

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

/// Characters of an error response body kept in [`RegistryError::Status`].
const STATUS_BODY_CHARS: usize = 512;
/// Bytes read from an error response body (enough for `STATUS_BODY_CHARS`
/// UTF-8 characters); the rest is never downloaded.
const STATUS_BODY_BYTES: u64 = 4 * STATUS_BODY_CHARS as u64;

impl RegistryError {
    pub(crate) fn from_ureq(err: ureq::Error) -> Self {
        match err {
            ureq::Error::StatusCode(code) => Self::Status {
                status: code,
                body: String::new(),
            },
            other => Self::Http(other.to_string()),
        }
    }

    /// Pass a successful response through; turn a 4xx/5xx one into
    /// [`RegistryError::Status`] with the start of its body.
    pub(crate) fn check_status(
        mut resp: ureq::http::Response<ureq::Body>,
    ) -> Result<ureq::http::Response<ureq::Body>, Self> {
        let status = resp.status();
        if !(status.is_client_error() || status.is_server_error()) {
            return Ok(resp);
        }
        // The body only adds detail to the error; a failed read leaves it
        // shorter, never hides the status.
        let mut raw = Vec::new();
        let _ = resp
            .body_mut()
            .as_reader()
            .take(STATUS_BODY_BYTES)
            .read_to_end(&mut raw);
        Err(Self::Status {
            status: status.as_u16(),
            body: String::from_utf8_lossy(&raw)
                .chars()
                .take(STATUS_BODY_CHARS)
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, body: &str) -> ureq::http::Response<ureq::Body> {
        ureq::http::Response::builder()
            .status(status)
            .body(ureq::Body::builder().data(body.to_owned()))
            .unwrap()
    }

    #[test]
    fn success_and_redirect_statuses_pass_through() {
        for status in [200, 204, 304] {
            let resp = RegistryError::check_status(response(status, "x")).unwrap();
            assert_eq!(resp.status().as_u16(), status);
        }
    }

    #[test]
    fn error_status_keeps_the_start_of_the_body() {
        let long = "é".repeat(4 * STATUS_BODY_CHARS);
        for status in [401, 404, 500] {
            match RegistryError::check_status(response(status, &long)) {
                Err(RegistryError::Status { status: s, body }) => {
                    assert_eq!(s, status);
                    assert_eq!(body.chars().count(), STATUS_BODY_CHARS);
                    assert!(body.chars().all(|c| c == 'é'));
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn status_code_error_maps_to_status() {
        match RegistryError::from_ureq(ureq::Error::StatusCode(403)) {
            RegistryError::Status { status, body } => {
                assert_eq!(status, 403);
                assert!(body.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
