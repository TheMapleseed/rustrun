//! Shared error type for the Rust libcrun API.

use std::fmt;

use crate::container_api::LoadError;
use crate::status::StatusError;

#[derive(Debug)]
pub enum Error {
    Load(LoadError),
    Status(StatusError),
    Message(String),
    Io(std::io::Error),
    Json(serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Load(e) => write!(f, "{e}"),
            Error::Status(e) => write!(f, "{e}"),
            Error::Message(m) => write!(f, "{m}"),
            Error::Io(e) => write!(
                f,
                "{}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ),
            Error::Json(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Load(e) => Some(e),
            Error::Status(e) => Some(e),
            Error::Io(e) => Some(e),
            Error::Json(e) => Some(e),
            Error::Message(_) => None,
        }
    }
}

impl From<LoadError> for Error {
    fn from(value: LoadError) -> Self {
        Error::Load(value)
    }
}

impl From<StatusError> for Error {
    fn from(value: StatusError) -> Self {
        Error::Status(value)
    }
}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Error::Io(value)
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Error::Json(value)
    }
}
