//! Safe `chdir` that rejects unreachable cwd (C `libcrun_safe_chdir` / CVE-2024-21626).

#[derive(Debug)]
pub enum ChdirError {
    Message(String),
}

impl std::fmt::Display for ChdirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChdirError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ChdirError {}

/// `chdir(path)` then verify `getcwd` returns an absolute, reachable path.
#[cfg(target_os = "linux")]
pub fn safe_chdir(path: &str) -> Result<(), ChdirError> {
    libcrun_sys::rustix::process::chdir(path).map_err(|e| {
        // C strerror text (no Rust `(os error N)`) for podman ExitWithErrorRegex.
        ChdirError::Message(format!(
            "chdir to `{path}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;

    let cwd = libcrun_sys::rustix::process::getcwd(Vec::new()).map_err(|e| {
        ChdirError::Message(format!(
            "getcwd: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let bytes = cwd.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        let _ = libcrun_sys::rustix::process::chdir("/");
        const UNREACHABLE: &[u8] = b"(unreachable)";
        if bytes.starts_with(UNREACHABLE) {
            return Err(ChdirError::Message(
                "the working directory is not accessible from the current namespace".into(),
            ));
        }
        return Err(ChdirError::Message(
            "the current working directory is not an absolute path".into(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn safe_chdir(path: &str) -> Result<(), ChdirError> {
    std::env::set_current_dir(path).map_err(|e| {
        ChdirError::Message(format!(
            "chdir to `{path}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })
}
