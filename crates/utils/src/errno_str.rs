//! C `strerror`-style messages without Rust's `(os error N)` suffix.

/// Format `errno` like C `strerror` (no `(os error N)`).
///
/// Podman `ExitWithErrorRegex` expectations match C crun output, e.g.
/// `No such file or directory: OCI …` — not `… (os error 2): OCI …`.
pub fn errno_message(errno: i32) -> String {
    if errno == 0 {
        return String::new();
    }
    let full = std::io::Error::from_raw_os_error(errno).to_string();
    full.split(" (os error")
        .next()
        .unwrap_or(full.as_str())
        .to_string()
}

/// True when `haystack` embeds the C strerror for `errno` (or a legacy
/// `os error N` fragment from older Rust formatting).
pub fn errno_message_matches(haystack: &str, errno: i32) -> bool {
    if errno == 0 {
        return false;
    }
    let msg = errno_message(errno);
    (!msg.is_empty() && haystack.contains(msg.as_str()))
        || haystack.contains(&format!("os error {errno}"))
}
