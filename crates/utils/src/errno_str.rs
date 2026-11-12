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
