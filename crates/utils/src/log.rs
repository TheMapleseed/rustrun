//! OCI runtime log destination (C `libcrun_set_log_format` / `write_log`).
//!
//! Conmon passes `--log-format=json --log <oci-log>`. Podman reads that file
//! via `getOCIRuntimeError` when exec/create setup fails before a pid-file is
//! written.

use std::io::Write;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Clone)]
struct LogConfig {
    path: Option<String>,
    format: LogFormat,
}

static LOG_CONFIG: OnceLock<LogConfig> = OnceLock::new();
static WARNINGS_ENABLED: AtomicBool = AtomicBool::new(false);

/// C `libcrun_set_verbosity`: warnings are shown only at `warning` or `debug`
/// (the default, `error`, hides them).
pub fn set_warnings_enabled(enabled: bool) {
    WARNINGS_ENABLED.store(enabled, Ordering::Relaxed);
}

/// C `libcrun_warning`: written to stderr only when warnings are enabled.
pub fn log_warning(msg: &str) {
    if WARNINGS_ENABLED.load(Ordering::Relaxed) {
        eprintln!("{msg}");
    }
}

/// Install the process-wide log destination (C `libcrun_init_logging`).
///
/// Safe to call once from CLI startup; later calls are ignored.
pub fn init_logging(path: Option<String>, format: Option<&str>) {
    let format = match format {
        Some("json") => LogFormat::Json,
        _ => LogFormat::Text,
    };
    let _ = LOG_CONFIG.set(LogConfig { path, format });
}

fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// C `libcrun_error` / `write_log` for errors: stderr always, and JSON line to
/// `--log` when `--log-format=json` (podman oci-log).
pub fn log_error(msg: &str) {
    // C also mirrors ERROR lines to stderr when the primary handler is a file.
    eprintln!("{msg}");
    let Some(cfg) = LOG_CONFIG.get() else {
        return;
    };
    let Some(ref path) = cfg.path else {
        return;
    };
    if cfg.format != LogFormat::Json {
        // Text file logging is best-effort; stderr already has the message.
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{msg}");
        }
        return;
    }
    let time = crate::get_current_timestamp();
    let line = format!(
        "{{\"msg\":\"{}\",\"level\":\"error\",\"time\":\"{time}\"}}\n",
        escape_json_string(msg)
    );
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_quotes() {
        assert_eq!(escape_json_string(r#"a"b"#), r#"a\"b"#);
    }
}
