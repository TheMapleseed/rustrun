//! Save / restore stdin/stdout/stderr link targets (`externalDescriptors`).

use std::fs;
use std::path::PathBuf;

#[derive(Debug)]
pub enum DescriptorsError {
    Message(String),
}

impl std::fmt::Display for DescriptorsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DescriptorsError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for DescriptorsError {}

fn read_fd_link(fd: i32) -> String {
    let path = PathBuf::from(format!("/proc/self/fd/{fd}"));
    match fs::read_link(&path) {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(_) => "/dev/null".into(),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// JSON array of three strings: stdin, stdout, stderr link targets.
pub fn save_external_descriptors() -> Result<String, DescriptorsError> {
    let links = [read_fd_link(0), read_fd_link(1), read_fd_link(2)];
    Ok(format!(
        "[{},{},{}]",
        json_escape(&links[0]),
        json_escape(&links[1]),
        json_escape(&links[2])
    ))
}

/// Parse a saved `externalDescriptors` JSON array into three path strings.
pub fn parse_external_descriptors(json: &str) -> Result<[String; 3], DescriptorsError> {
    let trimmed = json.trim();
    if !trimmed.starts_with('[') || !trimmed.ends_with(']') {
        return Err(DescriptorsError::Message(
            "externalDescriptors must be a JSON array".into(),
        ));
    }
    let mut paths = Vec::with_capacity(3);
    let mut i = 1; // skip '['
    let bytes = trimmed.as_bytes();
    while i < bytes.len() - 1 && paths.len() < 3 {
        while i < bytes.len() && ((bytes[i] as char).is_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() - 1 {
            break;
        }
        if bytes[i] != b'"' {
            return Err(DescriptorsError::Message(
                "externalDescriptors entries must be strings".into(),
            ));
        }
        i += 1;
        let mut out = String::new();
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if i + 1 < bytes.len() => {
                    match bytes[i + 1] {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        c => out.push(c as char),
                    }
                    i += 2;
                }
                b'"' => {
                    i += 1;
                    break;
                }
                c => {
                    out.push(c as char);
                    i += 1;
                }
            }
        }
        paths.push(out);
    }
    if paths.len() != 3 {
        return Err(DescriptorsError::Message(
            "externalDescriptors must contain exactly 3 paths".into(),
        ));
    }
    Ok([paths[0].clone(), paths[1].clone(), paths[2].clone()])
}

/// Reopen stdin/stdout/stderr to the paths recorded in `externalDescriptors`.
///
/// Used by CRIU restore paths; best-effort when a path cannot be opened
/// (falls back to `/dev/null`).
#[cfg(target_os = "linux")]
pub fn restore_external_descriptors(json: &str) -> Result<(), DescriptorsError> {
    use std::os::fd::AsFd;

    use libcrun_sys::rustix::fs::{Mode, OFlags, open};
    use libcrun_sys::rustix::stdio::{dup2_stderr, dup2_stdin, dup2_stdout};

    let paths = parse_external_descriptors(json)?;
    for (idx, path) in paths.iter().enumerate() {
        let open_path = if path.is_empty() {
            "/dev/null"
        } else {
            path.as_str()
        };
        let fd = open(open_path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
            .or_else(|_| open("/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty()))
            .map_err(|e| {
                DescriptorsError::Message(format!(
                    "open `{open_path}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                ))
            })?;
        match idx {
            0 => {
                dup2_stdin(fd.as_fd()).map_err(|e| {
                    DescriptorsError::Message(format!(
                        "dup2 stdin: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
            }
            1 => {
                dup2_stdout(fd.as_fd()).map_err(|e| {
                    DescriptorsError::Message(format!(
                        "dup2 stdout: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
            }
            2 => {
                dup2_stderr(fd.as_fd()).map_err(|e| {
                    DescriptorsError::Message(format!(
                        "dup2 stderr: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    ))
                })?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn restore_external_descriptors(_json: &str) -> Result<(), DescriptorsError> {
    Err(DescriptorsError::Message(
        "restore_external_descriptors requires Linux".into(),
    ))
}

/// Chown non-tty, non-device stdio fds to the container user (C `maybe_chown_std_streams`).
#[cfg(target_os = "linux")]
pub fn maybe_chown_std_streams(uid: u32, gid: u32) -> Result<(), DescriptorsError> {
    use libcrun_sys::rustix::fs::{FileType, Gid, Uid, fchown, fstat};
    use libcrun_sys::rustix::io::Errno;
    use libcrun_sys::rustix::stdio::{stderr, stdin, stdout};
    use libcrun_sys::rustix::termios::isatty;

    // C: skip `isatty` fds first; then skip char/block via fstat.
    let streams = [(0_i32, stdin()), (1, stdout()), (2, stderr())];
    for (fdnum, stream) in streams {
        if isatty(stream) {
            continue;
        }
        let st = match fstat(stream) {
            Ok(s) => s,
            Err(e) if e == Errno::BADF => continue,
            Err(e) => {
                return Err(DescriptorsError::Message(format!(
                    "fstat fd `{fdnum}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        };
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::CharacterDevice || ft == FileType::BlockDevice {
            continue;
        }
        match fchown(stream, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))) {
            Ok(()) => {}
            Err(e)
                if e == Errno::INVAL
                    || e == Errno::PERM
                    || e == Errno::ROFS
                    || e == Errno::BADF => {}
            Err(e) => {
                return Err(DescriptorsError::Message(format!(
                    "fchown std stream `{fdnum}`: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn maybe_chown_std_streams(_uid: u32, _gid: u32) -> Result<(), DescriptorsError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_parse() {
        let json = save_external_descriptors()
            .unwrap_or_else(|_| r#"["/dev/null","/dev/null","/dev/null"]"#.into());
        let paths = parse_external_descriptors(&json).unwrap();
        assert_eq!(paths.len(), 3);
        assert!(!paths[0].is_empty());
    }

    #[test]
    fn parses_escaped() {
        let paths =
            parse_external_descriptors(r#"["/tmp/a\"b","/dev/null","pipe:[123]"]"#).unwrap();
        assert_eq!(paths[0], "/tmp/a\"b");
        assert_eq!(paths[1], "/dev/null");
        assert_eq!(paths[2], "pipe:[123]");
    }
}
