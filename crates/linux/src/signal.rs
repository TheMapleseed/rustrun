//! Signal name parsing and process kill helpers (safe rustix).

use libcrun_sys::rustix::process::{self, Pid, Signal};

#[derive(Debug)]
pub enum SignalError {
    Unknown(String),
    Kill(libcrun_sys::rustix::io::Errno),
    Message(String),
}

impl std::fmt::Display for SignalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignalError::Unknown(s) => write!(f, "unknown signal `{s}`"),
            SignalError::Kill(e) => write!(f, "kill: {e}"),
            SignalError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SignalError {}

/// Parse OCI/crun signal strings (`TERM`, `SIGTERM`, `15`, …) into a rustix `Signal`.
pub fn parse_signal(name: &str) -> Result<Signal, SignalError> {
    let mut n = name.trim();
    if n.is_empty() {
        return Err(SignalError::Unknown(name.to_string()));
    }
    if let Some(rest) = n.strip_prefix("SIG") {
        n = rest;
    }
    if let Ok(num) = n.parse::<i32>() {
        return Signal::from_named_raw(num).ok_or_else(|| SignalError::Unknown(name.to_string()));
    }
    let upper = n.to_ascii_uppercase();
    match upper.as_str() {
        "HUP" => Ok(Signal::HUP),
        "INT" => Ok(Signal::INT),
        "QUIT" => Ok(Signal::QUIT),
        "ILL" => Ok(Signal::ILL),
        "TRAP" => Ok(Signal::TRAP),
        "ABRT" | "IOT" | "ABORT" => Ok(Signal::ABORT),
        "BUS" => Ok(Signal::BUS),
        "FPE" => Ok(Signal::FPE),
        "KILL" => Ok(Signal::KILL),
        "USR1" => Ok(Signal::USR1),
        "SEGV" => Ok(Signal::SEGV),
        "USR2" => Ok(Signal::USR2),
        "PIPE" => Ok(Signal::PIPE),
        "ALRM" | "ALARM" => Ok(Signal::ALARM),
        "TERM" => Ok(Signal::TERM),
        "CHLD" | "CHILD" => Ok(Signal::CHILD),
        "CONT" => Ok(Signal::CONT),
        "STOP" => Ok(Signal::STOP),
        "TSTP" => Ok(Signal::TSTP),
        "TTIN" => Ok(Signal::TTIN),
        "TTOU" => Ok(Signal::TTOU),
        "URG" => Ok(Signal::URG),
        "XCPU" => Ok(Signal::XCPU),
        "XFSZ" => Ok(Signal::XFSZ),
        "VTALRM" => Ok(Signal::VTALARM),
        "PROF" => Ok(Signal::PROF),
        "WINCH" => Ok(Signal::WINCH),
        #[cfg(not(any(target_os = "haiku", target_os = "vita")))]
        "IO" | "POLL" => Ok(Signal::IO),
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "haiku",
            target_os = "vita"
        )))]
        "PWR" => Ok(Signal::POWER),
        "SYS" => Ok(Signal::SYS),
        _ => Err(SignalError::Unknown(name.to_string())),
    }
}

pub fn kill_pid(pid: i64, sig: Signal) -> Result<(), SignalError> {
    let Some(pid) = Pid::from_raw(pid as i32) else {
        return Err(SignalError::Message(format!("invalid pid `{pid}`")));
    };
    process::kill_process(pid, sig).map_err(SignalError::Kill)
}

/// Best-effort: signal every pid listed in a cgroup `cgroup.procs` file.
pub fn kill_cgroup_procs(cgroup_path: &str, sig: Signal) -> Result<(), SignalError> {
    if cgroup_path.is_empty() {
        return Ok(());
    }
    let trimmed = cgroup_path.trim_start_matches('/');
    let candidates = [
        format!("/sys/fs/cgroup/{trimmed}/cgroup.procs"),
        format!("/sys/fs/cgroup{cgroup_path}/cgroup.procs"),
    ];
    let mut saw_file = false;
    for path in &candidates {
        let Ok(data) = std::fs::read_to_string(path) else {
            continue;
        };
        saw_file = true;
        for line in data.lines() {
            let Ok(pid) = line.trim().parse::<i64>() else {
                continue;
            };
            match kill_pid(pid, sig) {
                Ok(()) => {}
                Err(SignalError::Kill(e)) if e == libcrun_sys::rustix::io::Errno::SRCH => {}
                Err(e) => return Err(e),
            }
        }
        break;
    }
    if !saw_file {
        return Err(SignalError::Message(format!(
            "cannot open cgroup.procs for `{cgroup_path}`"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_common_signals() {
        assert_eq!(parse_signal("TERM").unwrap(), Signal::TERM);
        assert_eq!(parse_signal("SIGKILL").unwrap(), Signal::KILL);
        assert_eq!(parse_signal("9").unwrap(), Signal::KILL);
        assert!(parse_signal("NOPE").is_err());
    }
}
