//! Signal name parsing and process kill helpers (safe rustix).
//!
//! Parity target: C `str2sig` in `signals.perf` / `signals.c`,
//! `libcrun_kill_linux` in `linux.c`.

use crun_status::{StatusFile, check_pid_valid_result};
use libcrun_sys::rustix::io::Errno;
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
            SignalError::Kill(e) => write!(
                f,
                "kill: {}",
                crun_utils::errno_message(e.raw_os_error())
            ),
            SignalError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SignalError {}

impl SignalError {
    /// True when the target process is already gone (C ESRCH soft-ignore paths).
    pub fn is_gone(&self) -> bool {
        match self {
            SignalError::Kill(e) if *e == Errno::SRCH => true,
            SignalError::Message(m) => {
                // C: `process not running` / `kill container` with ESRCH.
                let srch = crun_utils::errno_message(Errno::SRCH.raw_os_error());
                (m.starts_with("process not running:") || m.starts_with("kill container:"))
                    && m.ends_with(srch.as_str())
            }
            _ => false,
        }
    }
}

/// Fixed realtime bounds from C `signals.perf` (not glibc `SIGRTMIN()`).
const RTMIN: i32 = 34;
const RTMAX: i32 = 64;

/// Parse OCI/crun signal strings into a raw number (C `str2sig`).
///
/// Names are case-sensitive uppercase after an optional `SIG` prefix. Realtime
/// forms `RTMIN`/`RTMAX` with optional `+N`/`-N` use the fixed table values.
pub fn parse_signal_number(name: &str) -> Result<i32, SignalError> {
    let mut n = name.trim();
    if n.is_empty() {
        return Err(SignalError::Unknown(name.to_string()));
    }
    if let Some(rest) = n.strip_prefix("SIG") {
        n = rest;
    }
    if n.is_empty() {
        return Err(SignalError::Unknown(name.to_string()));
    }

    if let Some(v) = parse_realtime(n) {
        return Ok(v);
    }

    if n.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) {
        return n
            .parse::<i32>()
            .map_err(|_| SignalError::Unknown(name.to_string()));
    }

    // C gperf table is uppercase-only (case-sensitive).
    let sig = match n {
        "HUP" => Signal::HUP,
        "INT" => Signal::INT,
        "QUIT" => Signal::QUIT,
        "ILL" => Signal::ILL,
        "TRAP" => Signal::TRAP,
        "ABRT" | "IOT" | "ABORT" => Signal::ABORT,
        "BUS" => Signal::BUS,
        "FPE" => Signal::FPE,
        "KILL" => Signal::KILL,
        "USR1" => Signal::USR1,
        "SEGV" => Signal::SEGV,
        "USR2" => Signal::USR2,
        "PIPE" => Signal::PIPE,
        "ALRM" | "ALARM" => Signal::ALARM,
        "TERM" => Signal::TERM,
        "CHLD" | "CHILD" => Signal::CHILD,
        "CONT" => Signal::CONT,
        "STOP" => Signal::STOP,
        "TSTP" => Signal::TSTP,
        "TTIN" => Signal::TTIN,
        "TTOU" => Signal::TTOU,
        "URG" => Signal::URG,
        "XCPU" => Signal::XCPU,
        "XFSZ" => Signal::XFSZ,
        "VTALRM" => Signal::VTALARM,
        "PROF" => Signal::PROF,
        "WINCH" => Signal::WINCH,
        #[cfg(not(any(target_os = "haiku", target_os = "vita")))]
        "IO" | "POLL" => Signal::IO,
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
        "PWR" => Signal::POWER,
        "SYS" => Signal::SYS,
        #[cfg(all(
            target_os = "linux",
            not(any(
                target_arch = "mips",
                target_arch = "mips32r6",
                target_arch = "mips64",
                target_arch = "mips64r6",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))
        ))]
        "STKFLT" => Signal::STKFLT,
        _ => return Err(SignalError::Unknown(name.to_string())),
    };
    Ok(sig.as_raw())
}

fn parse_realtime(n: &str) -> Option<i32> {
    if let Some(rest) = n.strip_prefix("RTMIN") {
        return match rest {
            "" => Some(RTMIN),
            r if r.starts_with('+') => r[1..].parse::<i32>().ok().map(|o| RTMIN + o),
            _ => None,
        };
    }
    if let Some(rest) = n.strip_prefix("RTMAX") {
        return match rest {
            "" => Some(RTMAX),
            r if r.starts_with('-') => r[1..].parse::<i32>().ok().map(|o| RTMAX - o),
            _ => None,
        };
    }
    None
}

/// Parse OCI/crun signal strings (`TERM`, `SIGTERM`, `15`, `RTMIN+1`, …).
pub fn parse_signal(name: &str) -> Result<Signal, SignalError> {
    let num = parse_signal_number(name)?;
    if num == 0 {
        // kill(2) null signal; rustix `Signal` is NonZero.
        return Err(SignalError::Unknown(name.to_string()));
    }
    libcrun_sys::signal_from_number(num).ok_or_else(|| SignalError::Unknown(name.to_string()))
}

pub fn kill_pid(pid: i64, sig: Signal) -> Result<(), SignalError> {
    let Some(pid) = Pid::from_raw(pid as i32) else {
        return Err(SignalError::Message(format!("invalid pid `{pid}`")));
    };
    process::kill_process(pid, sig).map_err(SignalError::Kill)
}

/// Fallback `kill(2)` path (C `libcrun_kill_linux_no_pidfd`).
fn kill_linux_no_pidfd(
    status: &StatusFile,
    check_pid: bool,
    sig: Signal,
) -> Result<(), SignalError> {
    if check_pid {
        match check_pid_valid_result(status) {
            Ok(true) => {}
            Ok(false) => {
                return Err(SignalError::Message(format!(
                    "kill container: {}",
                    crun_utils::errno_message(Errno::SRCH.raw_os_error())
                )));
            }
            Err(e) => return Err(SignalError::Message(e.to_string())),
        }
    }
    kill_pid(status.pid, sig).map_err(|e| match e {
        SignalError::Kill(err) => SignalError::Message(format!(
            "kill container: {}",
            crun_utils::errno_message(err.raw_os_error())
        )),
        other => other,
    })
}

/// Signal the container init with pidfd + starttime validation (C `libcrun_kill_linux`).
pub fn kill_linux(status: &StatusFile, sig: Signal) -> Result<(), SignalError> {
    #[cfg(target_os = "linux")]
    {
        if status.pid <= 0 || status.pid > i32::MAX as i64 {
            return Err(SignalError::Message(format!(
                "process not running: {}",
                crun_utils::errno_message(Errno::SRCH.raw_os_error())
            )));
        }
        let pid = status.pid as i32;
        match libcrun_sys::pidfd_open(pid, 0) {
            Err(e) if e == Errno::NOSYS => return kill_linux_no_pidfd(status, true, sig),
            // Kernels < 6.16 return EINVAL, newer ENOENT, when pid is not a
            // thread-group leader (reused). Map to ESRCH like C.
            Err(e) if e == Errno::SRCH || e == Errno::NOENT || e == Errno::INVAL => {
                return Err(SignalError::Message(format!(
                    "process not running: {}",
                    crun_utils::errno_message(Errno::SRCH.raw_os_error())
                )));
            }
            Err(e) => {
                return Err(SignalError::Message(format!(
                    "open pidfd: {}",
                    crun_utils::errno_message(e.raw_os_error())
                )));
            }
            Ok(pidfd) => {
                match check_pid_valid_result(status) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(SignalError::Message(format!(
                            "kill container: {}",
                            crun_utils::errno_message(Errno::SRCH.raw_os_error())
                        )));
                    }
                    Err(e) => return Err(SignalError::Message(e.to_string())),
                }
                match libcrun_sys::pidfd_send_signal(&pidfd, sig.as_raw()) {
                    Ok(()) => return Ok(()),
                    Err(e) if e == Errno::NOSYS => {
                        return kill_linux_no_pidfd(status, false, sig);
                    }
                    Err(e) => {
                        return Err(SignalError::Message(format!(
                            "send signal to pidfd: {}",
                            crun_utils::errno_message(e.raw_os_error())
                        )));
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        kill_linux_no_pidfd(status, true, sig)
    }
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
        assert_eq!(parse_signal("SIGTERM").unwrap(), Signal::TERM);
        assert!(parse_signal("NOPE").is_err());
        // C str2sig is case-sensitive.
        assert!(parse_signal("term").is_err());
        assert!(parse_signal("Term").is_err());
        assert!(parse_signal("SIG").is_err());
        assert!(parse_signal("").is_err());
    }

    #[test]
    fn parse_numeric_and_realtime() {
        assert_eq!(parse_signal_number("15").unwrap(), 15);
        assert_eq!(parse_signal_number("1").unwrap(), 1);
        assert_eq!(parse_signal_number("0").unwrap(), 0);
        assert_eq!(parse_signal_number("64").unwrap(), 64);
        assert_eq!(parse_signal_number("RTMIN").unwrap(), 34);
        assert_eq!(parse_signal_number("RTMAX").unwrap(), 64);
        assert_eq!(parse_signal_number("RTMIN+1").unwrap(), 35);
        assert_eq!(parse_signal_number("RTMIN+10").unwrap(), 44);
        assert_eq!(parse_signal_number("RTMAX-1").unwrap(), 63);
        assert_eq!(parse_signal_number("RTMAX-10").unwrap(), 54);
        assert_eq!(parse_signal_number("SIGRTMIN").unwrap(), 34);
        assert_eq!(parse_signal_number("SIGRTMAX-1").unwrap(), 63);
        assert_eq!(parse_signal("RTMIN+2").unwrap().as_raw(), 36);
    }

    #[test]
    fn parse_standard_set() {
        assert_eq!(parse_signal("ILL").unwrap(), Signal::ILL);
        assert_eq!(parse_signal("WINCH").unwrap(), Signal::WINCH);
        assert_eq!(parse_signal("SYS").unwrap(), Signal::SYS);
        assert_eq!(parse_signal("SIGPROF").unwrap(), Signal::PROF);
    }
}
