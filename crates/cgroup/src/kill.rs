//! Kill all processes in a cgroup (C `cgroup_killall_path`).

use std::fs;
use std::io::Write;
use std::path::Path;

use libcrun_sys::rustix::process::{Pid, Signal, kill_process};

use crate::freezer::{pause, unpause};
use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};
use crate::pids::read_pids_from_path_ex;

/// C `cgroup_killall_path` — freeze, signal every PID (recurse), then thaw.
///
/// For `SIGKILL` on unified, try `cgroup.kill` first; then enumerate
/// `cgroup.threads` so orphaned threads are still signaled.
pub fn cgroup_killall_path(cgroup_path: &str, signal: Signal) -> Result<(), CgroupError> {
    if cgroup_path.is_empty() {
        return Ok(());
    }

    if signal == Signal::KILL && try_cgroup_kill_file(cgroup_path)? {
        return Ok(());
    }

    let mut frozen = false;
    if pause(cgroup_path).is_ok() {
        frozen = true;
    }

    let result = (|| {
        let threads =
            signal == Signal::KILL && matches!(cgroup_mode().ok(), Some(CgroupMode::Unified));
        let pids = match read_pids_from_path_ex(cgroup_path, true, threads) {
            Ok(p) => p,
            Err(CgroupError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                // Already gone.
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        for pid in pids {
            let Some(target) = Pid::from_raw(pid) else {
                continue;
            };
            match kill_process(target, signal) {
                Ok(()) => {}
                Err(e) if e == libcrun_sys::rustix::io::Errno::SRCH => {}
                Err(e) => {
                    return Err(CgroupError::Message(format!(
                        "kill process `{pid}`: {}",
                        crun_utils::errno_message(e.raw_os_error())
                    )));
                }
            }
        }
        Ok(())
    })();

    if frozen {
        let _ = unpause(cgroup_path);
    }
    result
}

/// Write `1` to `cgroup.kill`. Returns `true` when the cgroup looks empty
/// after the write (stand-in for C's inotify `wait_cgroup_unpopulated`).
fn try_cgroup_kill_file(cgroup_path: &str) -> Result<bool, CgroupError> {
    let trimmed = cgroup_path.trim_start_matches('/');
    let kill_file = Path::new(CGROUP_ROOT).join(trimmed).join("cgroup.kill");
    let mut f = match fs::OpenOptions::new().write(true).open(&kill_file) {
        Ok(f) => f,
        Err(_) => return Ok(false),
    };
    if f.write_all(b"1").is_err() {
        return Ok(false);
    }
    match read_pids_from_path_ex(cgroup_path, true, true) {
        Ok(pids) if pids.is_empty() => Ok(true),
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_path_ok() {
        assert!(cgroup_killall_path("", Signal::KILL).is_ok());
    }
}
