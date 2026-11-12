//! Process helpers (C `detach_process`).

use crate::path::PathError;

/// C `detach_process` — `setsid` then fork; parent exits success so the
/// grandchild is session leader and reparented.
#[cfg(target_os = "linux")]
pub fn detach_process() -> Result<(), PathError> {
    use libcrun_sys::{ForkResult, fork};

    libcrun_sys::rustix::process::setsid().map_err(|e| {
        PathError::Message(format!(
            "setsid: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })?;
    match fork().map_err(|e| {
        PathError::Message(format!(
            "fork: {}",
            crate::errno_message(e.raw_os_error())
        ))
    })? {
        ForkResult::Parent(_) => {
            // C `_safe_exit(EXIT_SUCCESS)` — no Drop/atexit after fork.
            libcrun_sys::exit_immediately(0);
        }
        ForkResult::Child => Ok(()),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn detach_process() -> Result<(), PathError> {
    Err(PathError::Message(
        "detach_process requires Linux".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_process_stub_or_compiles() {
        // Full detach forks and exits the parent; only verify the non-Linux
        // stub path here. Linux callers exercise it via prefork run.
        #[cfg(not(target_os = "linux"))]
        assert!(detach_process().is_err());
        #[cfg(target_os = "linux")]
        {
            let _ = &detach_process as &dyn Fn() -> Result<(), PathError>;
        }
    }
}
