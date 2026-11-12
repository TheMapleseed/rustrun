//! Process I/O priority (C `io_priority.c`).

use crun_oci_spec::Process;

#[derive(Debug)]
pub enum IoPriorityError {
    Message(String),
}

impl std::fmt::Display for IoPriorityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoPriorityError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for IoPriorityError {}

/// Apply `process.ioPriority` to `pid` (`0` = calling process).
#[cfg(target_os = "linux")]
pub fn set_io_priority(pid: i32, process: &Process) -> Result<(), IoPriorityError> {
    use libcrun_sys::{
        IOPRIO_CLASS_BE, IOPRIO_CLASS_IDLE, IOPRIO_CLASS_RT, IOPRIO_WHO_PROCESS, ioprio_prio_value,
        ioprio_set,
    };

    let Some(ref prio) = process.io_priority else {
        return Ok(());
    };
    let class_name = prio.class.as_deref().unwrap_or("");
    let class = match class_name {
        "IOPRIO_CLASS_RT" => IOPRIO_CLASS_RT,
        "IOPRIO_CLASS_BE" => IOPRIO_CLASS_BE,
        "IOPRIO_CLASS_IDLE" => IOPRIO_CLASS_IDLE,
        _ => {
            return Err(IoPriorityError::Message(format!(
                "invalid io priority `{class_name}`"
            )));
        }
    };
    let value = ioprio_prio_value(class, prio.priority.unwrap_or(0));
    ioprio_set(IOPRIO_WHO_PROCESS, pid, value).map_err(|e| {
        IoPriorityError::Message(format!(
            "failed to set io priority: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(target_os = "linux"))]
pub fn set_io_priority(_pid: i32, process: &Process) -> Result<(), IoPriorityError> {
    if process.io_priority.is_some() {
        return Err(IoPriorityError::Message("io priority not supported".into()));
    }
    Ok(())
}
