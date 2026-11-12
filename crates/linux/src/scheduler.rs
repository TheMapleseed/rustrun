//! Process scheduler / CPU affinity (C `scheduler.c` subset).

use crun_oci_spec::Process;
#[cfg(target_os = "linux")]
use crun_oci_spec::Scheduler;

#[derive(Debug)]
pub enum SchedulerError {
    Message(String),
}

impl std::fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchedulerError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SchedulerError {}

/// Parse a cpuset string (`0-3,8`) into a bitmask (C `cpuset_string_to_bitmask`).
pub fn cpuset_string_to_bitmask(s: &str) -> Result<Vec<u8>, SchedulerError> {
    let mut mask: Vec<u8> = Vec::new();
    let mut p = s.trim();
    if p.is_empty() {
        return Ok(mask);
    }
    while !p.is_empty() {
        let (start, rest) = parse_nonneg(p)?;
        p = rest;
        let end = if let Some(r) = p.strip_prefix('-') {
            let (e, rest2) = parse_nonneg(r)?;
            if e < start {
                return Err(SchedulerError::Message(format!("cannot parse input `{s}`")));
            }
            p = rest2;
            e
        } else {
            start
        };
        if end > (1 << 20) {
            return Err(SchedulerError::Message(format!("cannot parse input `{s}`")));
        }
        let need = (end / 8) + 1;
        if mask.len() < need {
            mask.resize(need, 0);
        }
        for i in start..=end {
            mask[i / 8] |= 1 << (i % 8);
        }
        if let Some(r) = p.strip_prefix(',') {
            p = r;
        } else if !p.is_empty() {
            return Err(SchedulerError::Message(format!("cannot parse input `{s}`")));
        }
    }
    Ok(mask)
}

fn parse_nonneg(s: &str) -> Result<(usize, &str), SchedulerError> {
    let mut i = 0;
    while i < s.len() && s.as_bytes()[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return Err(SchedulerError::Message(format!("cannot parse input `{s}`")));
    }
    let n: usize = s[..i]
        .parse()
        .map_err(|_| SchedulerError::Message(format!("cannot parse input `{s}`")))?;
    Ok((n, &s[i..]))
}

/// Set affinity from a cpuset string for `pid` (`None` = calling thread).
#[cfg(target_os = "linux")]
pub fn set_cpu_affinity_from_string(
    pid: Option<libcrun_sys::rustix::process::Pid>,
    s: Option<&str>,
) -> Result<(), SchedulerError> {
    let Some(s) = s.filter(|t| !t.is_empty()) else {
        return Ok(());
    };
    let mask = cpuset_string_to_bitmask(s)?;
    libcrun_sys::set_cpu_affinity_bytes(pid, &mask).map_err(|e| {
        SchedulerError::Message(format!(
            "sched_setaffinity: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(target_os = "linux"))]
pub fn set_cpu_affinity_from_string(
    _pid: Option<()>,
    _s: Option<&str>,
) -> Result<(), SchedulerError> {
    Err(SchedulerError::Message(
        "cpu affinity requires Linux".into(),
    ))
}

/// Reset affinity to allow all CPUs (C `libcrun_reset_cpu_affinity_mask`).
#[cfg(target_os = "linux")]
pub fn reset_cpu_affinity(
    pid: Option<libcrun_sys::rustix::process::Pid>,
) -> Result<(), SchedulerError> {
    libcrun_sys::reset_cpu_affinity_mask(pid).map_err(|e| {
        SchedulerError::Message(format!(
            "sched_setaffinity: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(target_os = "linux"))]
pub fn reset_cpu_affinity(_pid: Option<()>) -> Result<(), SchedulerError> {
    Err(SchedulerError::Message(
        "cpu affinity requires Linux".into(),
    ))
}

#[cfg(target_os = "linux")]
fn has_exec_cpu_affinity(process: &Process) -> bool {
    process.exec_cpu_affinity.as_ref().is_some_and(|a| {
        a.initial.as_ref().is_some_and(|s| !s.is_empty())
            || a.final_.as_ref().is_some_and(|s| !s.is_empty())
    })
}

/// Apply `process.execCpuAffinity.initial`, or reset when unset (C create path).
#[cfg(target_os = "linux")]
pub fn apply_exec_cpu_affinity_initial(process: &Process) -> Result<(), SchedulerError> {
    if let Some(ref aff) = process.exec_cpu_affinity {
        set_cpu_affinity_from_string(None, aff.initial.as_deref())?;
    }
    if !has_exec_cpu_affinity(process) {
        reset_cpu_affinity(None)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_exec_cpu_affinity_initial(_process: &Process) -> Result<(), SchedulerError> {
    Ok(())
}

/// Apply `process.execCpuAffinity.final` just before exec.
#[cfg(target_os = "linux")]
pub fn apply_exec_cpu_affinity_final(process: &Process) -> Result<(), SchedulerError> {
    if let Some(ref aff) = process.exec_cpu_affinity {
        set_cpu_affinity_from_string(None, aff.final_.as_deref())?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_exec_cpu_affinity_final(_process: &Process) -> Result<(), SchedulerError> {
    Ok(())
}

/// Apply `process.scheduler` via `sched_setattr` (C `libcrun_set_scheduler`).
#[cfg(target_os = "linux")]
pub fn set_scheduler(pid: i32, process: &Process) -> Result<(), SchedulerError> {
    use libcrun_sys::{
        SCHED_BATCH, SCHED_DEADLINE, SCHED_FIFO, SCHED_FLAG_DL_OVERRUN, SCHED_FLAG_KEEP_PARAMS,
        SCHED_FLAG_KEEP_POLICY, SCHED_FLAG_RECLAIM, SCHED_FLAG_RESET_ON_FORK,
        SCHED_FLAG_UTIL_CLAMP_MAX, SCHED_FLAG_UTIL_CLAMP_MIN, SCHED_IDLE, SCHED_OTHER, SCHED_RR,
        SchedAttr, sched_setattr,
    };

    let Some(ref sched) = process.scheduler else {
        return Ok(());
    };
    let policy_name = sched
        .policy
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| SchedulerError::Message("scheduler policy not defined".into()))?;
    let policy = match policy_name {
        "SCHED_OTHER" => SCHED_OTHER,
        "SCHED_BATCH" => SCHED_BATCH,
        "SCHED_IDLE" => SCHED_IDLE,
        "SCHED_FIFO" => SCHED_FIFO,
        "SCHED_RR" => SCHED_RR,
        "SCHED_DEADLINE" => SCHED_DEADLINE,
        _ => {
            return Err(SchedulerError::Message(format!(
                "invalid scheduler `{policy_name}`"
            )));
        }
    };

    let mut attr = SchedAttr {
        size: std::mem::size_of::<SchedAttr>() as u32,
        sched_policy: policy,
        ..SchedAttr::default()
    };
    if let Some(nice) = sched.nice {
        attr.sched_nice = nice;
    }
    if let Some(priority) = sched.priority {
        attr.sched_priority = priority;
    }
    if let Some(runtime) = sched.runtime {
        attr.sched_runtime = runtime;
    }
    if let Some(deadline) = sched.deadline {
        attr.sched_deadline = deadline;
    }
    if let Some(period) = sched.period {
        attr.sched_period = period;
    }
    if let Some(ref flags) = sched.flags {
        for key in flags {
            attr.sched_flags |= match key.as_str() {
                "SCHED_FLAG_RESET_ON_FORK" => SCHED_FLAG_RESET_ON_FORK,
                "SCHED_FLAG_RECLAIM" => SCHED_FLAG_RECLAIM,
                "SCHED_FLAG_DL_OVERRUN" => SCHED_FLAG_DL_OVERRUN,
                "SCHED_FLAG_KEEP_POLICY" => SCHED_FLAG_KEEP_POLICY,
                "SCHED_FLAG_KEEP_PARAMS" => SCHED_FLAG_KEEP_PARAMS,
                "SCHED_FLAG_UTIL_CLAMP_MIN" => SCHED_FLAG_UTIL_CLAMP_MIN,
                "SCHED_FLAG_UTIL_CLAMP_MAX" => SCHED_FLAG_UTIL_CLAMP_MAX,
                _ => {
                    return Err(SchedulerError::Message(format!(
                        "invalid scheduler option `{key}`"
                    )));
                }
            };
        }
    }

    match sched_setattr(pid, &attr, 0) {
        Ok(()) => Ok(()),
        Err(e) => Err(diagnose_scheduler_failure(sched, &attr, e)),
    }
}

#[cfg(target_os = "linux")]
fn diagnose_scheduler_failure(
    sched: &Scheduler,
    attr: &libcrun_sys::SchedAttr,
    err: libcrun_sys::rustix::io::Errno,
) -> SchedulerError {
    use libcrun_sys::SCHED_DEADLINE;

    if attr.sched_policy == SCHED_DEADLINE && err == libcrun_sys::rustix::io::Errno::INVAL {
        if sched.runtime.is_none() {
            return SchedulerError::Message(
                "sched_setattr: `SCHED_DEADLINE` requires `runtime`".into(),
            );
        }
        if sched.deadline.is_none() {
            return SchedulerError::Message(
                "sched_setattr: `SCHED_DEADLINE` requires `deadline`".into(),
            );
        }
        if attr.sched_runtime == 0 {
            return SchedulerError::Message(
                "sched_setattr: `SCHED_DEADLINE` runtime must be greater than 0".into(),
            );
        }
        if attr.sched_deadline == 0 {
            return SchedulerError::Message(
                "sched_setattr: `SCHED_DEADLINE` deadline must be greater than 0".into(),
            );
        }
        if attr.sched_runtime > attr.sched_deadline {
            return SchedulerError::Message(format!(
                "sched_setattr: `SCHED_DEADLINE` runtime ({}) must be <= deadline ({})",
                attr.sched_runtime, attr.sched_deadline
            ));
        }
        if attr.sched_period != 0 && attr.sched_deadline > attr.sched_period {
            return SchedulerError::Message(format!(
                "sched_setattr: `SCHED_DEADLINE` deadline ({}) must be <= period ({})",
                attr.sched_deadline, attr.sched_period
            ));
        }
        // sched(7): under the current implementation, all parameter values
        // must be at least 1024 and less than 2^63.
        const MIN: u64 = 1024;
        const MAX: u64 = (1u64 << 63) - 1;
        if attr.sched_runtime < MIN || attr.sched_runtime > MAX {
            return SchedulerError::Message(format!(
                "sched_setattr: `SCHED_DEADLINE` runtime ({}) must be between {MIN} and {MAX}",
                attr.sched_runtime
            ));
        }
        if attr.sched_deadline < MIN || attr.sched_deadline > MAX {
            return SchedulerError::Message(format!(
                "sched_setattr: `SCHED_DEADLINE` deadline ({}) must be between {MIN} and {MAX}",
                attr.sched_deadline
            ));
        }
        if attr.sched_period != 0 && (attr.sched_period < MIN || attr.sched_period > MAX) {
            return SchedulerError::Message(format!(
                "sched_setattr: `SCHED_DEADLINE` period ({}) must be between {MIN} and {MAX}",
                attr.sched_period
            ));
        }
        return SchedulerError::Message(format!(
            "sched_setattr: invalid `SCHED_DEADLINE` parameters (runtime={}, deadline={}, period={})",
            attr.sched_runtime, attr.sched_deadline, attr.sched_period
        ));
    }
    SchedulerError::Message(format!(
        "sched_setattr: {}",
        crun_utils::errno_message(err.raw_os_error())
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn set_scheduler(_pid: i32, process: &Process) -> Result<(), SchedulerError> {
    if process.scheduler.is_some() {
        return Err(SchedulerError::Message("scheduler requires Linux".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges() {
        // Mirrors `tests/tests_libcrun_utils.c` `test_cpuset_string_to_bitmask`.
        assert_eq!(cpuset_string_to_bitmask("0").unwrap(), vec![0x01]);
        assert_eq!(cpuset_string_to_bitmask("0-1").unwrap(), vec![0x03]);
        assert_eq!(cpuset_string_to_bitmask("0,2").unwrap(), vec![0x05]);
        assert_eq!(cpuset_string_to_bitmask("0-2").unwrap(), vec![0x07]);
        assert_eq!(cpuset_string_to_bitmask("0,8").unwrap(), vec![0x01, 0x01]);
        assert_eq!(cpuset_string_to_bitmask("0-2,4-6").unwrap(), vec![0x77]);
        let m = cpuset_string_to_bitmask("0-3,8").unwrap();
        assert_eq!(m[0] & 0x0f, 0x0f);
        assert_eq!(m[1] & 0x01, 0x01);
    }

    #[test]
    fn rejects_bad() {
        assert!(cpuset_string_to_bitmask("a").is_err());
        assert!(cpuset_string_to_bitmask("3-1").is_err());
        assert!(cpuset_string_to_bitmask("-1").is_err());
        assert!(cpuset_string_to_bitmask("0-").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn set_affinity_0_1_live() {
        // `sched_setaffinity(0, …)` is per-thread; cargo test runs on a
        // worker thread, so read that tid's status rather than `/proc/self`.
        set_cpu_affinity_from_string(None, Some("0-1")).unwrap();
        let tid = libcrun_sys::rustix::thread::gettid().as_raw_nonzero().get();
        let s = std::fs::read_to_string(format!("/proc/self/task/{tid}/status")).unwrap();
        let line = s
            .lines()
            .find(|l| l.starts_with("Cpus_allowed_list"))
            .unwrap();
        assert!(
            line.contains("0-1") || line.ends_with("\t0"),
            "unexpected affinity line: {line}"
        );
    }

    #[test]
    fn parse_exec_cpu_affinity_json() {
        let j = r#"{"args":["/init"],"cwd":"/","execCPUAffinity":{"initial":"0-1","final":"0-2"}}"#;
        let p: crun_oci_spec::Process = serde_json::from_str(j).unwrap();
        let a = p.exec_cpu_affinity.as_ref().expect("affinity");
        assert_eq!(a.initial.as_deref(), Some("0-1"));
        assert_eq!(a.final_.as_deref(), Some("0-2"));
    }
}
