//! OCI `process.rlimits`.

use crun_oci_spec::Rlimit;

#[derive(Debug)]
pub enum RlimitError {
    Message(String),
}

impl std::fmt::Display for RlimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RlimitError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for RlimitError {}

#[cfg(target_os = "linux")]
fn parse_resource(name: &str) -> Result<libcrun_sys::rustix::process::Resource, RlimitError> {
    use libcrun_sys::rustix::process::Resource;
    let n = name.strip_prefix("RLIMIT_").unwrap_or(name);
    let res = match n.to_ascii_uppercase().as_str() {
        "AS" => Resource::As,
        "CORE" => Resource::Core,
        "CPU" => Resource::Cpu,
        "DATA" => Resource::Data,
        "FSIZE" => Resource::Fsize,
        "LOCKS" => Resource::Locks,
        "MEMLOCK" => Resource::Memlock,
        "MSGQUEUE" => Resource::Msgqueue,
        "NICE" => Resource::Nice,
        "NOFILE" => Resource::Nofile,
        "NPROC" => Resource::Nproc,
        "RSS" => Resource::Rss,
        "RTPRIO" => Resource::Rtprio,
        "RTTIME" => Resource::Rttime,
        "SIGPENDING" => Resource::Sigpending,
        "STACK" => Resource::Stack,
        other => {
            return Err(RlimitError::Message(format!("invalid rlimit `{other}`")));
        }
    };
    Ok(res)
}

/// Apply OCI rlimits (duplicate types rejected).
#[cfg(target_os = "linux")]
pub fn set_rlimits(rlimits: &[Rlimit]) -> Result<(), RlimitError> {
    use libcrun_sys::rustix::process::{Rlimit as RxRlimit, setrlimit};

    for (i, a) in rlimits.iter().enumerate() {
        let Some(ref ta) = a.r#type else {
            return Err(RlimitError::Message("rlimit type missing".into()));
        };
        for b in rlimits.iter().skip(i + 1) {
            if b.r#type.as_deref() == Some(ta.as_str()) {
                return Err(RlimitError::Message(format!("duplicate rlimit `{ta}`")));
            }
        }
    }

    for r in rlimits {
        let ty = r
            .r#type
            .as_deref()
            .ok_or_else(|| RlimitError::Message("rlimit type missing".into()))?;
        let resource = parse_resource(ty)?;
        let lim = RxRlimit {
            current: r.soft,
            maximum: r.hard,
        };
        setrlimit(resource, lim).map_err(|e| {
            RlimitError::Message(format!(
                "setrlimit `{ty}`: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_rlimits(_rlimits: &[Rlimit]) -> Result<(), RlimitError> {
    Err(RlimitError::Message("rlimits require Linux".into()))
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn parse_known() {
        assert!(super::parse_resource("RLIMIT_NOFILE").is_ok());
        assert!(super::parse_resource("NOFILE").is_ok());
        assert!(super::parse_resource("NOPE").is_err());
    }
}
