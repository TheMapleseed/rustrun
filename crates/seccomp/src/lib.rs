//! Seccomp filter apply (OCI `linux.seccomp`).
//!
//! Filter generation is pure Rust (`bpf_emit`); the kernel load path uses
//! `libcrun-sys` (`seccomp(2)`), not libseccomp.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

// Compiled for unit tests even without `native`, where only tests use it.
#[cfg(any(feature = "native", test))]
#[cfg_attr(not(feature = "native"), allow(dead_code))]
mod bpf_emit;
mod bpf_insn;
mod notify;

use crun_oci_spec::LinuxSeccomp;

use libcrun_sys as _;

pub use notify::{
    NotifyContext, NotifyHandleResult, NotifyLoadConf, handle_notify, handle_notify_default,
    load_notify_plugins, parse_plugin_list, resolve_plugins_spec,
};

#[cfg(feature = "native")]
use bpf_emit::{CmpOp, Condition, FilterAction, Rule, compile_filter, resolve_audit_arch};

#[derive(Debug)]
pub enum SeccompError {
    Message(String),
}

impl std::fmt::Display for SeccompError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeccompError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SeccompError {}

/// Context for OCI seccomp `listenerPath` FD handoff (C `get_seccomp_receiver_fd_payload`).
#[derive(Debug, Clone, Copy)]
pub struct SeccompListenerInfo<'a> {
    pub container_id: &'a str,
    pub bundle: &'a str,
    pub pid: i32,
    /// OCI state status in the notify payload (`creating` on create, `running` on exec).
    pub status: &'a str,
    /// Optional OCI annotations embedded under `state` (C `gen_annotations`).
    pub annotations: Option<&'a std::collections::HashMap<String, Option<String>>>,
    pub receiver_fd: std::os::fd::RawFd,
}

/// Filter-engine version string for `io.github.seccomp.libseccomp.version`.
///
/// Historically this was the linked libseccomp version. The pure-Rust emitter
/// reports a stable crun marker so features JSON still exposes the key.
pub fn library_version() -> Option<String> {
    #[cfg(feature = "native")]
    {
        Some("0.0.0-crun-rust".into())
    }
    #[cfg(not(feature = "native"))]
    {
        None
    }
}

/// Apply OCI seccomp profile to the current process (no-op if `None`).
pub fn apply_seccomp(
    seccomp: Option<&LinuxSeccomp>,
    fail_unknown_syscall: bool,
    listener: Option<SeccompListenerInfo<'_>>,
) -> Result<(), SeccompError> {
    let Some(seccomp) = seccomp else {
        return Ok(());
    };
    apply_seccomp_inner(seccomp, fail_unknown_syscall, listener)
}

/// Build the classic BPF program for an OCI seccomp profile.
pub fn export_seccomp_bpf(
    seccomp: &LinuxSeccomp,
    fail_unknown_syscall: bool,
) -> Result<Vec<u8>, SeccompError> {
    #[cfg(feature = "native")]
    {
        let _ = resolve_load_flags(seccomp.flags.as_deref())?;
        let (rules, default, arches) = build_rules(seccomp, fail_unknown_syscall)?;
        compile_filter(&rules, default, &arches)
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = (seccomp, fail_unknown_syscall);
        Err(SeccompError::Message(
            "seccomp support not built (enable crun-seccomp feature `native`)".into(),
        ))
    }
}

/// Load a previously exported BPF filter (create/exec `seccomp.bpf`).
pub fn load_seccomp_bpf(
    bpf: &[u8],
    flags: Option<&[String]>,
    listener: Option<(SeccompListenerInfo<'_>, &str)>,
) -> Result<(), SeccompError> {
    #[cfg(feature = "native")]
    {
        use std::os::fd::AsRawFd;
        let mut load_flags = resolve_load_flags(flags)?;
        if listener.is_some() {
            load_flags |= libcrun_sys::SECCOMP_FILTER_FLAG_NEW_LISTENER;
        }
        let notify = libcrun_sys::seccomp_set_mode_filter(bpf, load_flags).map_err(|e| {
            SeccompError::Message(format!(
                "seccomp (SECCOMP_SET_MODE_FILTER): {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        })?;
        if let Some((info, meta)) = listener {
            let notify_fd = notify.ok_or_else(|| {
                SeccompError::Message("seccomp NEW_LISTENER did not return a fd".into())
            })?;
            let payload = listener_payload(info, meta);
            send_listener_fd(info.receiver_fd, notify_fd.as_raw_fd(), &payload)?;
        }
        Ok(())
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = (bpf, flags, listener);
        Err(SeccompError::Message(
            "seccomp support not built (enable crun-seccomp feature `native`)".into(),
        ))
    }
}

#[cfg(feature = "native")]
fn parse_action(action: &str, errno_ret: u32) -> Result<FilterAction, SeccompError> {
    let Some(a) = action.strip_prefix("SCMP_ACT_") else {
        return Err(SeccompError::Message(format!(
            "seccomp get action `{action}`"
        )));
    };
    let errno_u16 = u16::try_from(errno_ret).unwrap_or(u16::MAX);
    match a {
        "ALLOW" => Ok(FilterAction::Allow),
        "KILL" | "KILL_THREAD" => Ok(FilterAction::KillThread),
        "KILL_PROCESS" => Ok(FilterAction::KillProcess),
        "TRAP" => Ok(FilterAction::Trap),
        "LOG" => Ok(FilterAction::Log),
        "NOTIFY" => Ok(FilterAction::Notify),
        "ERRNO" => Ok(FilterAction::Errno(errno_u16)),
        "TRACE" => Ok(FilterAction::Trace(errno_u16)),
        _ => Err(SeccompError::Message(format!(
            "seccomp get action `{action}`"
        ))),
    }
}

#[cfg(feature = "native")]
fn parse_compare_op(op: &str, value_two: Option<u64>) -> Result<CmpOp, SeccompError> {
    let Some(o) = op.strip_prefix("SCMP_CMP_") else {
        return Err(SeccompError::Message(format!(
            "seccomp get operator `{op}`"
        )));
    };
    match o {
        "NE" => Ok(CmpOp::Ne),
        "LT" => Ok(CmpOp::Lt),
        "LE" => Ok(CmpOp::Le),
        "EQ" => Ok(CmpOp::Eq),
        "GE" => Ok(CmpOp::Ge),
        "GT" => Ok(CmpOp::Gt),
        "MASKED_EQ" => Ok(CmpOp::MaskedEq(value_two.unwrap_or(u64::MAX))),
        _ => Err(SeccompError::Message(format!(
            "seccomp get operator `{op}`"
        ))),
    }
}

#[cfg(feature = "native")]
fn resolve_load_flags(flags: Option<&[String]>) -> Result<u32, SeccompError> {
    use libcrun_sys::{
        SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC,
        SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
    };
    let Some(flags) = flags else {
        return Ok(SECCOMP_FILTER_FLAG_SPEC_ALLOW);
    };
    if flags.is_empty() {
        return Ok(SECCOMP_FILTER_FLAG_SPEC_ALLOW);
    }
    let mut out = 0_u32;
    for flag in flags {
        if flag.is_empty() {
            return Err(SeccompError::Message(
                "seccomp flag is not specified".into(),
            ));
        }
        match flag.as_str() {
            "SECCOMP_FILTER_FLAG_TSYNC" => out |= SECCOMP_FILTER_FLAG_TSYNC,
            "SECCOMP_FILTER_FLAG_SPEC_ALLOW" => out |= SECCOMP_FILTER_FLAG_SPEC_ALLOW,
            "SECCOMP_FILTER_FLAG_LOG" => out |= SECCOMP_FILTER_FLAG_LOG,
            "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV" => {
                out |= SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
            }
            other => {
                return Err(SeccompError::Message(format!(
                    "unknown seccomp option `{other}`"
                )));
            }
        }
    }
    Ok(out)
}

#[cfg(feature = "native")]
fn resolve_syscall_name(name: &str) -> Result<i64, ()> {
    if let Ok(n) = name.parse::<i64>() {
        return Ok(n);
    }
    use std::str::FromStr;
    use syscalls::Sysno;
    Sysno::from_str(name).map(|s| s.id() as i64).map_err(|_| ())
}

#[cfg(feature = "native")]
fn build_rules(
    seccomp: &LinuxSeccomp,
    fail_unknown_syscall: bool,
) -> Result<(Vec<Rule>, FilterAction, Vec<u32>), SeccompError> {
    let default_errno = seccomp.default_errno_ret.unwrap_or(1);
    let default_action_s = seccomp
        .default_action
        .as_deref()
        .ok_or_else(|| SeccompError::Message("seccomp misses the default action".into()))?;
    let default_action = parse_action(default_action_s, default_errno)?;

    let mut arches = Vec::new();
    if let Some(ref list) = seccomp.architectures {
        for arch in list {
            if arch.is_empty() {
                return Err(SeccompError::Message(
                    "seccomp architecture is not specified".into(),
                ));
            }
            let token = resolve_audit_arch(arch)?;
            if !arches.contains(&token) {
                arches.push(token);
            }
        }
    }

    let mut rules = Vec::new();
    if let Some(ref syscalls) = seccomp.syscalls {
        for entry in syscalls {
            let action_s = entry
                .action
                .as_deref()
                .ok_or_else(|| SeccompError::Message("seccomp syscall action missing".into()))?;
            let errno_ret = entry.errno_ret.unwrap_or(1);
            let action = parse_action(action_s, errno_ret)?;
            if action == default_action {
                continue;
            }
            let names = entry.names.as_deref().unwrap_or(&[]);
            let args = entry.args.as_deref().unwrap_or(&[]);

            let mut counts = [0_u32; 6];
            let mut multiple_args = false;
            for arg in args {
                let index = arg.index.unwrap_or(0);
                if index >= 6 {
                    return Err(SeccompError::Message(format!(
                        "invalid seccomp index `{index}`"
                    )));
                }
                counts[index as usize] += 1;
                if counts[index as usize] > 1 {
                    multiple_args = true;
                }
            }

            for name in names {
                let syscall = match resolve_syscall_name(name) {
                    Ok(s) => s,
                    Err(()) if fail_unknown_syscall => {
                        return Err(SeccompError::Message(format!(
                            "invalid seccomp syscall `{name}`"
                        )));
                    }
                    Err(()) => {
                        eprintln!("crun: unknown seccomp syscall `{name}` ignored");
                        continue;
                    }
                };

                if args.is_empty() {
                    rules.push(Rule {
                        syscall,
                        conditions: vec![],
                        action,
                    });
                } else if multiple_args {
                    for arg in args {
                        let index = arg.index.unwrap_or(0) as u8;
                        let op_s = arg.op.as_deref().unwrap_or("SCMP_CMP_EQ");
                        let op = parse_compare_op(op_s, arg.value_two)?;
                        rules.push(Rule {
                            syscall,
                            conditions: vec![Condition {
                                arg_index: index,
                                op,
                                value: arg.value.unwrap_or(0),
                            }],
                            action,
                        });
                    }
                } else {
                    let mut conditions = Vec::with_capacity(args.len());
                    for arg in args {
                        let index = arg.index.unwrap_or(0) as u8;
                        let op_s = arg.op.as_deref().unwrap_or("SCMP_CMP_EQ");
                        let op = parse_compare_op(op_s, arg.value_two)?;
                        conditions.push(Condition {
                            arg_index: index,
                            op,
                            value: arg.value.unwrap_or(0),
                        });
                    }
                    rules.push(Rule {
                        syscall,
                        conditions,
                        action,
                    });
                }
            }
        }
    }

    Ok((rules, default_action, arches))
}

#[cfg(feature = "native")]
fn apply_seccomp_inner(
    seccomp: &LinuxSeccomp,
    fail_unknown_syscall: bool,
    listener: Option<SeccompListenerInfo<'_>>,
) -> Result<(), SeccompError> {
    let bpf = export_seccomp_bpf(seccomp, fail_unknown_syscall)?;
    let listener_path = seccomp.listener_path.as_deref().filter(|p| !p.is_empty());
    let listener = if listener_path.is_some() {
        let info = listener.ok_or_else(|| {
            SeccompError::Message(
                "seccomp listenerPath set but no listener context provided".into(),
            )
        })?;
        let meta = seccomp.listener_metadata.as_deref().unwrap_or("");
        Some((info, meta))
    } else {
        None
    };
    load_seccomp_bpf(&bpf, seccomp.flags.as_deref(), listener)
}

#[cfg(feature = "native")]
fn listener_payload(info: SeccompListenerInfo<'_>, metadata: &str) -> Vec<u8> {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str("\"ociVersion\": \"0.2.0\",\n");
    s.push_str("\"fds\": [\n");
    s.push_str("\"seccompFd\"\n");
    s.push_str("],\n");
    s.push_str(&format!("\"pid\": {},\n", info.pid));
    if !metadata.is_empty() {
        s.push_str(&format!("\"metadata\": {},\n", json_string(metadata)));
    }
    s.push_str("\"state\": {\n");
    s.push_str("\"ociVersion\": \"0.2.0\",\n");
    s.push_str(&format!("\"id\": {},\n", json_string(info.container_id)));
    s.push_str(&format!("\"status\": {},\n", json_string(info.status)));
    s.push_str(&format!("\"pid\": {},\n", info.pid));
    s.push_str(&format!("\"bundle\": {}", json_string(info.bundle)));
    if let Some(anns) = info.annotations.filter(|a| !a.is_empty()) {
        s.push_str(",\n\"annotations\": {\n");
        let mut first = true;
        let mut keys: Vec<_> = anns.keys().collect();
        keys.sort();
        for key in keys {
            let Some(val) = anns.get(key).and_then(|v| v.as_ref()) else {
                continue;
            };
            if !first {
                s.push_str(",\n");
            }
            first = false;
            s.push_str(&format!("{}: {}", json_string(key), json_string(val)));
        }
        s.push_str("\n}");
    }
    s.push_str("\n}\n");
    s.push('}');
    s.into_bytes()
}

#[cfg(feature = "native")]
fn json_string(s: &str) -> String {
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

#[cfg(feature = "native")]
fn send_listener_fd(
    receiver_fd: std::os::fd::RawFd,
    notify_fd: std::os::fd::RawFd,
    payload: &[u8],
) -> Result<(), SeccompError> {
    libcrun_sys::send_fd_raw(receiver_fd, notify_fd, payload).map_err(|e| {
        SeccompError::Message(format!(
            "sendmsg: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(feature = "native"))]
fn apply_seccomp_inner(
    _seccomp: &LinuxSeccomp,
    _fail_unknown_syscall: bool,
    _listener: Option<SeccompListenerInfo<'_>>,
) -> Result<(), SeccompError> {
    Err(SeccompError::Message(
        "seccomp support not built (enable crun-seccomp feature `native`)".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_is_ok() {
        assert!(apply_seccomp(None, false, None).is_ok());
    }
}
