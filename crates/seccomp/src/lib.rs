//! Seccomp filter apply (OCI `linux.seccomp`).
//!
//! Filter generation is pure Rust (`bpf_emit`); the kernel load path uses
//! `libcrun-sys` (`seccomp(2)`), not libseccomp.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

#[cfg(feature = "native")]
mod bpf_emit;
#[cfg(feature = "native")]
mod bpf_insn;
mod notify;

use crun_oci_spec::LinuxSeccomp;

use libcrun_sys as _;

pub use notify::{
    NotifyContext, NotifyHandleResult, NotifyLoadConf, handle_notify, handle_notify_default,
    load_notify_plugins, parse_plugin_list, resolve_plugins_spec,
};

#[cfg(all(feature = "native", target_os = "linux"))]
pub use libcrun_sys::{
    NotifyDisposition, SeccompNotifyLoadConf, SeccompNotifyPlugin, SeccompNotifyPluginFactory,
    register_seccomp_notify_plugin,
};

#[cfg(feature = "native")]
use bpf_emit::{
    Arch, CmpOp, Condition, FilterAction, Rule, SyscallRef, compile_filter, syscall_name_known,
};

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
        let load_flags = resolve_load_flags(flags)?;
        let load_error = |e: libcrun_sys::rustix::io::Errno| {
            SeccompError::Message(format!(
                "seccomp (SECCOMP_SET_MODE_FILTER): {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        };
        if let Some((info, meta)) = listener {
            // C: a helper sharing the fd table sends the listener fd, so a
            // profile that blocks or notifies sendmsg cannot stop the handoff.
            let payload = listener_payload(info, meta);
            return libcrun_sys::seccomp_load_and_send_listener(
                bpf,
                load_flags,
                info.receiver_fd,
                &payload,
            )
            .map_err(|e| match e {
                libcrun_sys::ListenerHandoffError::Setup(what, errno) => {
                    SeccompError::Message(format!(
                        "{what}: {}",
                        crun_utils::errno_message(errno.raw_os_error())
                    ))
                }
                libcrun_sys::ListenerHandoffError::Load(errno) => load_error(errno),
                libcrun_sys::ListenerHandoffError::Send(fd) => {
                    SeccompError::Message(format!("send listener fd `{fd}` to receiver"))
                }
            });
        }
        match libcrun_sys::seccomp_set_mode_filter(bpf, load_flags) {
            Ok(_) => Ok(()),
            // C: if any flag is not supported, try again without flags.
            Err(e) if e == libcrun_sys::rustix::io::Errno::INVAL && load_flags != 0 => {
                libcrun_sys::seccomp_set_mode_filter(bpf, 0)
                    .map(|_| ())
                    .map_err(load_error)
            }
            Err(e) => Err(load_error(e)),
        }
    }
    #[cfg(not(feature = "native"))]
    {
        let _ = (bpf, flags, listener);
        Err(SeccompError::Message(
            "seccomp support not built (enable crun-seccomp feature `native`)".into(),
        ))
    }
}

/// C `get_seccomp_action`; `errno_ret` is `None` when the field is absent
/// (EPERM), and is only valid for ERRNO / TRACE (C `seccomp_action_supports_errno`).
#[cfg(feature = "native")]
fn parse_action(action: &str, errno_ret: Option<u32>) -> Result<FilterAction, SeccompError> {
    if errno_ret.is_some() && action != "SCMP_ACT_ERRNO" && action != "SCMP_ACT_TRACE" {
        return Err(SeccompError::Message(format!(
            "errno value specified for action `{action}`"
        )));
    }
    let Some(a) = action.strip_prefix("SCMP_ACT_") else {
        return Err(SeccompError::Message(format!(
            "seccomp get action `{action}`"
        )));
    };
    const EPERM: u32 = 1;
    let errno_u16 = u16::try_from(errno_ret.unwrap_or(EPERM)).unwrap_or(u16::MAX);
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

/// C `get_seccomp_operator` + `scmp_arg_cmp { datum_a = value, datum_b = valueTwo }`
/// (absent numbers are 0). libseccomp MASKED_EQ is `(arg & datum_a) == datum_b`.
#[cfg(feature = "native")]
fn parse_condition(arg: &crun_oci_spec::LinuxSeccompArg) -> Result<Condition, SeccompError> {
    let op = arg.op.as_deref().unwrap_or("SCMP_CMP_EQ");
    let Some(o) = op.strip_prefix("SCMP_CMP_") else {
        return Err(SeccompError::Message(format!(
            "seccomp get operator `{op}`"
        )));
    };
    let datum_a = arg.value.unwrap_or(0);
    let datum_b = arg.value_two.unwrap_or(0);
    let (op, value) = match o {
        "NE" => (CmpOp::Ne, datum_a),
        "LT" => (CmpOp::Lt, datum_a),
        "LE" => (CmpOp::Le, datum_a),
        "EQ" => (CmpOp::Eq, datum_a),
        "GE" => (CmpOp::Ge, datum_a),
        "GT" => (CmpOp::Gt, datum_a),
        "MASKED_EQ" => (CmpOp::MaskedEq(datum_a), datum_b),
        _ => {
            return Err(SeccompError::Message(format!(
                "seccomp get operator `{op}`"
            )));
        }
    };
    let arg_index = u8::try_from(arg.index.unwrap_or(0)).unwrap_or(u8::MAX);
    Ok(Condition {
        arg_index,
        op,
        value,
    })
}

#[cfg(feature = "native")]
fn resolve_load_flags(flags: Option<&[String]>) -> Result<u32, SeccompError> {
    use libcrun_sys::{
        SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC,
        SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
    };
    // C: the SPEC_ALLOW default only applies when `flags` is absent; an
    // empty array means no flags.
    let Some(flags) = flags else {
        return Ok(SECCOMP_FILTER_FLAG_SPEC_ALLOW);
    };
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

/// A syscall name known on any architecture (libseccomp resolves names
/// across all of them). A decimal number is taken as a native syscall
/// number when it is below the x32 bit.
#[cfg(feature = "native")]
fn resolve_syscall_name(name: &str) -> Option<SyscallRef> {
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
        return name
            .parse::<u32>()
            .ok()
            .filter(|n| *n < 0x4000_0000)
            .map(SyscallRef::Number);
    }
    syscall_name_known(name).then(|| SyscallRef::Name(name.to_string()))
}

#[cfg(feature = "native")]
fn build_rules(
    seccomp: &LinuxSeccomp,
    fail_unknown_syscall: bool,
) -> Result<(Vec<Rule>, FilterAction, Vec<Arch>), SeccompError> {
    let default_action_s = seccomp
        .default_action
        .as_deref()
        .ok_or_else(|| SeccompError::Message("seccomp misses the default action".into()))?;
    let default_action = parse_action(default_action_s, seccomp.default_errno_ret)?;

    let mut arches = Vec::new();
    if let Some(ref list) = seccomp.architectures {
        for arch in list {
            if arch.is_empty() {
                return Err(SeccompError::Message(
                    "seccomp architecture is not specified".into(),
                ));
            }
            let token = Arch::resolve(arch)?;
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
            let action = parse_action(action_s, entry.errno_ret)?;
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
                let Some(syscall) = resolve_syscall_name(name) else {
                    if fail_unknown_syscall {
                        return Err(SeccompError::Message(format!(
                            "invalid seccomp syscall `{name}`"
                        )));
                    }
                    eprintln!("crun: unknown seccomp syscall `{name}` ignored");
                    continue;
                };

                if args.is_empty() {
                    rules.push(Rule {
                        syscall,
                        conditions: vec![],
                        action,
                    });
                } else if multiple_args {
                    for arg in args {
                        rules.push(Rule {
                            syscall: syscall.clone(),
                            conditions: vec![parse_condition(arg)?],
                            action,
                        });
                    }
                } else {
                    let conditions = args
                        .iter()
                        .map(parse_condition)
                        .collect::<Result<Vec<_>, _>>()?;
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

    #[cfg(feature = "native")]
    #[test]
    fn empty_flags_mean_no_flags() {
        assert_eq!(
            resolve_load_flags(None).ok(),
            Some(libcrun_sys::SECCOMP_FILTER_FLAG_SPEC_ALLOW)
        );
        assert_eq!(resolve_load_flags(Some(&[])).ok(), Some(0));
    }

    #[cfg(feature = "native")]
    #[test]
    fn errno_ret_only_for_errno_and_trace() {
        assert!(parse_action("SCMP_ACT_ERRNO", Some(38)).is_ok());
        assert!(parse_action("SCMP_ACT_TRACE", Some(38)).is_ok());
        assert!(parse_action("SCMP_ACT_ALLOW", None).is_ok());
        let err = parse_action("SCMP_ACT_ALLOW", Some(1))
            .err()
            .map(|e| e.to_string());
        assert_eq!(
            err.as_deref(),
            Some("errno value specified for action `SCMP_ACT_ALLOW`")
        );
        assert!(parse_action("SCMP_ACT_KILL", Some(0)).is_err());
    }

    #[cfg(feature = "native")]
    #[test]
    fn masked_eq_takes_mask_from_value() {
        let arg = crun_oci_spec::LinuxSeccompArg {
            index: Some(1),
            value: Some(0xff00),
            value_two: Some(0x1200),
            op: Some("SCMP_CMP_MASKED_EQ".into()),
        };
        let cond = parse_condition(&arg).ok();
        assert!(matches!(
            cond,
            Some(Condition {
                arg_index: 1,
                op: CmpOp::MaskedEq(0xff00),
                value: 0x1200,
            })
        ));
    }

    #[cfg(feature = "native")]
    #[test]
    fn numeric_syscalls_stay_below_x32_bit() {
        assert!(matches!(
            resolve_syscall_name("165"),
            Some(SyscallRef::Number(165))
        ));
        assert!(resolve_syscall_name("1073741824").is_none());
        assert!(resolve_syscall_name("4294967461").is_none());
        assert!(matches!(
            resolve_syscall_name("mount"),
            Some(SyscallRef::Name(_))
        ));
        assert!(resolve_syscall_name("not_a_syscall").is_none());
    }
}
