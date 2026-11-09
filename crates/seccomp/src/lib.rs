//! Seccomp filter apply (OCI `linux.seccomp`).
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use crun_oci_spec::LinuxSeccomp;

use libcrun_sys as _;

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

/// Apply OCI seccomp profile to the current process (no-op if `None`).
///
/// When `fail_unknown_syscall` is true (`run.oci.seccomp_fail_unknown_syscall`),
/// unknown syscall names are hard errors instead of warnings.
pub fn apply_seccomp(
    seccomp: Option<&LinuxSeccomp>,
    fail_unknown_syscall: bool,
) -> Result<(), SeccompError> {
    let Some(seccomp) = seccomp else {
        return Ok(());
    };
    apply_seccomp_inner(seccomp, fail_unknown_syscall)
}

#[cfg(feature = "native")]
fn parse_action(action: &str, errno_ret: u32) -> Result<libseccomp::ScmpAction, SeccompError> {
    use libseccomp::ScmpAction;
    let a = action.strip_prefix("SCMP_ACT_").unwrap_or(action);
    match a.to_ascii_uppercase().as_str() {
        "ALLOW" => Ok(ScmpAction::Allow),
        "KILL" | "KILL_THREAD" => Ok(ScmpAction::KillThread),
        "KILL_PROCESS" => Ok(ScmpAction::KillProcess),
        "TRAP" => Ok(ScmpAction::Trap),
        "LOG" => Ok(ScmpAction::Log),
        "NOTIFY" => Ok(ScmpAction::Notify),
        "ERRNO" => Ok(ScmpAction::Errno(errno_ret as i32)),
        "TRACE" => Ok(ScmpAction::Trace(errno_ret as u16)),
        other => Err(SeccompError::Message(format!(
            "unknown seccomp action `{other}`"
        ))),
    }
}

#[cfg(feature = "native")]
fn parse_arch(arch: &str) -> Result<libseccomp::ScmpArch, SeccompError> {
    use libseccomp::ScmpArch;
    let a = arch.strip_prefix("SCMP_ARCH_").unwrap_or(arch);
    match a.to_ascii_lowercase().as_str() {
        "native" => Ok(ScmpArch::Native),
        "x86" => Ok(ScmpArch::X86),
        "x86_64" => Ok(ScmpArch::X8664),
        "x32" => Ok(ScmpArch::X32),
        "arm" => Ok(ScmpArch::Arm),
        "aarch64" => Ok(ScmpArch::Aarch64),
        "mips" => Ok(ScmpArch::Mips),
        "mips64" => Ok(ScmpArch::Mips64),
        "mips64n32" => Ok(ScmpArch::Mips64N32),
        "mipsel" => Ok(ScmpArch::Mipsel),
        "mipsel64" => Ok(ScmpArch::Mipsel64),
        "mipsel64n32" => Ok(ScmpArch::Mipsel64N32),
        "ppc" => Ok(ScmpArch::Ppc),
        "ppc64" => Ok(ScmpArch::Ppc64),
        "ppc64le" => Ok(ScmpArch::Ppc64Le),
        "s390" => Ok(ScmpArch::S390),
        "s390x" => Ok(ScmpArch::S390X),
        "riscv64" => Ok(ScmpArch::Riscv64),
        other => Err(SeccompError::Message(format!(
            "seccomp unknown architecture `{other}`"
        ))),
    }
}

#[cfg(feature = "native")]
fn parse_compare_op(op: &str) -> Result<libseccomp::ScmpCompareOp, SeccompError> {
    use libseccomp::ScmpCompareOp;
    let o = op.strip_prefix("SCMP_CMP_").unwrap_or(op);
    match o.to_ascii_uppercase().as_str() {
        "NE" => Ok(ScmpCompareOp::NotEqual),
        "LT" => Ok(ScmpCompareOp::Less),
        "LE" => Ok(ScmpCompareOp::LessOrEqual),
        "EQ" => Ok(ScmpCompareOp::Equal),
        "GE" => Ok(ScmpCompareOp::GreaterEqual),
        "GT" => Ok(ScmpCompareOp::Greater),
        "MASKED_EQ" => Ok(ScmpCompareOp::MaskedEqual(u64::MAX)),
        other => Err(SeccompError::Message(format!(
            "unknown seccomp compare op `{other}`"
        ))),
    }
}

#[cfg(feature = "native")]
fn apply_seccomp_inner(
    seccomp: &LinuxSeccomp,
    fail_unknown_syscall: bool,
) -> Result<(), SeccompError> {
    use libseccomp::{ScmpFilterContext, ScmpSyscall};

    let default_errno = seccomp.default_errno_ret.unwrap_or(1);
    let default_action_s = seccomp
        .default_action
        .as_deref()
        .ok_or_else(|| SeccompError::Message("seccomp defaultAction missing".into()))?;
    let default_action = parse_action(default_action_s, default_errno)?;

    let mut ctx = ScmpFilterContext::new(default_action)
        .map_err(|e| SeccompError::Message(format!("seccomp_init: {e}")))?;

    if let Some(ref arches) = seccomp.architectures {
        for arch in arches {
            let a = parse_arch(arch)?;
            match ctx.add_arch(a) {
                Ok(()) => {}
                Err(e) if e.to_string().contains("Exist") => {}
                Err(e) => {
                    return Err(SeccompError::Message(format!(
                        "seccomp adding architecture: {e}"
                    )));
                }
            }
        }
    }

    if let Some(ref flags) = seccomp.flags {
        for flag in flags {
            let f = flag.strip_prefix("SECCOMP_FILTER_FLAG_").unwrap_or(flag);
            match f.to_ascii_uppercase().as_str() {
                "LOG" => {
                    let _ = ctx.set_ctl_log(true);
                }
                "SPEC_ALLOW" => {
                    let _ = ctx.set_ctl_ssb(true);
                }
                _ => {}
            }
        }
    }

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
            for name in names {
                let syscall = match ScmpSyscall::from_name(name) {
                    Ok(s) => s,
                    Err(_) if fail_unknown_syscall => {
                        return Err(SeccompError::Message(format!(
                            "unknown seccomp syscall `{name}`"
                        )));
                    }
                    Err(_) => {
                        eprintln!("crun-rs: unknown seccomp syscall `{name}` ignored");
                        continue;
                    }
                };
                if let Some(ref args) = entry.args {
                    if args.is_empty() {
                        ctx.add_rule(action, syscall).map_err(|e| {
                            SeccompError::Message(format!("seccomp_rule_add `{name}`: {e}"))
                        })?;
                    } else {
                        // AND all args when indices are unique (simplified; OR path TBD).
                        let mut rule_args = Vec::new();
                        for arg in args {
                            let index = arg.index.unwrap_or(0);
                            if index >= 6 {
                                return Err(SeccompError::Message(format!(
                                    "invalid seccomp index `{index}`"
                                )));
                            }
                            let op_s = arg.op.as_deref().unwrap_or("SCMP_CMP_EQ");
                            let mut op = parse_compare_op(op_s)?;
                            if matches!(op, libseccomp::ScmpCompareOp::MaskedEqual(_)) {
                                // OCI: `value` is datum, `valueTwo` is mask.
                                op = libseccomp::ScmpCompareOp::MaskedEqual(
                                    arg.value_two.unwrap_or(0),
                                );
                            }
                            rule_args.push(libseccomp::ScmpArgCompare::new(
                                index,
                                op,
                                arg.value.unwrap_or(0),
                            ));
                        }
                        ctx.add_rule_conditional(action, syscall, &rule_args)
                            .map_err(|e| {
                                SeccompError::Message(format!(
                                    "seccomp_rule_add_array `{name}`: {e}"
                                ))
                            })?;
                    }
                } else {
                    ctx.add_rule(action, syscall).map_err(|e| {
                        SeccompError::Message(format!("seccomp_rule_add `{name}`: {e}"))
                    })?;
                }
            }
        }
    }

    ctx.load()
        .map_err(|e| SeccompError::Message(format!("seccomp_load: {e}")))?;

    if let Some(ref listener) = seccomp.listener_path {
        if !listener.is_empty() {
            let notify_fd = ctx
                .get_notify_fd()
                .map_err(|e| SeccompError::Message(format!("seccomp get_notify_fd: {e}")))?;
            let meta = seccomp.listener_metadata.as_deref().unwrap_or("");
            send_listener_fd(listener, notify_fd, meta)?;
        }
    }
    Ok(())
}

/// Send the seccomp notify fd to `listener_path` with an optional metadata payload.
#[cfg(feature = "native")]
fn send_listener_fd(
    listener_path: &str,
    notify_fd: impl std::os::fd::AsFd,
    metadata: &str,
) -> Result<(), SeccompError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    let stream = UnixStream::connect(listener_path).map_err(|e| {
        SeccompError::Message(format!("connect seccomp listener `{listener_path}`: {e}"))
    })?;
    libcrun_sys::send_fd_as(&stream, notify_fd.as_fd().as_raw_fd(), metadata.as_bytes())
        .map_err(|e| SeccompError::Message(format!("sendmsg seccomp listener fd: {e}")))
}

#[cfg(not(feature = "native"))]
fn apply_seccomp_inner(
    _seccomp: &LinuxSeccomp,
    _fail_unknown_syscall: bool,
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
        assert!(apply_seccomp(None, false).is_ok());
    }
}
