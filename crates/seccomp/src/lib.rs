//! Seccomp filter apply (OCI `linux.seccomp`).
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod notify;

use crun_oci_spec::LinuxSeccomp;

use libcrun_sys as _;

pub use notify::{
    NotifyContext, NotifyHandleResult, NotifyLoadConf, handle_notify, handle_notify_default,
    load_notify_plugins, parse_plugin_list, resolve_plugins_spec,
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
///
/// `receiver_fd` must already be connected to the listener socket — opened in
/// the parent before pivot/chroot (C `get_seccomp_receiver_fd`).
#[derive(Debug, Clone, Copy)]
pub struct SeccompListenerInfo<'a> {
    pub container_id: &'a str,
    pub bundle: &'a str,
    pub pid: i32,
    pub receiver_fd: std::os::fd::RawFd,
}

/// Apply OCI seccomp profile to the current process (no-op if `None`).
///
/// When `fail_unknown_syscall` is true (`run.oci.seccomp_fail_unknown_syscall`),
/// unknown syscall names are hard errors instead of warnings.
///
/// `listener` supplies container identity for the notify-fd JSON payload when
/// `linux.seccomp.listenerPath` is set.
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

/// Build the classic BPF program for an OCI seccomp profile (C generate path).
pub fn export_seccomp_bpf(
    seccomp: &LinuxSeccomp,
    fail_unknown_syscall: bool,
) -> Result<Vec<u8>, SeccompError> {
    #[cfg(feature = "native")]
    {
        let ctx = build_filter_context(seccomp, fail_unknown_syscall)?;
        // Validate flags during generate so create fails early.
        let _ = resolve_load_flags(seccomp.flags.as_deref())?;
        export_ctx_bpf(&ctx)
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
///
/// When `listener` is set, loads with `NEW_LISTENER` and sends the notify fd.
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
            SeccompError::Message(format!("seccomp (SECCOMP_SET_MODE_FILTER): {e}"))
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
fn parse_action(action: &str, errno_ret: u32) -> Result<libseccomp::ScmpAction, SeccompError> {
    use libseccomp::ScmpAction;
    // C `get_seccomp_action`: require the `SCMP_ACT_` prefix.
    let Some(a) = action.strip_prefix("SCMP_ACT_") else {
        return Err(SeccompError::Message(format!(
            "seccomp get action `{action}`"
        )));
    };
    match a {
        "ALLOW" => Ok(ScmpAction::Allow),
        "KILL" | "KILL_THREAD" => Ok(ScmpAction::KillThread),
        "KILL_PROCESS" => Ok(ScmpAction::KillProcess),
        "TRAP" => Ok(ScmpAction::Trap),
        "LOG" => Ok(ScmpAction::Log),
        "NOTIFY" => Ok(ScmpAction::Notify),
        "ERRNO" => Ok(ScmpAction::Errno(errno_ret as i32)),
        "TRACE" => Ok(ScmpAction::Trace(errno_ret as u16)),
        _ => Err(SeccompError::Message(format!(
            "seccomp get action `{action}`"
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
    // C `get_seccomp_operator`: require the `SCMP_CMP_` prefix.
    let Some(o) = op.strip_prefix("SCMP_CMP_") else {
        return Err(SeccompError::Message(format!(
            "seccomp get operator `{op}`"
        )));
    };
    match o {
        "NE" => Ok(ScmpCompareOp::NotEqual),
        "LT" => Ok(ScmpCompareOp::Less),
        "LE" => Ok(ScmpCompareOp::LessOrEqual),
        "EQ" => Ok(ScmpCompareOp::Equal),
        "GE" => Ok(ScmpCompareOp::GreaterEqual),
        "GT" => Ok(ScmpCompareOp::Greater),
        "MASKED_EQ" => Ok(ScmpCompareOp::MaskedEqual(u64::MAX)),
        _ => Err(SeccompError::Message(format!(
            "seccomp get operator `{op}`"
        ))),
    }
}

/// Resolve OCI `linux.seccomp.flags` to kernel `seccomp(2)` load flags.
#[cfg(feature = "native")]
fn resolve_load_flags(flags: Option<&[String]>) -> Result<u32, SeccompError> {
    use libcrun_sys::{
        SECCOMP_FILTER_FLAG_LOG, SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC,
        SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
    };
    // C: when no flags are specified, default to SPEC_ALLOW.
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
fn build_filter_context(
    seccomp: &LinuxSeccomp,
    fail_unknown_syscall: bool,
) -> Result<libseccomp::ScmpFilterContext, SeccompError> {
    use libseccomp::{ScmpFilterContext, ScmpSyscall};

    let default_errno = seccomp.default_errno_ret.unwrap_or(1);
    let default_action_s = seccomp
        .default_action
        .as_deref()
        .ok_or_else(|| SeccompError::Message("seccomp misses the default action".into()))?;
    let default_action = parse_action(default_action_s, default_errno)?;

    let mut ctx = ScmpFilterContext::new(default_action)
        .map_err(|e| SeccompError::Message(format!("seccomp_init: {e}")))?;

    if let Some(ref arches) = seccomp.architectures {
        for arch in arches {
            let a = parse_arch(arch)?;
            match ctx.add_arch(a) {
                Ok(_) => {}
                Err(e) if e.to_string().contains("Exist") => {}
                Err(e) => {
                    return Err(SeccompError::Message(format!(
                        "seccomp adding architecture: {e}"
                    )));
                }
            }
        }
    }

    // Mirror C libseccomp attr toggles for LOG / SPEC_ALLOW when the filter is
    // later loaded via `seccomp_load` (no listener). Listener path uses kernel
    // flags instead; attrs still affect exported BPF where applicable.
    if let Some(ref flags) = seccomp.flags {
        for flag in flags {
            match flag.as_str() {
                "SECCOMP_FILTER_FLAG_LOG" => {
                    let _ = ctx.set_ctl_log(true);
                }
                "SECCOMP_FILTER_FLAG_SPEC_ALLOW" => {
                    let _ = ctx.set_ctl_ssb(true);
                }
                "SECCOMP_FILTER_FLAG_TSYNC" | "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV" => {}
                "" => {
                    return Err(SeccompError::Message(
                        "seccomp flag is not specified".into(),
                    ));
                }
                other => {
                    return Err(SeccompError::Message(format!(
                        "unknown seccomp option `{other}`"
                    )));
                }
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
            let args = entry.args.as_deref().unwrap_or(&[]);

            // Validate indices before resolving names (C parity — unknown
            // names must not hide a bad index).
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
                let syscall = match ScmpSyscall::from_name(name) {
                    Ok(s) => s,
                    Err(_) if fail_unknown_syscall => {
                        return Err(SeccompError::Message(format!(
                            "invalid seccomp syscall `{name}`"
                        )));
                    }
                    Err(_) => {
                        eprintln!("crun-rs: unknown seccomp syscall `{name}` ignored");
                        continue;
                    }
                };
                if args.is_empty() {
                    ctx.add_rule(action, syscall).map_err(|e| {
                        SeccompError::Message(format!("seccomp_rule_add `{name}`: {e}"))
                    })?;
                } else if multiple_args {
                    // C/runc: any repeated index → each condition is its own rule.
                    for arg in args {
                        let index = arg.index.unwrap_or(0);
                        let op_s = arg.op.as_deref().unwrap_or("SCMP_CMP_EQ");
                        let mut op = parse_compare_op(op_s)?;
                        if matches!(op, libseccomp::ScmpCompareOp::MaskedEqual(_)) {
                            op = libseccomp::ScmpCompareOp::MaskedEqual(arg.value_two.unwrap_or(0));
                        }
                        let cmp =
                            libseccomp::ScmpArgCompare::new(index, op, arg.value.unwrap_or(0));
                        ctx.add_rule_conditional(action, syscall, &[cmp])
                            .map_err(|e| {
                                SeccompError::Message(format!(
                                    "seccomp_rule_add_array `{name}`: {e}"
                                ))
                            })?;
                    }
                } else {
                    let mut rule_args = Vec::with_capacity(args.len());
                    for arg in args {
                        let index = arg.index.unwrap_or(0);
                        let op_s = arg.op.as_deref().unwrap_or("SCMP_CMP_EQ");
                        let mut op = parse_compare_op(op_s)?;
                        if matches!(op, libseccomp::ScmpCompareOp::MaskedEqual(_)) {
                            op = libseccomp::ScmpCompareOp::MaskedEqual(arg.value_two.unwrap_or(0));
                        }
                        rule_args.push(libseccomp::ScmpArgCompare::new(
                            index,
                            op,
                            arg.value.unwrap_or(0),
                        ));
                    }
                    ctx.add_rule_conditional(action, syscall, &rule_args)
                        .map_err(|e| {
                            SeccompError::Message(format!("seccomp_rule_add_array `{name}`: {e}"))
                        })?;
                }
            }
        }
    }
    Ok(ctx)
}

#[cfg(feature = "native")]
fn export_ctx_bpf(ctx: &libseccomp::ScmpFilterContext) -> Result<Vec<u8>, SeccompError> {
    // Prefer an anonymous pipe: `seccomp_export_bpf` does a single write (C
    // `export_bpf`), so it works after pivot into a read-only root or an
    // unprivileged userns where `/tmp` / `TMPDIR` are missing or not
    // writable. libseccomp ≥ 2.6 has `seccomp_export_bpf_mem`; Fedora is
    // still on 2.5.x. Fall back to a tempfile under a live directory.
    match std::io::pipe() {
        Ok((mut reader, writer)) => {
            use std::io::Read;
            ctx.export_bpf(&writer)
                .map_err(|e| SeccompError::Message(format!("seccomp_export_bpf: {e}")))?;
            drop(writer);
            let mut bpf = Vec::new();
            reader.read_to_end(&mut bpf).map_err(|e| {
                SeccompError::Message(format!("read seccomp bpf pipe: {e}"))
            })?;
            if bpf.is_empty() {
                return Err(SeccompError::Message(
                    "seccomp_export_bpf produced empty filter".into(),
                ));
            }
            return Ok(bpf);
        }
        Err(_) => {}
    }
    let tmp = tempfile_bpf_path()?;
    {
        let file = std::fs::File::create(&tmp)
            .map_err(|e| SeccompError::Message(format!("create seccomp bpf tempfile: {e}")))?;
        ctx.export_bpf(&file)
            .map_err(|e| SeccompError::Message(format!("seccomp_export_bpf: {e}")))?;
    }
    let bpf = std::fs::read(&tmp)
        .map_err(|e| SeccompError::Message(format!("read seccomp bpf tempfile: {e}")))?;
    let _ = std::fs::remove_file(&tmp);
    Ok(bpf)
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

/// OCI seccomp notify receiver JSON (version 0.2.0).
#[cfg(feature = "native")]
fn listener_payload(info: SeccompListenerInfo<'_>, metadata: &str) -> Vec<u8> {
    // Keep this hand-built so we do not pull serde into the apply path; the
    // C generator emits the same keys/order the tests assert on.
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
    s.push_str("\"status\": \"creating\",\n");
    s.push_str(&format!("\"pid\": {},\n", info.pid));
    s.push_str(&format!("\"bundle\": {}\n", json_string(info.bundle)));
    s.push_str("}\n");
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
fn tempfile_bpf_path() -> Result<std::path::PathBuf, SeccompError> {
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = format!("crun-seccomp-{nanos}.bpf");
    // Prefer dirs that exist in the current mount namespace (post-pivot).
    for dir in ["/tmp", "/var/tmp"] {
        if Path::new(dir).is_dir() {
            return Ok(PathBuf::from(dir).join(&name));
        }
    }
    let fallback = std::env::temp_dir();
    if fallback.is_dir() {
        return Ok(fallback.join(name));
    }
    Err(SeccompError::Message(format!(
        "no writable temp dir for seccomp bpf (`{}` missing)",
        fallback.display()
    )))
}

/// Send the seccomp notify fd over an already-connected receiver socket.
#[cfg(feature = "native")]
fn send_listener_fd(
    receiver_fd: std::os::fd::RawFd,
    notify_fd: std::os::fd::RawFd,
    payload: &[u8],
) -> Result<(), SeccompError> {
    libcrun_sys::send_fd_raw(receiver_fd, notify_fd, payload)
        .map_err(|e| SeccompError::Message(format!("sendmsg seccomp listener fd: {e}")))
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
