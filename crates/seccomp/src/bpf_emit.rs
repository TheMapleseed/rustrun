//! OCI `linux.seccomp` → classic BPF, without linking libseccomp.
//!
//! Condition codegen is adapted from Apache-2.0 OR BSD-3-Clause `seccompiler`
//! (Amazon / rust-vmm). Filter shape is multi-action (per-rule RET), matching
//! libseccomp / OCI — not seccompiler's single match_action model.

use crate::SeccompError;
use crate::bpf_insn::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_RISCV64, AUDIT_ARCH_X32, AUDIT_ARCH_X86, AUDIT_ARCH_X86_64,
    BPF_ABS, BPF_ALU, BPF_AND, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_K, BPF_LD, BPF_MAX_LEN,
    BPF_RET, BPF_W, CONDITION_MAX_LEN, SECCOMP_DATA_ARCH_OFFSET, SECCOMP_DATA_ARG_SIZE,
    SECCOMP_DATA_ARGS_OFFSET, SECCOMP_DATA_NR_OFFSET, SockFilter, bpf_jump, bpf_stmt,
    program_to_bytes,
};

/// Return action encoded as `SECCOMP_RET_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterAction {
    Allow,
    Errno(u16),
    KillThread,
    KillProcess,
    Log,
    Trace(u16),
    Trap,
    Notify,
}

impl FilterAction {
    fn to_ret(self) -> u32 {
        // Values from linux/seccomp.h / libc.
        const RET_KILL_THREAD: u32 = 0x0000_0000;
        const RET_KILL_PROCESS: u32 = 0x8000_0000;
        const RET_TRAP: u32 = 0x0003_0000;
        const RET_ERRNO: u32 = 0x0005_0000;
        const RET_USER_NOTIF: u32 = 0x7fc0_0000;
        const RET_TRACE: u32 = 0x7ff0_0000;
        const RET_LOG: u32 = 0x7ffc_0000;
        const RET_ALLOW: u32 = 0x7fff_0000;
        const RET_DATA: u32 = 0xffff;
        match self {
            FilterAction::Allow => RET_ALLOW,
            FilterAction::Errno(e) => RET_ERRNO | (u32::from(e) & RET_DATA),
            FilterAction::KillThread => RET_KILL_THREAD,
            FilterAction::KillProcess => RET_KILL_PROCESS,
            FilterAction::Log => RET_LOG,
            FilterAction::Trace(t) => RET_TRACE | (u32::from(t) & RET_DATA),
            FilterAction::Trap => RET_TRAP,
            FilterAction::Notify => RET_USER_NOTIF,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    MaskedEq(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub arg_index: u8,
    pub op: CmpOp,
    pub value: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub syscall: i64,
    pub conditions: Vec<Condition>,
    pub action: FilterAction,
}

fn native_audit_arch() -> u32 {
    match std::env::consts::ARCH {
        "x86_64" => AUDIT_ARCH_X86_64,
        "aarch64" => AUDIT_ARCH_AARCH64,
        "riscv64" => AUDIT_ARCH_RISCV64,
        "x86" => AUDIT_ARCH_X86,
        other => {
            // Fall back to aarch64/x86_64 literals only used for BPF; unknown
            // hosts still compile a native check via cfg.
            let _ = other;
            #[cfg(target_arch = "x86_64")]
            {
                AUDIT_ARCH_X86_64
            }
            #[cfg(target_arch = "aarch64")]
            {
                AUDIT_ARCH_AARCH64
            }
            #[cfg(target_arch = "riscv64")]
            {
                AUDIT_ARCH_RISCV64
            }
            #[cfg(not(any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            )))]
            {
                0
            }
        }
    }
}

/// Resolve OCI / libseccomp arch token to an AUDIT_ARCH_* value.
pub fn resolve_audit_arch(token: &str) -> Result<u32, SeccompError> {
    let a = token
        .strip_prefix("SCMP_ARCH_")
        .unwrap_or(token)
        .to_ascii_lowercase();
    match a.as_str() {
        "native" => Ok(native_audit_arch()),
        "x86" => Ok(AUDIT_ARCH_X86),
        "x86_64" => Ok(AUDIT_ARCH_X86_64),
        "x32" => Ok(AUDIT_ARCH_X32),
        "arm" => Ok(0x4000_0028), // AUDIT_ARCH_ARM
        "aarch64" => Ok(AUDIT_ARCH_AARCH64),
        "riscv64" => Ok(AUDIT_ARCH_RISCV64),
        "ppc" => Ok(0x14),
        "ppc64" => Ok(0x8000_0015),
        "ppc64le" => Ok(0xc000_0015),
        "s390" => Ok(0x16),
        "s390x" => Ok(0x8000_0016),
        "mips" => Ok(0x8),
        "mips64" => Ok(0x8000_0008),
        "mips64n32" => Ok(0xa000_0008),
        "mipsel" => Ok(0x4000_0008),
        "mipsel64" => Ok(0xc000_0008),
        "mipsel64n32" => Ok(0xe000_0008),
        other => Err(SeccompError::Message(format!(
            "seccomp unknown architecture `{other}`"
        ))),
    }
}

fn condition_to_bpf(cond: &Condition, offset: u8) -> Vec<SockFilter> {
    // Always compare as qword (64-bit), matching libseccomp on 64-bit hosts.
    let arg_offset = SECCOMP_DATA_ARGS_OFFSET + cond.arg_index * SECCOMP_DATA_ARG_SIZE;
    let msb_offset = arg_offset + SECCOMP_DATA_ARG_SIZE / 2;
    let lsb_offset = arg_offset;
    let msb = (cond.value >> 32) as u32;
    let lsb = cond.value as u32;

    let result = match cond.op {
        CmpOp::Eq => vec![
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(msb_offset)),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, offset.saturating_add(2)),
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(lsb_offset)),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, lsb, 0, offset),
        ],
        CmpOp::Ne => vec![
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(msb_offset)),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, 2),
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(lsb_offset)),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, lsb, offset, 0),
        ],
        CmpOp::Ge => vec![
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(msb_offset)),
            bpf_jump(BPF_JMP | BPF_JGT | BPF_K, msb, 3, 0),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, offset.saturating_add(2)),
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(lsb_offset)),
            bpf_jump(BPF_JMP | BPF_JGE | BPF_K, lsb, 0, offset),
        ],
        CmpOp::Gt => vec![
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(msb_offset)),
            bpf_jump(BPF_JMP | BPF_JGT | BPF_K, msb, 3, 0),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, offset.saturating_add(2)),
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(lsb_offset)),
            bpf_jump(BPF_JMP | BPF_JGT | BPF_K, lsb, 0, offset),
        ],
        CmpOp::Le => vec![
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(msb_offset)),
            bpf_jump(BPF_JMP | BPF_JGT | BPF_K, msb, offset.saturating_add(3), 0),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, 2),
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(lsb_offset)),
            bpf_jump(BPF_JMP | BPF_JGT | BPF_K, lsb, offset, 0),
        ],
        CmpOp::Lt => vec![
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(msb_offset)),
            bpf_jump(BPF_JMP | BPF_JGT | BPF_K, msb, offset.saturating_add(3), 0),
            bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, 2),
            bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(lsb_offset)),
            bpf_jump(BPF_JMP | BPF_JGE | BPF_K, lsb, offset, 0),
        ],
        CmpOp::MaskedEq(mask) => {
            let value = cond.value & mask;
            let (v_msb, v_lsb) = ((value >> 32) as u32, value as u32);
            let (mask_msb, mask_lsb) = ((mask >> 32) as u32, mask as u32);
            vec![
                bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(msb_offset)),
                bpf_stmt(BPF_ALU | BPF_AND | BPF_K, mask_msb),
                bpf_jump(
                    BPF_JMP | BPF_JEQ | BPF_K,
                    v_msb,
                    0,
                    offset.saturating_add(3),
                ),
                bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(lsb_offset)),
                bpf_stmt(BPF_ALU | BPF_AND | BPF_K, mask_lsb),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, v_lsb, 0, offset),
            ]
        }
    };
    debug_assert!(result.len() <= CONDITION_MAX_LEN as usize);
    result
}

fn compile_rule_block(rule: &Rule) -> Result<Vec<SockFilter>, SeccompError> {
    // Layout:
    //   LD nr
    //   JEQ syscall, 0, jf  → jf skips to after RET (next rule)
    //   [conditions…]
    //   RET action
    let mut body: Vec<SockFilter> = Vec::new();
    if rule.conditions.is_empty() {
        body.push(bpf_stmt(
            BPF_LD | BPF_W | BPF_ABS,
            u32::from(SECCOMP_DATA_NR_OFFSET),
        ));
        // jf=1 skips the RET when syscall mismatches.
        body.push(bpf_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            rule.syscall as u32,
            0,
            1,
        ));
        body.push(bpf_stmt(BPF_RET | BPF_K, rule.action.to_ret()));
        return Ok(body);
    }

    // Build conditions backwards so each knows the jump-out offset.
    let mut cond_blocks: Vec<Vec<SockFilter>> = Vec::new();
    let mut offset: u8 = 1; // distance to RET from end of last condition
    for cond in rule.conditions.iter().rev() {
        if offset.checked_add(CONDITION_MAX_LEN).is_none() {
            return Err(SeccompError::Message(
                "seccomp rule too complex for classic BPF jumps".into(),
            ));
        }
        let block = condition_to_bpf(cond, offset);
        offset = offset
            .checked_add(u8::try_from(block.len()).unwrap_or(CONDITION_MAX_LEN))
            .ok_or_else(|| {
                SeccompError::Message("seccomp rule too complex for classic BPF jumps".into())
            })?;
        cond_blocks.push(block);
    }
    cond_blocks.reverse();

    let cond_len: usize = cond_blocks.iter().map(Vec::len).sum();
    // LD + JEQ + conditions + RET
    let mut out = Vec::with_capacity(cond_len + 3);
    out.push(bpf_stmt(
        BPF_LD | BPF_W | BPF_ABS,
        u32::from(SECCOMP_DATA_NR_OFFSET),
    ));
    let skip = u8::try_from(cond_len + 1).map_err(|_| {
        SeccompError::Message("seccomp rule too complex for classic BPF jumps".into())
    })?;
    out.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        rule.syscall as u32,
        0,
        skip,
    ));
    for block in cond_blocks {
        out.extend(block);
    }
    out.push(bpf_stmt(BPF_RET | BPF_K, rule.action.to_ret()));
    Ok(out)
}

/// Compile rules into a loadable BPF program (bytes).
///
/// `arches` is the set of AUDIT_ARCH_* values accepted (always includes native,
/// matching libseccomp `seccomp_init` + `seccomp_arch_add`).
pub fn compile_filter(
    rules: &[Rule],
    default: FilterAction,
    arches: &[u32],
) -> Result<Vec<u8>, SeccompError> {
    let mut prog: Vec<SockFilter> = Vec::new();

    // Arch gate: if current arch is listed, continue; else RET default
    // (unknown personality) — then fall through to KILL only if we want
    // strictness. libseccomp applies the filter per listed arch; unmatched
    // arch hits default. Emulate: jump to default RET when arch not listed.
    let mut unique_arches: Vec<u32> = arches.to_vec();
    let native = native_audit_arch();
    if native != 0 && !unique_arches.contains(&native) {
        unique_arches.push(native);
    }
    if unique_arches.is_empty() {
        unique_arches.push(native);
    }

    // LD arch
    prog.push(bpf_stmt(
        BPF_LD | BPF_W | BPF_ABS,
        u32::from(SECCOMP_DATA_ARCH_OFFSET),
    ));
    // For each listed arch: JEQ arch, jt→rules, jf→next check
    // After last miss: RET default
    // We don't know rules length yet — build arch checks with placeholder JA
    // then fix, or build rules first then prepend.
    let mut rule_insns: Vec<SockFilter> = Vec::new();
    for rule in rules {
        rule_insns.extend(compile_rule_block(rule)?);
    }
    rule_insns.push(bpf_stmt(BPF_RET | BPF_K, default.to_ret()));

    // Arch header: for each arch except last: JEQ k, jt=jump_to_rules, jf=0
    // last: JEQ k, jt=0, jf=1 ; RET default ; [rules...]
    // Simpler approach: chain JEQ with jf to next; last jf to RET default before rules.
    //
    // LD arch
    // JEQ a0, 0, 1+2*(n-1) ... this gets messy.
    //
    // Use:
    //   for arch in arches:
    //     JEQ arch, match_fwd, 0
    //   JA to default_ret
    // match:
    //   JA to rules
    // default_ret:
    //   RET default
    // rules:
    //   ...
    //
    // Even simpler — linear:
    // LD arch
    // JEQ a0, go_rules_offset, 0
    // JEQ a1, go_rules_offset', 0
    // ...
    // RET default
    // rules...
    //
    // go_rules_offset from each JEQ = remaining arch checks + 1 (the RET) .

    let n = unique_arches.len();
    let mut header: Vec<SockFilter> = Vec::with_capacity(1 + n + 1);
    header.push(bpf_stmt(
        BPF_LD | BPF_W | BPF_ABS,
        u32::from(SECCOMP_DATA_ARCH_OFFSET),
    ));
    for (i, arch) in unique_arches.iter().enumerate() {
        let remaining = n - i - 1;
        // If match: jump over remaining checks + RET default → into rules (jt).
        // If miss: fall through (jf=0) to next check / RET.
        let jt = u8::try_from(remaining + 1)
            .map_err(|_| SeccompError::Message("too many seccomp architectures".into()))?;
        header.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, *arch, jt, 0));
    }
    header.push(bpf_stmt(BPF_RET | BPF_K, default.to_ret()));

    prog.append(&mut header);
    prog.extend(rule_insns);

    if prog.len() > BPF_MAX_LEN {
        return Err(SeccompError::Message(format!(
            "seccomp filter too large ({} instructions, max {BPF_MAX_LEN})",
            prog.len()
        )));
    }

    Ok(program_to_bytes(&prog))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_all_compiles() {
        let bpf = compile_filter(&[], FilterAction::Allow, &[native_audit_arch()]).unwrap();
        assert!(!bpf.is_empty());
        assert_eq!(bpf.len() % 8, 0);
    }

    #[test]
    fn block_one_syscall() {
        let rules = vec![Rule {
            syscall: 0, // typically read/io_* — number only matters for structure
            conditions: vec![],
            action: FilterAction::Errno(1),
        }];
        let bpf = compile_filter(&rules, FilterAction::Allow, &[native_audit_arch()]).unwrap();
        assert!(bpf.len() > 16);
    }
}
