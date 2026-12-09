//! OCI `linux.seccomp` → classic BPF, without linking libseccomp.
//!
//! Condition codegen is adapted from Apache-2.0 OR BSD-3-Clause `seccompiler`
//! (Amazon / rust-vmm). Filter shape is multi-action (per-rule RET), matching
//! libseccomp / OCI — not seccompiler's single match_action model.
//!
//! Layout (libseccomp `gen_bpf`):
//!
//! ```text
//! LD arch
//! for each listed architecture:
//!   JEQ audit_arch, 1, 0 ; JA <skip block>
//!   block: syscall rules with that architecture's numbers, RET default
//! RET KILL_THREAD                      (libseccomp default bad-arch action)
//! ```
//!
//! On x86_64 the x32 ABI reports the same audit arch with bit 30 set in the
//! syscall number; the block splits on that bit and kills x32 calls unless
//! x32 is listed.

use std::str::FromStr;

use crate::SeccompError;
use crate::bpf_insn::{
    BPF_ABS, BPF_ALU, BPF_AND, BPF_JA, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_K, BPF_LD,
    BPF_MAX_LEN, BPF_RET, BPF_W, CONDITION_MAX_LEN, SECCOMP_DATA_ARCH_OFFSET,
    SECCOMP_DATA_ARG_SIZE, SECCOMP_DATA_ARGS_OFFSET, SECCOMP_DATA_NR_OFFSET, SockFilter, bpf_jump,
    bpf_stmt, program_to_bytes,
};

/// `__X32_SYSCALL_BIT`
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Unconditional rules sharing one RET; bounded by the 8-bit `jt`.
const MAX_JEQ_RUN: usize = 255;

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

/// libseccomp `scmp_compare`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    /// `(arg & mask) == value` (OCI `value` is the mask, `valueTwo` the value).
    MaskedEq(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub arg_index: u8,
    pub op: CmpOp,
    pub value: u64,
}

/// Syscall named in a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyscallRef {
    /// Resolved per architecture through that architecture's table.
    Name(String),
    /// Numeric form; only meaningful for the native architecture.
    Number(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub syscall: SyscallRef,
    pub conditions: Vec<Condition>,
    pub action: FilterAction,
}

/// Architectures accepted in OCI `linux.seccomp.architectures`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    X86,
    X32,
    Arm,
    Aarch64,
    Riscv64,
    Ppc,
    Ppc64,
    Ppc64le,
    S390,
    S390x,
    Mips,
    Mips64,
    Mips64n32,
    Mipsel,
    Mipsel64,
    Mipsel64n32,
}

/// Architectures with a syscall table here (names known to the filter).
const TABLED: &[Arch] = &[
    Arch::X86_64,
    Arch::X86,
    Arch::X32,
    Arch::Arm,
    Arch::Aarch64,
    Arch::Riscv64,
    Arch::Ppc,
    Arch::Ppc64,
    Arch::S390x,
    Arch::Mips,
    Arch::Mips64,
];

impl Arch {
    /// OCI / libseccomp arch token (`SCMP_ARCH_X86_64`, `x86_64`, `native`).
    pub fn resolve(token: &str) -> Result<Self, SeccompError> {
        let a = token
            .strip_prefix("SCMP_ARCH_")
            .unwrap_or(token)
            .to_ascii_lowercase();
        Ok(match a.as_str() {
            "native" => Self::native()?,
            "x86" => Self::X86,
            "x86_64" => Self::X86_64,
            "x32" => Self::X32,
            "arm" => Self::Arm,
            "aarch64" => Self::Aarch64,
            "riscv64" => Self::Riscv64,
            "ppc" => Self::Ppc,
            "ppc64" => Self::Ppc64,
            "ppc64le" => Self::Ppc64le,
            "s390" => Self::S390,
            "s390x" => Self::S390x,
            "mips" => Self::Mips,
            "mips64" => Self::Mips64,
            "mips64n32" => Self::Mips64n32,
            "mipsel" => Self::Mipsel,
            "mipsel64" => Self::Mipsel64,
            "mipsel64n32" => Self::Mipsel64n32,
            _ => {
                return Err(SeccompError::Message(format!(
                    "seccomp unknown architecture `{token}`"
                )));
            }
        })
    }

    /// The architecture this runtime was built for (libseccomp `SCMP_ARCH_NATIVE`).
    pub fn native() -> Result<Self, SeccompError> {
        let big = cfg!(target_endian = "big");
        let arch = match std::env::consts::ARCH {
            "x86_64" if cfg!(target_pointer_width = "32") => Some(Self::X32),
            "x86_64" => Some(Self::X86_64),
            "x86" => Some(Self::X86),
            "arm" => Some(Self::Arm),
            "aarch64" => Some(Self::Aarch64),
            "riscv64" => Some(Self::Riscv64),
            "powerpc" => Some(Self::Ppc),
            "powerpc64" if big => Some(Self::Ppc64),
            "powerpc64" => Some(Self::Ppc64le),
            "s390x" => Some(Self::S390x),
            "mips" if big => Some(Self::Mips),
            "mips" => Some(Self::Mipsel),
            "mips64" if big => Some(Self::Mips64),
            "mips64" => Some(Self::Mipsel64),
            _ => None,
        };
        arch.ok_or_else(|| {
            SeccompError::Message(format!(
                "seccomp: unsupported native architecture `{}`",
                std::env::consts::ARCH
            ))
        })
    }

    /// `seccomp_data.arch` value (`AUDIT_ARCH_*`).
    fn audit(self) -> u32 {
        const EM_386: u32 = 3;
        const EM_MIPS: u32 = 8;
        const EM_PPC: u32 = 20;
        const EM_PPC64: u32 = 21;
        const EM_S390: u32 = 22;
        const EM_ARM: u32 = 40;
        const EM_X86_64: u32 = 62;
        const EM_AARCH64: u32 = 183;
        const EM_RISCV: u32 = 243;
        const B64: u32 = 0x8000_0000;
        const LE: u32 = 0x4000_0000;
        const CONVENTION_MIPS64_N32: u32 = 0x2000_0000;
        match self {
            Self::X86_64 | Self::X32 => EM_X86_64 | B64 | LE,
            Self::X86 => EM_386 | LE,
            Self::Arm => EM_ARM | LE,
            Self::Aarch64 => EM_AARCH64 | B64 | LE,
            Self::Riscv64 => EM_RISCV | B64 | LE,
            Self::Ppc => EM_PPC,
            Self::Ppc64 => EM_PPC64 | B64,
            Self::Ppc64le => EM_PPC64 | B64 | LE,
            Self::S390 => EM_S390,
            Self::S390x => EM_S390 | B64,
            Self::Mips => EM_MIPS,
            Self::Mipsel => EM_MIPS | LE,
            Self::Mips64 => EM_MIPS | B64,
            Self::Mipsel64 => EM_MIPS | B64 | LE,
            Self::Mips64n32 => EM_MIPS | B64 | CONVENTION_MIPS64_N32,
            Self::Mipsel64n32 => EM_MIPS | B64 | LE | CONVENTION_MIPS64_N32,
        }
    }

    /// Syscall arguments are 64-bit registers (libseccomp `arch->size`).
    fn wide(self) -> bool {
        !matches!(
            self,
            Self::X86 | Self::Arm | Self::Ppc | Self::S390 | Self::Mips | Self::Mipsel
        )
    }

    /// Whether this architecture has a syscall table here.
    fn has_table(self) -> bool {
        self.syscall_nr("exit").is_some() || self.syscall_nr("exit_group").is_some()
    }

    /// Syscall number of `name` on this architecture.
    ///
    /// Names follow libseccomp / OCI profiles. When the `syscalls` crate uses a
    /// different UAPI spelling for the same kernel slot (notably aarch64
    /// `fstatat` vs libseccomp `newfstatat`), [`syscall_name_aliases`] bridges
    /// them so the rule is not dropped and left to the default ERRNO.
    pub fn syscall_nr(self, name: &str) -> Option<u32> {
        self.syscall_nr_raw(name).or_else(|| {
            syscall_name_aliases(name)
                .iter()
                .find_map(|alt| self.syscall_nr_raw(alt))
        })
    }

    fn syscall_nr_raw(self, name: &str) -> Option<u32> {
        fn id<T: FromStr>(name: &str, f: impl Fn(T) -> i32) -> Option<u32> {
            T::from_str(name)
                .ok()
                .and_then(|s| u32::try_from(f(s)).ok())
        }
        match self {
            Self::X86_64 => id(name, |s: syscalls::x86_64::Sysno| s.id()),
            Self::X32 => x32_syscall_nr(name),
            Self::X86 => id(name, |s: syscalls::x86::Sysno| s.id()),
            Self::Arm => id(name, |s: syscalls::arm::Sysno| s.id()).or_else(|| arm_private(name)),
            Self::Aarch64 => id(name, |s: syscalls::aarch64::Sysno| s.id()),
            Self::Riscv64 => id(name, |s: syscalls::riscv64::Sysno| s.id()),
            Self::Ppc => id(name, |s: syscalls::powerpc::Sysno| s.id()),
            Self::Ppc64 | Self::Ppc64le => id(name, |s: syscalls::powerpc64::Sysno| s.id()),
            Self::S390x => id(name, |s: syscalls::s390x::Sysno| s.id()),
            Self::Mips | Self::Mipsel => id(name, |s: syscalls::mips::Sysno| s.id()),
            Self::Mips64 | Self::Mipsel64 => id(name, |s: syscalls::mips64::Sysno| s.id()),
            Self::S390 | Self::Mips64n32 | Self::Mipsel64n32 => None,
        }
    }
}

/// Alternate spellings for the same kernel syscall slot.
///
/// OCI / libseccomp use a single canonical name across architectures; the
/// `syscalls` crate follows each arch's UAPI table names. Without this bridge,
/// an allow rule for `newfstatat` is skipped on aarch64 (crate name `fstatat`)
/// and guest `stat`/`ls` hit the profile default `ENOSYS`.
fn syscall_name_aliases(name: &str) -> &'static [&'static str] {
    match name {
        "newfstatat" => &["fstatat"],
        "fstatat" => &["newfstatat"],
        _ => &[],
    }
}

/// libseccomp resolves names across every architecture it knows, so a name
/// that only exists on another architecture is not "unknown".
pub fn syscall_name_known(name: &str) -> bool {
    TABLED.iter().any(|a| a.syscall_nr(name).is_some())
}

/// ARM private syscalls (`__ARM_NR_*`, base 0x0f0000).
fn arm_private(name: &str) -> Option<u32> {
    const BASE: u32 = 0x000f_0000;
    Some(
        BASE + match name {
            "breakpoint" => 1,
            "cacheflush" => 2,
            "usr26" => 3,
            "usr32" => 4,
            "set_tls" => 5,
            "get_tls" => 6,
            _ => return None,
        },
    )
}

/// x32 numbers: `__X32_SYSCALL_BIT | nr`, with the x32-specific 512..=547
/// entries for calls whose argument layout differs from x86_64
/// (arch/x86/entry/syscalls/syscall_64.tbl).
fn x32_syscall_nr(name: &str) -> Option<u32> {
    const X32_SPECIFIC: &[&str] = &[
        "rt_sigaction",
        "rt_sigreturn",
        "ioctl",
        "readv",
        "writev",
        "recvfrom",
        "sendmsg",
        "recvmsg",
        "execve",
        "ptrace",
        "rt_sigpending",
        "rt_sigtimedwait",
        "rt_sigqueueinfo",
        "sigaltstack",
        "timer_create",
        "mq_notify",
        "kexec_load",
        "waitid",
        "set_robust_list",
        "get_robust_list",
        "vmsplice",
        "move_pages",
        "preadv",
        "pwritev",
        "rt_tgsigqueueinfo",
        "recvmmsg",
        "sendmmsg",
        "process_vm_readv",
        "process_vm_writev",
        "setsockopt",
        "getsockopt",
        "io_setup",
        "io_submit",
        "execveat",
        "preadv2",
        "pwritev2",
    ];
    // 64-bit-only entries of syscall_64.tbl that x32 does not have.
    const NOT_X32: &[&str] = &["uselib", "create_module", "get_kernel_syms", "query_module"];
    if let Some(i) = X32_SPECIFIC.iter().position(|n| *n == name) {
        return u32::try_from(512 + i).ok().map(|n| n | X32_SYSCALL_BIT);
    }
    if NOT_X32.contains(&name) {
        return None;
    }
    Arch::X86_64.syscall_nr(name).map(|n| n | X32_SYSCALL_BIT)
}

/// Word offsets of a 64-bit `seccomp_data.args[i]` (kernel byte order).
fn arg_word_offsets(arg_index: u8) -> (u32, u32) {
    let base = u32::from(SECCOMP_DATA_ARGS_OFFSET + arg_index * SECCOMP_DATA_ARG_SIZE);
    if cfg!(target_endian = "big") {
        (base, base + 4)
    } else {
        (base + 4, base)
    }
}

/// One argument check. On mismatch, jump `offset` instructions past the end
/// of this block; on match, fall through.
fn condition_to_bpf(cond: &Condition, offset: u8, wide: bool) -> Vec<SockFilter> {
    let (msb_offset, lsb_offset) = arg_word_offsets(cond.arg_index);
    let msb = (cond.value >> 32) as u32;
    let lsb = cond.value as u32;
    let ld_msb = bpf_stmt(BPF_LD | BPF_W | BPF_ABS, msb_offset);
    let ld_lsb = bpf_stmt(BPF_LD | BPF_W | BPF_ABS, lsb_offset);

    let result = if !wide {
        // 32-bit architectures compare the low word only (libseccomp).
        match cond.op {
            CmpOp::Eq => vec![ld_lsb, bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, lsb, 0, offset)],
            CmpOp::Ne => vec![ld_lsb, bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, lsb, offset, 0)],
            CmpOp::Ge => vec![ld_lsb, bpf_jump(BPF_JMP | BPF_JGE | BPF_K, lsb, 0, offset)],
            CmpOp::Gt => vec![ld_lsb, bpf_jump(BPF_JMP | BPF_JGT | BPF_K, lsb, 0, offset)],
            CmpOp::Le => vec![ld_lsb, bpf_jump(BPF_JMP | BPF_JGT | BPF_K, lsb, offset, 0)],
            CmpOp::Lt => vec![ld_lsb, bpf_jump(BPF_JMP | BPF_JGE | BPF_K, lsb, offset, 0)],
            CmpOp::MaskedEq(mask) => vec![
                ld_lsb,
                bpf_stmt(BPF_ALU | BPF_AND | BPF_K, mask as u32),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, lsb, 0, offset),
            ],
        }
    } else {
        match cond.op {
            CmpOp::Eq => vec![
                ld_msb,
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, offset.saturating_add(2)),
                ld_lsb,
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, lsb, 0, offset),
            ],
            CmpOp::Ne => vec![
                ld_msb,
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, 2),
                ld_lsb,
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, lsb, offset, 0),
            ],
            CmpOp::Ge => vec![
                ld_msb,
                bpf_jump(BPF_JMP | BPF_JGT | BPF_K, msb, 3, 0),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, offset.saturating_add(2)),
                ld_lsb,
                bpf_jump(BPF_JMP | BPF_JGE | BPF_K, lsb, 0, offset),
            ],
            CmpOp::Gt => vec![
                ld_msb,
                bpf_jump(BPF_JMP | BPF_JGT | BPF_K, msb, 3, 0),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, offset.saturating_add(2)),
                ld_lsb,
                bpf_jump(BPF_JMP | BPF_JGT | BPF_K, lsb, 0, offset),
            ],
            CmpOp::Le => vec![
                ld_msb,
                bpf_jump(BPF_JMP | BPF_JGT | BPF_K, msb, offset.saturating_add(3), 0),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, 2),
                ld_lsb,
                bpf_jump(BPF_JMP | BPF_JGT | BPF_K, lsb, offset, 0),
            ],
            CmpOp::Lt => vec![
                ld_msb,
                bpf_jump(BPF_JMP | BPF_JGT | BPF_K, msb, offset.saturating_add(3), 0),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, 2),
                ld_lsb,
                bpf_jump(BPF_JMP | BPF_JGE | BPF_K, lsb, offset, 0),
            ],
            CmpOp::MaskedEq(mask) => vec![
                ld_msb,
                bpf_stmt(BPF_ALU | BPF_AND | BPF_K, (mask >> 32) as u32),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, msb, 0, offset.saturating_add(3)),
                ld_lsb,
                bpf_stmt(BPF_ALU | BPF_AND | BPF_K, mask as u32),
                bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, lsb, 0, offset),
            ],
        }
    };
    debug_assert!(result.len() <= CONDITION_MAX_LEN as usize);
    result
}

fn too_complex() -> SeccompError {
    SeccompError::Message("seccomp rule too complex for classic BPF jumps".into())
}

/// `LD nr; JEQ nr; conditions…; RET action` — falls through when it does not match.
fn compile_conditional_rule(
    nr: u32,
    conditions: &[Condition],
    action: FilterAction,
    wide: bool,
) -> Result<Vec<SockFilter>, SeccompError> {
    // Build conditions backwards so each knows the jump-out offset.
    let mut cond_blocks: Vec<Vec<SockFilter>> = Vec::new();
    let mut offset: u8 = 1; // the RET that follows the last condition
    for cond in conditions.iter().rev() {
        if offset.checked_add(CONDITION_MAX_LEN).is_none() {
            return Err(too_complex());
        }
        let block = condition_to_bpf(cond, offset, wide);
        offset = offset
            .checked_add(u8::try_from(block.len()).map_err(|_| too_complex())?)
            .ok_or_else(too_complex)?;
        cond_blocks.push(block);
    }
    cond_blocks.reverse();

    let cond_len: usize = cond_blocks.iter().map(Vec::len).sum();
    let skip = u8::try_from(cond_len + 1).map_err(|_| too_complex())?;
    let mut out = Vec::with_capacity(cond_len + 3);
    out.push(bpf_stmt(
        BPF_LD | BPF_W | BPF_ABS,
        u32::from(SECCOMP_DATA_NR_OFFSET),
    ));
    out.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, skip));
    for block in cond_blocks {
        out.extend(block);
    }
    out.push(bpf_stmt(BPF_RET | BPF_K, action.to_ret()));
    Ok(out)
}

/// Unconditional rules with one action: `LD nr; JEQ n…; JA 1; RET action`.
fn compile_unconditional_run(nrs: &[u32], action: FilterAction) -> Vec<SockFilter> {
    let mut out = Vec::new();
    for chunk in nrs.chunks(MAX_JEQ_RUN) {
        let k = chunk.len();
        out.push(bpf_stmt(
            BPF_LD | BPF_W | BPF_ABS,
            u32::from(SECCOMP_DATA_NR_OFFSET),
        ));
        for (i, nr) in chunk.iter().enumerate() {
            // `k - i` never exceeds MAX_JEQ_RUN (255).
            let jt = u8::try_from(k - i).unwrap_or(u8::MAX);
            out.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, *nr, jt, 0));
        }
        out.push(bpf_stmt(BPF_JMP | BPF_JA, 1));
        out.push(bpf_stmt(BPF_RET | BPF_K, action.to_ret()));
    }
    out
}

/// Rules of one architecture, ending with `RET default`.
fn compile_arch_rules(
    arch: Arch,
    native: Arch,
    rules: &[Rule],
    default: FilterAction,
) -> Result<Vec<SockFilter>, SeccompError> {
    let mut out = Vec::new();
    let mut run: Vec<u32> = Vec::new();
    let mut run_action: Option<FilterAction> = None;
    for rule in rules {
        let nr = match &rule.syscall {
            SyscallRef::Name(name) => arch.syscall_nr(name),
            SyscallRef::Number(n) if arch == native => Some(*n),
            SyscallRef::Number(_) => None,
        };
        // libseccomp skips a syscall that does not exist on an architecture.
        let Some(nr) = nr else {
            continue;
        };
        if rule.conditions.is_empty() && run_action.is_none_or(|a| a == rule.action) {
            run_action = Some(rule.action);
            run.push(nr);
            continue;
        }
        if let Some(action) = run_action.take() {
            out.extend(compile_unconditional_run(&run, action));
            run.clear();
        }
        if rule.conditions.is_empty() {
            run_action = Some(rule.action);
            run.push(nr);
        } else {
            out.extend(compile_conditional_rule(
                nr,
                &rule.conditions,
                rule.action,
                arch.wide(),
            )?);
        }
    }
    if let Some(action) = run_action {
        out.extend(compile_unconditional_run(&run, action));
    }
    out.push(bpf_stmt(BPF_RET | BPF_K, default.to_ret()));
    Ok(out)
}

fn ja(len: usize) -> Result<SockFilter, SeccompError> {
    let k = u32::try_from(len).map_err(|_| too_complex())?;
    Ok(bpf_stmt(BPF_JMP | BPF_JA, k))
}

/// Block for the x86_64 audit arch: split x86_64 / x32 on `__X32_SYSCALL_BIT`.
fn compile_x86_64_group(
    has64: bool,
    hasx32: bool,
    native: Arch,
    rules: &[Rule],
    default: FilterAction,
    bad_arch: FilterAction,
) -> Result<Vec<SockFilter>, SeccompError> {
    let ld_nr = bpf_stmt(BPF_LD | BPF_W | BPF_ABS, u32::from(SECCOMP_DATA_NR_OFFSET));
    let kill = bpf_stmt(BPF_RET | BPF_K, bad_arch.to_ret());
    let mut out = vec![ld_nr];
    match (has64, hasx32) {
        (true, true) => {
            let b64 = compile_arch_rules(Arch::X86_64, native, rules, default)?;
            let bx32 = compile_arch_rules(Arch::X32, native, rules, default)?;
            out.push(bpf_jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 0, 1));
            out.push(ja(b64.len())?);
            out.extend(b64);
            out.extend(bx32);
        }
        (true, false) => {
            out.push(bpf_jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 0, 1));
            out.push(kill);
            out.extend(compile_arch_rules(Arch::X86_64, native, rules, default)?);
        }
        (false, true) => {
            out.push(bpf_jump(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 1, 0));
            out.push(kill);
            out.extend(compile_arch_rules(Arch::X32, native, rules, default)?);
        }
        (false, false) => out.push(kill),
    }
    Ok(out)
}

/// Compile rules into a loadable BPF program (bytes).
///
/// The native architecture is always part of the filter (libseccomp
/// `seccomp_init`); any other architecture, or one listed without a syscall
/// table here, gets `KILL_THREAD` (libseccomp's default bad-arch action).
pub fn compile_filter(
    rules: &[Rule],
    default: FilterAction,
    arches: &[Arch],
) -> Result<Vec<u8>, SeccompError> {
    let bad_arch = FilterAction::KillThread;
    let native = Arch::native()?;
    let mut listed: Vec<Arch> = vec![native];
    for a in arches {
        if !listed.contains(a) {
            listed.push(*a);
        }
    }
    for a in &listed {
        if !a.has_table() {
            eprintln!(
                "crun: seccomp architecture `{a:?}` has no syscall table, its syscalls are killed"
            );
        }
    }
    listed.retain(|a| a.has_table());

    let mut prog: Vec<SockFilter> = vec![bpf_stmt(
        BPF_LD | BPF_W | BPF_ABS,
        u32::from(SECCOMP_DATA_ARCH_OFFSET),
    )];
    let mut done_x86_64 = false;
    for arch in &listed {
        let block = if matches!(arch, Arch::X86_64 | Arch::X32) {
            if done_x86_64 {
                continue;
            }
            done_x86_64 = true;
            compile_x86_64_group(
                listed.contains(&Arch::X86_64),
                listed.contains(&Arch::X32),
                native,
                rules,
                default,
                bad_arch,
            )?
        } else {
            compile_arch_rules(*arch, native, rules, default)?
        };
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit(), 1, 0));
        prog.push(ja(block.len())?);
        prog.extend(block);
    }
    prog.push(bpf_stmt(BPF_RET | BPF_K, bad_arch.to_ret()));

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

    /// Minimal classic-BPF interpreter for seccomp programs.
    fn run(bpf: &[u8], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(&nr.to_ne_bytes());
        data.extend_from_slice(&arch.to_ne_bytes());
        data.extend_from_slice(&0_u64.to_ne_bytes());
        for a in args {
            data.extend_from_slice(&a.to_ne_bytes());
        }
        let insns: Vec<(u16, u8, u8, u32)> = bpf
            .chunks(8)
            .map(|c| {
                (
                    u16::from_ne_bytes([c[0], c[1]]),
                    c[2],
                    c[3],
                    u32::from_ne_bytes([c[4], c[5], c[6], c[7]]),
                )
            })
            .collect();
        let (mut pc, mut acc) = (0_usize, 0_u32);
        loop {
            let (code, jt, jf, k) = insns[pc];
            pc += 1;
            match code {
                c if c == BPF_LD | BPF_W | BPF_ABS => {
                    let o = k as usize;
                    acc = u32::from_ne_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
                }
                c if c == BPF_ALU | BPF_AND | BPF_K => acc &= k,
                c if c == BPF_JMP | BPF_JA => pc += k as usize,
                c if c == BPF_JMP | BPF_JEQ | BPF_K => {
                    pc += usize::from(if acc == k { jt } else { jf });
                }
                c if c == BPF_JMP | BPF_JGT | BPF_K => {
                    pc += usize::from(if acc > k { jt } else { jf });
                }
                c if c == BPF_JMP | BPF_JGE | BPF_K => {
                    pc += usize::from(if acc >= k { jt } else { jf });
                }
                c if c == BPF_RET | BPF_K => return k,
                other => panic!("unexpected insn {other:#x}"),
            }
        }
    }

    const ALLOW: u32 = 0x7fff_0000;
    const KILL: u32 = 0;
    const EPERM: u32 = 0x0005_0001;

    fn deny(names: &[&str]) -> Vec<Rule> {
        names
            .iter()
            .map(|n| Rule {
                syscall: SyscallRef::Name((*n).into()),
                conditions: vec![],
                action: FilterAction::Errno(1),
            })
            .collect()
    }

    #[test]
    fn allow_all_compiles() {
        let bpf = compile_filter(&[], FilterAction::Allow, &[]).unwrap();
        assert_eq!(bpf.len() % 8, 0);
        let native = Arch::native().unwrap();
        assert_eq!(run(&bpf, native.audit(), 0, [0; 6]), ALLOW);
    }

    #[test]
    fn unlisted_arch_is_killed() {
        let bpf = compile_filter(&deny(&["mount"]), FilterAction::Allow, &[]).unwrap();
        // An audit arch that is never native.
        assert_eq!(run(&bpf, Arch::S390.audit(), 21, [0; 6]), KILL);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn per_arch_numbers_and_x32() {
        let rules = deny(&["mount", "ioctl"]);
        let x86_64 = Arch::X86_64.audit();
        let bpf = compile_filter(&rules, FilterAction::Allow, &[Arch::X86_64, Arch::X86]).unwrap();
        assert_eq!(run(&bpf, x86_64, 165, [0; 6]), EPERM); // mount, x86_64
        assert_eq!(run(&bpf, x86_64, 21, [0; 6]), ALLOW); // mount on i386 is 21
        assert_eq!(run(&bpf, Arch::X86.audit(), 21, [0; 6]), EPERM);
        assert_eq!(run(&bpf, Arch::X86.audit(), 165, [0; 6]), ALLOW);
        // x32 not listed: any x32 syscall is killed.
        assert_eq!(run(&bpf, x86_64, 165 | X32_SYSCALL_BIT, [0; 6]), KILL);

        let bpf = compile_filter(&rules, FilterAction::Allow, &[Arch::X86_64, Arch::X32]).unwrap();
        assert_eq!(run(&bpf, x86_64, 165 | X32_SYSCALL_BIT, [0; 6]), EPERM);
        assert_eq!(run(&bpf, x86_64, 514 | X32_SYSCALL_BIT, [0; 6]), EPERM); // x32 ioctl
        assert_eq!(run(&bpf, x86_64, 16 | X32_SYSCALL_BIT, [0; 6]), ALLOW); // not ioctl on x32
        assert_eq!(run(&bpf, x86_64, 16, [0; 6]), EPERM); // x86_64 ioctl
    }

    #[test]
    fn masked_eq_uses_value_as_mask() {
        let native = Arch::native().unwrap();
        let nr = native.syscall_nr("clone").unwrap();
        let rules = vec![Rule {
            syscall: SyscallRef::Name("clone".into()),
            conditions: vec![Condition {
                arg_index: 0,
                op: CmpOp::MaskedEq(0x7e02_0000),
                value: 0,
            }],
            action: FilterAction::Allow,
        }];
        let bpf = compile_filter(&rules, FilterAction::Errno(1), &[]).unwrap();
        let audit = native.audit();
        assert_eq!(run(&bpf, audit, nr, [0x11, 0, 0, 0, 0, 0]), ALLOW);
        assert_eq!(run(&bpf, audit, nr, [0x1000_0000, 0, 0, 0, 0, 0]), EPERM);
    }

    #[test]
    fn wide_comparisons() {
        let native = Arch::native().unwrap();
        let nr = native.syscall_nr("personality").unwrap();
        let cond = |op, value| Rule {
            syscall: SyscallRef::Name("personality".into()),
            conditions: vec![Condition {
                arg_index: 1,
                op,
                value,
            }],
            action: FilterAction::Allow,
        };
        let audit = native.audit();
        let v = 0x1_0000_0005_u64;
        for (op, below, equal, above) in [
            (CmpOp::Eq, EPERM, ALLOW, EPERM),
            (CmpOp::Ne, ALLOW, EPERM, ALLOW),
            (CmpOp::Lt, ALLOW, EPERM, EPERM),
            (CmpOp::Le, ALLOW, ALLOW, EPERM),
            (CmpOp::Gt, EPERM, EPERM, ALLOW),
            (CmpOp::Ge, EPERM, ALLOW, ALLOW),
        ] {
            let bpf = compile_filter(&[cond(op, v)], FilterAction::Errno(1), &[]).unwrap();
            let at = |x| run(&bpf, audit, nr, [0, x, 0, 0, 0, 0]);
            assert_eq!(at(5), below, "{op:?} below (high word differs)");
            assert_eq!(at(v), equal, "{op:?} equal");
            assert_eq!(at(v + 1), above, "{op:?} above");
        }
    }

    #[test]
    fn large_profiles_use_long_jumps() {
        let native = Arch::native().unwrap();
        let names: Vec<&str> = [
            "read", "write", "open", "close", "stat", "fstat", "lstat", "poll", "lseek", "mmap",
        ]
        .into_iter()
        .filter(|n| native.syscall_nr(n).is_some())
        .collect();
        let mut rules = Vec::new();
        for _ in 0..60 {
            rules.extend(deny(&names));
        }
        let bpf = compile_filter(&rules, FilterAction::Allow, &[]).unwrap();
        let nr = native.syscall_nr(names[0]).unwrap();
        assert_eq!(run(&bpf, native.audit(), nr, [0; 6]), EPERM);
    }

    #[test]
    fn names_from_other_arches_are_known() {
        assert!(syscall_name_known("mount"));
        assert!(syscall_name_known("arm_fadvise64_64") || syscall_name_known("breakpoint"));
        assert!(!syscall_name_known("not_a_syscall"));
    }

    #[test]
    fn newfstatat_resolves_on_aarch64_like_libseccomp() {
        // libseccomp: seccomp_syscall_resolve_name_arch(AARCH64, "newfstatat") == 79
        assert_eq!(Arch::Aarch64.syscall_nr("newfstatat"), Some(79));
        assert_eq!(Arch::Aarch64.syscall_nr("fstatat"), Some(79));
        // riscv64 / x86_64 already use the libseccomp spelling in `syscalls`.
        assert_eq!(Arch::Riscv64.syscall_nr("newfstatat"), Some(79));
        assert_eq!(Arch::X86_64.syscall_nr("newfstatat"), Some(262));
    }

    #[test]
    fn aarch64_allow_newfstatat_is_not_default_errno() {
        let rules = vec![Rule {
            syscall: SyscallRef::Name("newfstatat".into()),
            conditions: vec![],
            action: FilterAction::Allow,
        }];
        let bpf =
            compile_filter(&rules, FilterAction::Errno(38), &[Arch::Aarch64, Arch::Arm]).unwrap();
        let audit = Arch::Aarch64.audit();
        assert_eq!(run(&bpf, audit, 79, [0; 6]), ALLOW);
        // Unrelated syscall still hits the profile default.
        assert_eq!(run(&bpf, audit, 9999, [0; 6]), 0x0005_0000 | 38);
    }
}
