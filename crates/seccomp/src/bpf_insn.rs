//! Classic BPF instruction helpers for seccomp filters.
//!
//! Adapted from the Apache-2.0 OR BSD-3-Clause `seccompiler` crate
//! (Amazon / rust-vmm), extended for crun's multi-action OCI filters.

#![allow(dead_code)]

/// Classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

pub type BpfProgram = Vec<SockFilter>;

pub const ARG_NUMBER_MAX: u8 = 5;
pub const CONDITION_MAX_LEN: u8 = 6;
pub const BPF_MAX_LEN: usize = 4096;

pub const SECCOMP_DATA_NR_OFFSET: u8 = 0;
pub const SECCOMP_DATA_ARCH_OFFSET: u8 = 4;
pub const SECCOMP_DATA_ARGS_OFFSET: u8 = 16;
pub const SECCOMP_DATA_ARG_SIZE: u8 = 8;

pub const BPF_LD: u16 = 0x00;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_W: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_AND: u16 = 0x50;
pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_JGT: u16 = 0x20;
pub const BPF_JGE: u16 = 0x30;
pub const BPF_K: u16 = 0x00;

/// `AUDIT_ARCH_X86_64`
pub const AUDIT_ARCH_X86_64: u32 = 62 | 0x8000_0000 | 0x4000_0000;
/// `AUDIT_ARCH_AARCH64`
pub const AUDIT_ARCH_AARCH64: u32 = 183 | 0x8000_0000 | 0x4000_0000;
/// `AUDIT_ARCH_RISCV64`
pub const AUDIT_ARCH_RISCV64: u32 = 243 | 0x8000_0000 | 0x4000_0000;
/// `AUDIT_ARCH_I386` / `SCMP_ARCH_X86`
pub const AUDIT_ARCH_X86: u32 = 3 | 0x4000_0000;
/// libseccomp `SCMP_ARCH_X32` (`AUDIT_ARCH_X86_64 | 0x10000000`)
pub const AUDIT_ARCH_X32: u32 = AUDIT_ARCH_X86_64 | 0x1000_0000;

#[inline]
pub fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

#[inline]
pub fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Serialize BPF instructions to the byte layout `seccomp(2)` expects.
pub fn program_to_bytes(prog: &[SockFilter]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prog.len() * 8);
    for insn in prog {
        out.extend_from_slice(&insn.code.to_ne_bytes());
        out.push(insn.jt);
        out.push(insn.jf);
        out.extend_from_slice(&insn.k.to_ne_bytes());
    }
    out
}
