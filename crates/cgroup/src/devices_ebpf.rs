//! cgroup v2 device filter via eBPF (C `create_dev_bpf` / `libcrun_ebpf_load`).

use std::os::fd::AsRawFd;
use std::path::Path;
#[cfg(feature = "systemd")]
use std::path::PathBuf;

use crun_oci_spec::LinuxDeviceCgroup;
use libcrun_sys::{BpfInsn, bpf_prog_attach_cgroup_device, bpf_prog_load_cgroup_device};
#[cfg(feature = "systemd")]
use libcrun_sys::{bpf_obj_get, bpf_obj_pin, bpf_prog_query_cgroup_device, bpf_prog_xlated_bytes};

use crate::mode::CgroupError;

/// C `SYS_FS_BPF`.
#[cfg(feature = "systemd")]
pub const SYS_FS_BPF: &str = "/sys/fs/bpf";

// Instruction class / size / mode bits (linux/bpf_common.h).
const BPF_LDX: u8 = 0x01;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;
const BPF_W: u8 = 0x00;
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
const BPF_MEM: u8 = 0x60;
const BPF_MOV: u8 = 0xb0;
const BPF_AND: u8 = 0x50;
const BPF_RSH: u8 = 0x70;
const BPF_JEQ: u8 = 0x10;
const BPF_JNE: u8 = 0x50;
const BPF_EXIT: u8 = 0x90;

const BPF_REG_0: u8 = 0;
const BPF_REG_1: u8 = 1;
const BPF_REG_2: u8 = 2;
const BPF_REG_3: u8 = 3;
const BPF_REG_4: u8 = 4;
const BPF_REG_5: u8 = 5;

// linux/bpf.h `enum bpf_devcg_dev_type` / `enum bpf_devcg_acc_type`.
const BPF_DEVCG_DEV_BLOCK: i32 = 1 << 0;
const BPF_DEVCG_DEV_CHAR: i32 = 1 << 1;
const BPF_DEVCG_ACC_MKNOD: i32 = 1 << 0;
const BPF_DEVCG_ACC_READ: i32 = 1 << 1;
const BPF_DEVCG_ACC_WRITE: i32 = 1 << 2;

const HAS_WILDCARD: u32 = 1;

struct DefaultDev {
    type_ch: char,
    major: i32,
    minor: i32,
    access: &'static str,
}

/// C `default_devices[]` (trailing sentinel omitted).
const DEFAULT_DEVICES: &[DefaultDev] = &[
    DefaultDev {
        type_ch: 'c',
        major: -1,
        minor: -1,
        access: "m",
    },
    DefaultDev {
        type_ch: 'b',
        major: -1,
        minor: -1,
        access: "m",
    },
    DefaultDev {
        type_ch: 'c',
        major: 1,
        minor: 3,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 1,
        minor: 8,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 1,
        minor: 7,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 5,
        minor: 0,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 1,
        minor: 5,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 1,
        minor: 9,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 5,
        minor: 1,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 136,
        minor: -1,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 5,
        minor: 2,
        access: "rwm",
    },
    DefaultDev {
        type_ch: 'c',
        major: 10,
        minor: 200,
        access: "rwm",
    },
];

struct Program {
    insns: Vec<BpfInsn>,
    private: u32,
}

impl Program {
    fn new(cap: usize) -> Self {
        Self {
            insns: Vec::with_capacity(cap / std::mem::size_of::<BpfInsn>().max(1)),
            private: 0,
        }
    }

    fn append(&mut self, insns: &[BpfInsn]) {
        self.insns.extend_from_slice(insns);
    }
}

fn init_dev(program: &mut Program) {
    // type -> R2; access -> R3; major -> R4; minor -> R5 (from systemd / C).
    program.append(&[
        BpfInsn::new(BPF_LDX | BPF_SIZE_W | BPF_MEM, BPF_REG_2, BPF_REG_1, 0, 0),
        BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, BPF_REG_2, 0, 0, 0xffff),
        BpfInsn::new(BPF_LDX | BPF_SIZE_W | BPF_MEM, BPF_REG_3, BPF_REG_1, 0, 0),
        BpfInsn::new(BPF_ALU | BPF_RSH | BPF_K, BPF_REG_3, 0, 0, 16),
        BpfInsn::new(BPF_LDX | BPF_SIZE_W | BPF_MEM, BPF_REG_4, BPF_REG_1, 4, 0),
        BpfInsn::new(BPF_LDX | BPF_SIZE_W | BPF_MEM, BPF_REG_5, BPF_REG_1, 8, 0),
    ]);
}

const BPF_SIZE_W: u8 = BPF_W;

fn append_dev(
    program: &mut Program,
    access: &str,
    type_ch: char,
    major: i32,
    minor: i32,
    accept: bool,
) {
    if program.private & HAS_WILDCARD != 0 {
        return;
    }

    let bpf_type = if type_ch == 'b' {
        BPF_DEVCG_DEV_BLOCK
    } else {
        BPF_DEVCG_DEV_CHAR
    };
    let has_type = type_ch != 'a';
    let has_major = major >= 0;
    let has_minor = minor >= 0;

    let mut bpf_access = 0i32;
    for c in access.chars() {
        match c {
            'r' => bpf_access |= BPF_DEVCG_ACC_READ,
            'w' => bpf_access |= BPF_DEVCG_ACC_WRITE,
            'm' => bpf_access |= BPF_DEVCG_ACC_MKNOD,
            _ => {}
        }
    }
    let has_access = bpf_access != (BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE | BPF_DEVCG_ACC_MKNOD);

    let mut number_instructions = i16::from(has_type)
        + if has_access { 3 } else { 0 }
        + i16::from(has_major)
        + i16::from(has_minor)
        + 1;

    if has_type {
        program.append(&[BpfInsn::new(
            BPF_JMP | BPF_JNE | BPF_K,
            BPF_REG_2,
            0,
            number_instructions,
            bpf_type,
        )]);
        number_instructions -= 1;
    }
    if has_access {
        let jmp = if accept {
            BpfInsn::new(
                BPF_JMP | BPF_JNE | BPF_X,
                BPF_REG_1,
                BPF_REG_3,
                number_instructions - 2,
                0,
            )
        } else {
            BpfInsn::new(
                BPF_JMP | BPF_JEQ | BPF_K,
                BPF_REG_1,
                0,
                number_instructions - 2,
                0,
            )
        };
        program.append(&[
            BpfInsn::new(BPF_ALU | BPF_MOV | BPF_X, BPF_REG_1, BPF_REG_3, 0, 0),
            BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, BPF_REG_1, 0, 0, bpf_access),
            jmp,
        ]);
        number_instructions -= 3;
    }
    if has_major {
        program.append(&[BpfInsn::new(
            BPF_JMP | BPF_JNE | BPF_K,
            BPF_REG_4,
            0,
            number_instructions,
            major,
        )]);
        number_instructions -= 1;
    }
    if has_minor {
        program.append(&[BpfInsn::new(
            BPF_JMP | BPF_JNE | BPF_K,
            BPF_REG_5,
            0,
            number_instructions,
            minor,
        )]);
        let _ = number_instructions;
    }

    if !has_type && !has_access && !has_major && !has_minor {
        program.private |= HAS_WILDCARD;
    }

    program.append(&[
        BpfInsn::new(
            BPF_ALU64 | BPF_MOV | BPF_K,
            BPF_REG_0,
            0,
            0,
            i32::from(accept),
        ),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ]);
}

fn complete_dev(program: &mut Program) {
    if program.private & HAS_WILDCARD != 0 {
        return;
    }
    program.append(&[
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ]);
}

fn build_program(devs: &[LinuxDeviceCgroup]) -> Program {
    let mut program = Program::new(2048);
    init_dev(&mut program);

    // C appends default_devices in reverse, then OCI rules in reverse.
    for d in DEFAULT_DEVICES.iter().rev() {
        append_dev(&mut program, d.access, d.type_ch, d.major, d.minor, true);
    }
    for d in devs.iter().rev() {
        let type_ch = d
            .r#type
            .as_deref()
            .and_then(|s| s.chars().next())
            .unwrap_or('a');
        let major = d.major.map(|m| m as i32).unwrap_or(-1);
        let minor = d.minor.map(|m| m as i32).unwrap_or(-1);
        let access = d.access.as_deref().unwrap_or("");
        let accept = d.allow.unwrap_or(false);
        append_dev(&mut program, access, type_ch, major, minor, accept);
    }
    complete_dev(&mut program);
    program
}

/// Install the device eBPF program on a cgroup v2 directory.
pub fn write_devices_resources_v2(
    cgroup_dir: &Path,
    devices: &[LinuxDeviceCgroup],
) -> Result<(), CgroupError> {
    let program = build_program(devices);
    let prog = bpf_prog_load_cgroup_device(&program.insns).map_err(|(e, log)| {
        let msg = crun_utils::errno_message(e.raw_os_error());
        if log.is_empty() {
            CgroupError::Message(format!("bpf create: {msg}"))
        } else {
            CgroupError::Message(format!("bpf create `{log}`: {msg}"))
        }
    })?;

    // C opens the cgroup with O_PATH|O_CLOEXEC for attach.
    let dir = libcrun_sys::rustix::fs::open(
        cgroup_dir,
        libcrun_sys::rustix::fs::OFlags::PATH
            | libcrun_sys::rustix::fs::OFlags::DIRECTORY
            | libcrun_sys::rustix::fs::OFlags::CLOEXEC,
        libcrun_sys::rustix::fs::Mode::empty(),
    )
    .map_err(|e| {
        CgroupError::Message(format!(
            "open `{}`: {}",
            cgroup_dir.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    bpf_prog_attach_cgroup_device(&prog, dir.as_raw_fd()).map_err(|e| {
        CgroupError::Message(format!(
            "bpf attach: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

/// Apply device rules, matching C skip-on-error when only allow rules are present.
///
/// Hosts that can load but not attach `BPF_CGROUP_DEVICE` (seen on some
/// nested/VM kernels) are treated as eBPF-unavailable: allow-only configs
/// succeed, deny rules still error so callers know filtering is inactive.
pub fn apply_devices_v2(
    cgroup_dir: &Path,
    devices: Option<&[LinuxDeviceCgroup]>,
) -> Result<(), CgroupError> {
    let Some(devs) = devices else {
        return Ok(());
    };
    if devs.is_empty() {
        return Ok(());
    }
    match write_devices_resources_v2(cgroup_dir, devs) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Match C: ignore eBPF install failures when the config has only
            // allow rules (filtering unavailable is soft). Deny rules must
            // surface the error so callers know enforcement is inactive.
            let has_deny = devs.iter().any(|d| d.allow == Some(false));
            if has_deny { Err(e) } else { Ok(()) }
        }
    }
}

/// Whether `/sys/fs/bpf` is a BPF filesystem (C `has_bpf_fs`).
#[cfg(feature = "systemd")]
pub fn has_bpf_fs() -> bool {
    libcrun_sys::has_bpf_fs()
}

/// Confirm systemd attached at least one `BPF_CGROUP_DEVICE` program on the
/// scope cgroup (C `verify_ebpf_device_filter_installed`).
#[cfg(feature = "systemd")]
pub fn verify_ebpf_device_filter_installed(cgroup_path: &str) -> Result<(), CgroupError> {
    use libcrun_sys::rustix::fs::{Mode, OFlags, open};

    let trimmed = cgroup_path.trim_start_matches('/');
    let full = Path::new(crate::mode::CGROUP_ROOT).join(trimmed);
    let full_s = full.display().to_string();
    let dir = open(
        &full,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        CgroupError::Message(format!(
            "open `{full_s}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let progs = bpf_prog_query_cgroup_device(dir.as_raw_fd()).map_err(|e| {
        CgroupError::Message(format!(
            "bpf query: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    if progs.is_empty() {
        return Err(CgroupError::Message(format!(
            "systemd failed to install eBPF device filter on cgroup `{full_s}`"
        )));
    }
    Ok(())
}

/// Pin path for a systemd scope (C `bpfprog_path_from_scope`).
#[cfg(feature = "systemd")]
pub fn bpfprog_path_from_scope(scope: &str) -> PathBuf {
    let flat: String = scope
        .chars()
        .map(|c| if c == '.' { '_' } else { c })
        .collect();
    Path::new(SYS_FS_BPF).join("crun").join(flat)
}

/// Best-effort unlink of a systemd-scoped BPF pin (C destroy path).
#[cfg(feature = "systemd")]
pub fn unlink_bpfprog_for_scope(scope: &str) {
    if scope.is_empty() {
        return;
    }
    let _ = std::fs::remove_file(bpfprog_path_from_scope(scope));
}

#[cfg(feature = "systemd")]
fn program_insns_bytes(insns: &[BpfInsn]) -> Vec<u8> {
    let mut out = Vec::with_capacity(std::mem::size_of_val(insns));
    for insn in insns {
        out.push(insn.code);
        out.push(insn.regs);
        out.extend_from_slice(&insn.off.to_ne_bytes());
        out.extend_from_slice(&insn.imm.to_ne_bytes());
    }
    out
}

#[cfg(feature = "systemd")]
fn read_pinned_xlated(path: &Path) -> Result<Vec<u8>, CgroupError> {
    let prog = bpf_obj_get(path).map_err(|e| {
        CgroupError::Message(format!(
            "bpf get `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    bpf_prog_xlated_bytes(&prog).map_err(|e| {
        CgroupError::Message(format!(
            "bpf get info `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(feature = "systemd")]
fn load_and_read_xlated(insns: &[BpfInsn], pin: &Path) -> Result<Vec<u8>, CgroupError> {
    let _ = std::fs::remove_file(pin);
    let prog = bpf_prog_load_cgroup_device(insns).map_err(|(e, log)| {
        let msg = crun_utils::errno_message(e.raw_os_error());
        if log.is_empty() {
            CgroupError::Message(format!("bpf create: {msg}"))
        } else {
            CgroupError::Message(format!("bpf create `{log}`: {msg}"))
        }
    })?;
    bpf_obj_pin(&prog, pin).map_err(|e| {
        CgroupError::Message(format!(
            "bpf pin to `{}`: {}",
            pin.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    let bytes = read_pinned_xlated(pin);
    let _ = std::fs::remove_file(pin);
    bytes
}

/// True when the device list matches the pinned systemd BPFProgram (C
/// `libcrun_ebpf_cmp_programs` path inside `add_bpf_program` update).
///
/// Returns `Ok(true)` when unchanged, `Ok(false)` when different (caller must
/// error — systemd cannot replace `BPFProgram`). Missing pin → `Ok(false)`.
#[cfg(feature = "systemd")]
pub fn systemd_bpf_devices_unchanged(
    scope: &str,
    devices: &[LinuxDeviceCgroup],
) -> Result<bool, CgroupError> {
    let path = bpfprog_path_from_scope(scope);
    let loaded = match read_pinned_xlated(&path) {
        Ok(b) => b,
        Err(_) => return Ok(false),
    };
    let program = build_program(devices);
    let raw = program_insns_bytes(&program.insns);
    if raw == loaded {
        return Ok(true);
    }
    // Some arches rewrite the program on load; compare xlated vs xlated (C).
    let tmp = Path::new(SYS_FS_BPF)
        .join("crun")
        .join(std::process::id().to_string());
    let new_xlated = load_and_read_xlated(&program.insns, &tmp)?;
    Ok(new_xlated == loaded)
}

/// Pin a device eBPF program for systemd `BPFProgram=` (C `add_bpf_program`).
///
/// Loads and pins under `/sys/fs/bpf/crun/<flat_scope>` without attaching;
/// systemd attaches via the `BPFProgram` property. Returns the pin path.
#[cfg(feature = "systemd")]
pub fn pin_devices_program_for_systemd(
    scope: &str,
    devices: &[LinuxDeviceCgroup],
) -> Result<PathBuf, CgroupError> {
    if !has_bpf_fs() {
        return Err(CgroupError::Message("BPF filesystem not available".into()));
    }
    // C `CRUN_BPF_DIR` = `SYS_FS_BPF "/crun"`.
    let crun_bpf_dir = Path::new(SYS_FS_BPF).join("crun");
    std::fs::create_dir_all(&crun_bpf_dir).map_err(|e| {
        CgroupError::Message(format!(
            "mkdir `{}`: {}",
            crun_bpf_dir.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;

    let path = bpfprog_path_from_scope(scope);
    let _ = std::fs::remove_file(&path);

    let program = build_program(devices);
    let prog = bpf_prog_load_cgroup_device(&program.insns).map_err(|(e, log)| {
        let msg = crun_utils::errno_message(e.raw_os_error());
        if log.is_empty() {
            CgroupError::Message(format!("bpf create: {msg}"))
        } else {
            CgroupError::Message(format!("bpf create `{log}`: {msg}"))
        }
    })?;
    bpf_obj_pin(&prog, &path).map_err(|e| {
        CgroupError::Message(format!(
            "bpf pin to `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(path)
}

/// Format one systemd `DeviceAllow` device string (C `append_device_allow`).
#[cfg(feature = "systemd")]
pub fn device_allow_name(type_ch: char, major: i32, minor: i32) -> Option<String> {
    const WILDCARD: i32 = -1;
    if major == WILDCARD && minor != WILDCARD {
        // C warns and ignores wildcard-major + concrete-minor.
        return None;
    }
    let kind = if type_ch == 'b' { "block" } else { "char" };
    Some(if major == WILDCARD && minor == WILDCARD {
        format!("{kind}-*")
    } else if minor == WILDCARD {
        format!("{kind}-{major}")
    } else {
        format!("/dev/{kind}/{major}:{minor}")
    })
}

/// Default devices used for systemd `DeviceAllow` (C `get_default_devices`).
#[cfg(feature = "systemd")]
pub fn default_device_allows() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for d in DEFAULT_DEVICES {
        if let Some(name) = device_allow_name(d.type_ch, d.major, d.minor) {
            out.push((name, d.access.to_string()));
        }
    }
    out
}
