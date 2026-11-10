//! Thin wrappers around `bpf(2)` for cgroup device filters.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use rustix::io::Errno;

/// `BPF_PROG_LOAD`
const BPF_PROG_LOAD: u32 = 5;
/// `BPF_PROG_ATTACH`
const BPF_PROG_ATTACH: u32 = 8;

/// `BPF_PROG_TYPE_CGROUP_DEVICE`
const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 14;
/// `BPF_CGROUP_DEVICE`
const BPF_CGROUP_DEVICE: u32 = 4;
/// `BPF_F_ALLOW_MULTI` — `(1 << 1)` (not `ALLOW_OVERRIDE` which is `1 << 0`).
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;

/// Kernel `union bpf_attr` is large; pass a full zeroed buffer like C.
const BPF_ATTR_SIZE: usize = 128;

/// One eBPF instruction (`struct bpf_insn`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (dst & 0xf) | ((src & 0xf) << 4),
            off,
            imm,
        }
    }
}

fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

fn bpf(cmd: u32, attr: &mut [u8]) -> Result<i32, Errno> {
    // SAFETY: attr is a valid bpf_attr-sized buffer for `cmd`.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd as libc::c_long,
            attr.as_mut_ptr(),
            attr.len() as libc::c_ulong,
        )
    };
    if ret < 0 {
        Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL),
        ))
    } else {
        Ok(ret as i32)
    }
}

fn bump_memlock() {
    let mut limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    #[allow(unsafe_code)]
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
    if ret == 0 {
        return;
    }
    #[allow(unsafe_code)]
    let _ = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
    limit.rlim_cur = limit.rlim_max;
    #[allow(unsafe_code)]
    let _ = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
}

/// Load a `BPF_PROG_TYPE_CGROUP_DEVICE` program. Returns an owned fd.
pub fn bpf_prog_load_cgroup_device(insns: &[BpfInsn]) -> Result<OwnedFd, (Errno, String)> {
    let license = b"GPL\0";
    let mut log = vec![0u8; 65536];

    let mut try_load = |with_log: bool| -> Result<i32, Errno> {
        let mut attr = [0u8; BPF_ATTR_SIZE];
        // Layout matches linux/bpf.h BPF_PROG_LOAD fields.
        write_u32(&mut attr, 0, BPF_PROG_TYPE_CGROUP_DEVICE);
        write_u32(&mut attr, 4, insns.len() as u32);
        write_u64(&mut attr, 8, insns.as_ptr() as u64);
        write_u64(&mut attr, 16, license.as_ptr() as u64);
        if with_log {
            write_u32(&mut attr, 24, 1); // log_level
            write_u32(&mut attr, 28, log.len() as u32);
            write_u64(&mut attr, 32, log.as_mut_ptr() as u64);
        }
        bpf(BPF_PROG_LOAD, &mut attr)
    };

    match try_load(false) {
        Ok(fd) => {
            #[allow(unsafe_code)]
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
        }
        Err(_) => {
            bump_memlock();
            if let Ok(fd) = try_load(false) {
                #[allow(unsafe_code)]
                return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
            }
        }
    }

    let err = match try_load(true) {
        Ok(fd) => {
            #[allow(unsafe_code)]
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
        }
        Err(e) => e,
    };
    let nul = log.iter().position(|&b| b == 0).unwrap_or(log.len());
    let msg = String::from_utf8_lossy(&log[..nul]).into_owned();
    Err((err, msg))
}

/// Attach a loaded program to a cgroup directory fd (`BPF_F_ALLOW_MULTI`).
pub fn bpf_prog_attach_cgroup_device(prog: &OwnedFd, cgroup_dirfd: RawFd) -> Result<(), Errno> {
    let mut attr = [0u8; BPF_ATTR_SIZE];
    write_u32(&mut attr, 0, cgroup_dirfd as u32); // target_fd
    write_u32(&mut attr, 4, prog.as_raw_fd() as u32); // attach_bpf_fd
    write_u32(&mut attr, 8, BPF_CGROUP_DEVICE); // attach_type
    write_u32(&mut attr, 12, BPF_F_ALLOW_MULTI); // attach_flags
    bpf(BPF_PROG_ATTACH, &mut attr).map(|_| ())
}
