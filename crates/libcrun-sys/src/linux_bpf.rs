//! Thin wrappers around `bpf(2)` for cgroup device filters.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use rustix::io::Errno;

/// `BPF_PROG_LOAD`
const BPF_PROG_LOAD: u32 = 5;
/// `BPF_OBJ_PIN`
const BPF_OBJ_PIN: u32 = 6;
/// `BPF_OBJ_GET`
const BPF_OBJ_GET: u32 = 7;
/// `BPF_PROG_ATTACH`
const BPF_PROG_ATTACH: u32 = 8;
/// `BPF_PROG_DETACH`
const BPF_PROG_DETACH: u32 = 9;
/// `BPF_PROG_GET_FD_BY_ID` (`enum bpf_cmd`; 14 is `BPF_MAP_GET_FD_BY_ID`).
const BPF_PROG_GET_FD_BY_ID: u32 = 13;
/// `BPF_OBJ_GET_INFO_BY_FD`
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
/// `BPF_PROG_QUERY` (`enum bpf_cmd`; 17 is `BPF_RAW_TRACEPOINT_OPEN`).
const BPF_PROG_QUERY: u32 = 16;

/// `BPF_PROG_TYPE_CGROUP_DEVICE` (`linux/bpf.h`; after `SK_SKB` = 14).
const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;
/// `BPF_CGROUP_DEVICE` attach type (`linux/bpf.h`; after SK_SKB stream types).
const BPF_CGROUP_DEVICE: u32 = 6;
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
    // SAFETY: `limit` is a fully initialised rlimit passed by reference.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
    if ret == 0 {
        return;
    }
    // SAFETY: `getrlimit` only writes the current limits into `&mut limit`.
    #[allow(unsafe_code)]
    let _ = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
    limit.rlim_cur = limit.rlim_max;
    // SAFETY: `limit` is still a fully initialised rlimit; best-effort raise.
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
            // SAFETY: `fd` is a fresh fd just returned by BPF_PROG_LOAD; we take
            // sole ownership of it.
            #[allow(unsafe_code)]
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
        }
        Err(_) => {
            bump_memlock();
            if let Ok(fd) = try_load(false) {
                // SAFETY: fresh fd from the retried BPF_PROG_LOAD; sole owner.
                #[allow(unsafe_code)]
                return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
            }
        }
    }

    let err = match try_load(true) {
        Ok(fd) => {
            // SAFETY: fresh fd from the logged BPF_PROG_LOAD; sole owner.
            #[allow(unsafe_code)]
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
        }
        Err(e) => e,
    };
    let nul = log.iter().position(|&b| b == 0).unwrap_or(log.len());
    let msg = String::from_utf8_lossy(&log[..nul]).into_owned();
    Err((err, msg))
}

/// Query `BPF_CGROUP_DEVICE` program ids attached to a cgroup dirfd
/// (`BPF_PROG_QUERY`; C `libcrun_ebpf_query_cgroup_progs`).
pub fn bpf_prog_query_cgroup_device(cgroup_dirfd: RawFd) -> Result<Vec<u32>, Errno> {
    let mut size: u32 = 64;
    loop {
        let mut ids = vec![0u32; size as usize];
        let mut attr = [0u8; BPF_ATTR_SIZE];
        // `bpf_attr.query`: target_fd, attach_type, query_flags, attach_flags,
        // prog_ids, prog_cnt (linux/bpf.h).
        write_u32(&mut attr, 0, cgroup_dirfd as u32);
        write_u32(&mut attr, 4, BPF_CGROUP_DEVICE);
        write_u32(&mut attr, 8, 0);
        write_u32(&mut attr, 12, 0);
        write_u64(&mut attr, 16, ids.as_mut_ptr() as u64);
        write_u32(&mut attr, 24, size);
        match bpf(BPF_PROG_QUERY, &mut attr) {
            Ok(_) => {
                let mut n_buf = [0u8; 4];
                n_buf.copy_from_slice(&attr[24..28]);
                let n = u32::from_ne_bytes(n_buf) as usize;
                ids.truncate(n.min(ids.len()));
                return Ok(ids);
            }
            Err(e) if e == Errno::NOSPC && size < 4096 => {
                size = size.saturating_mul(2);
            }
            Err(e) => return Err(e),
        }
    }
}

fn bpf_prog_fd_by_id(id: u32) -> Result<OwnedFd, Errno> {
    let mut attr = [0u8; BPF_ATTR_SIZE];
    write_u32(&mut attr, 0, id); // prog_id
    let fd = bpf(BPF_PROG_GET_FD_BY_ID, &mut attr)?;
    // SAFETY: fresh fd from BPF_PROG_GET_FD_BY_ID; we take sole ownership.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn bpf_prog_detach_cgroup_device(prog: &OwnedFd, cgroup_dirfd: RawFd) -> Result<(), Errno> {
    let mut attr = [0u8; BPF_ATTR_SIZE];
    write_u32(&mut attr, 0, cgroup_dirfd as u32); // target_fd
    write_u32(&mut attr, 4, prog.as_raw_fd() as u32); // attach_bpf_fd
    write_u32(&mut attr, 8, BPF_CGROUP_DEVICE); // attach_type
    bpf(BPF_PROG_DETACH, &mut attr).map(|_| ())
}

/// Whether `/sys/fs/bpf` is mounted as a BPF filesystem (C `has_bpf_fs`).
pub fn has_bpf_fs() -> bool {
    use std::mem::MaybeUninit;
    let mut buf = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `statfs` writes into `buf`; path is a valid C string.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::statfs(c"/sys/fs/bpf".as_ptr(), buf.as_mut_ptr()) };
    if ret != 0 {
        return false;
    }
    // SAFETY: statfs returned 0 above, so `buf` is fully initialised.
    #[allow(unsafe_code)]
    let st = unsafe { buf.assume_init() };
    // linux/magic.h `BPF_FS_MAGIC` = 0xcafe4a11
    st.f_type == 0xcafe_4a11
}

/// Pin a loaded BPF object to `path` (`BPF_OBJ_PIN`; C `libcrun_ebpf_load` pin).
pub fn bpf_obj_pin(prog: &OwnedFd, path: &std::path::Path) -> Result<(), Errno> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| Errno::INVAL)?;
    let mut attr = [0u8; BPF_ATTR_SIZE];
    // `bpf_attr` for OBJ_PIN: pathname, bpf_fd (linux/bpf.h).
    write_u64(&mut attr, 0, c_path.as_ptr() as u64);
    write_u32(&mut attr, 8, prog.as_raw_fd() as u32);
    bpf(BPF_OBJ_PIN, &mut attr).map(|_| ())
}

/// Open a pinned BPF object (`BPF_OBJ_GET`; C `libcrun_ebpf_read_program`).
pub fn bpf_obj_get(path: &std::path::Path) -> Result<OwnedFd, Errno> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| Errno::INVAL)?;
    let mut attr = [0u8; BPF_ATTR_SIZE];
    write_u64(&mut attr, 0, c_path.as_ptr() as u64);
    let fd = bpf(BPF_OBJ_GET, &mut attr)?;
    // SAFETY: fresh fd from BPF_OBJ_GET; we take sole ownership.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[off..off + 4]);
    u32::from_ne_bytes(b)
}

/// Read the kernel-translated instruction bytes for a loaded program
/// (`BPF_OBJ_GET_INFO_BY_FD` + `xlated_prog_insns`; C `libcrun_ebpf_read_program`).
pub fn bpf_prog_xlated_bytes(prog: &OwnedFd) -> Result<Vec<u8>, Errno> {
    // `struct bpf_prog_info` is growing; a 512-byte buffer covers current uapi.
    let mut info = [0u8; 512];
    let mut attr = [0u8; BPF_ATTR_SIZE];
    write_u32(&mut attr, 0, prog.as_raw_fd() as u32);
    write_u32(&mut attr, 4, info.len() as u32);
    write_u64(&mut attr, 8, info.as_mut_ptr() as u64);
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;

    // Offsets from linux/bpf.h `struct bpf_prog_info`:
    // jited_prog_len @16, xlated_prog_len @20, xlated_prog_insns @32.
    let xlated_len = read_u32(&info, 20) as usize;
    if xlated_len == 0 {
        return Ok(Vec::new());
    }
    let mut buffer = vec![0u8; xlated_len];
    info.fill(0);
    write_u32(&mut info, 20, xlated_len as u32);
    write_u64(&mut info, 32, buffer.as_mut_ptr() as u64);

    attr.fill(0);
    write_u32(&mut attr, 0, prog.as_raw_fd() as u32);
    write_u32(&mut attr, 4, info.len() as u32);
    write_u64(&mut attr, 8, info.as_mut_ptr() as u64);
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    Ok(buffer)
}

/// Attach a loaded program to a cgroup directory fd (`BPF_F_ALLOW_MULTI`).
///
/// Matches C `ebpf_attach_program`: attach the new program, then detach any
/// programs that were already installed on the cgroup.
pub fn bpf_prog_attach_cgroup_device(prog: &OwnedFd, cgroup_dirfd: RawFd) -> Result<(), Errno> {
    let existing = bpf_prog_query_cgroup_device(cgroup_dirfd).unwrap_or_default();

    let mut attr = [0u8; BPF_ATTR_SIZE];
    write_u32(&mut attr, 0, cgroup_dirfd as u32); // target_fd
    write_u32(&mut attr, 4, prog.as_raw_fd() as u32); // attach_bpf_fd
    write_u32(&mut attr, 8, BPF_CGROUP_DEVICE); // attach_type
    write_u32(&mut attr, 12, BPF_F_ALLOW_MULTI); // attach_flags
    bpf(BPF_PROG_ATTACH, &mut attr).map(|_| ())?;

    for id in existing {
        match bpf_prog_fd_by_id(id) {
            Ok(old) => {
                let _ = bpf_prog_detach_cgroup_device(&old, cgroup_dirfd);
            }
            Err(e) if e == Errno::NOENT => {}
            Err(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values from `enum bpf_cmd` / `enum bpf_attach_type` / `enum bpf_prog_type`
    /// in `linux/bpf.h`. A wrong number issues a different syscall command.
    #[test]
    fn command_numbers_match_kernel_uapi() {
        assert_eq!(BPF_PROG_LOAD, 5);
        assert_eq!(BPF_OBJ_PIN, 6);
        assert_eq!(BPF_OBJ_GET, 7);
        assert_eq!(BPF_PROG_ATTACH, 8);
        assert_eq!(BPF_PROG_DETACH, 9);
        assert_eq!(BPF_PROG_GET_FD_BY_ID, 13);
        assert_eq!(BPF_OBJ_GET_INFO_BY_FD, 15);
        assert_eq!(BPF_PROG_QUERY, 16);
        assert_eq!(BPF_CGROUP_DEVICE, 6);
        assert_eq!(BPF_PROG_TYPE_CGROUP_DEVICE, 15);
    }
}
