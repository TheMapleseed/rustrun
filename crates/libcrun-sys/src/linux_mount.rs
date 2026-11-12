//! `open_tree` / `mount_setattr` wrappers (not yet in rustix).

use std::ffi::CString;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use rustix::io::Errno;

/// `OPEN_TREE_CLONE`
pub const OPEN_TREE_CLONE: u32 = 1;
/// `OPEN_TREE_NAMESPACE` — attach a detached mount namespace (Linux 6.15+).
pub const OPEN_TREE_NAMESPACE: u32 = 2;
/// `OPEN_TREE_CLOEXEC`
pub const OPEN_TREE_CLOEXEC: u32 = libc::O_CLOEXEC as u32;
/// `AT_NO_AUTOMOUNT`
pub const AT_NO_AUTOMOUNT: u32 = 0x800;
/// `AT_EMPTY_PATH`
pub const AT_EMPTY_PATH: u32 = 0x1000;
/// `AT_RECURSIVE`
pub const AT_RECURSIVE: u32 = 0x8000;
/// `AT_SYMLINK_NOFOLLOW`
pub const AT_SYMLINK_NOFOLLOW: u32 = libc::AT_SYMLINK_NOFOLLOW as u32;

/// `MOUNT_ATTR_RDONLY`
pub const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
/// `MOUNT_ATTR_NOSUID`
pub const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
/// `MOUNT_ATTR_NODEV`
pub const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
/// `MOUNT_ATTR_NOEXEC`
pub const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
/// `MOUNT_ATTR__ATIME` (mask)
pub const MOUNT_ATTR_ATIME: u64 = 0x0000_0070;
/// `MOUNT_ATTR_NOATIME`
pub const MOUNT_ATTR_NOATIME: u64 = 0x0000_0010;
/// `MOUNT_ATTR_STRICTATIME`
pub const MOUNT_ATTR_STRICTATIME: u64 = 0x0000_0020;
/// `MOUNT_ATTR_RELATIME` (UAPI value 0 within `MOUNT_ATTR__ATIME`)
pub const MOUNT_ATTR_RELATIME: u64 = 0x0000_0000;
/// `MOUNT_ATTR_NODIRATIME`
pub const MOUNT_ATTR_NODIRATIME: u64 = 0x0000_0080;
/// `MOUNT_ATTR_IDMAP`
pub const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
/// `MOUNT_ATTR_NOSYMFOLLOW`
pub const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MountAttr {
    pub attr_set: u64,
    pub attr_clr: u64,
    pub propagation: u64,
    pub userns_fd: u64,
}

fn errno_last() -> Errno {
    Errno::from_raw_os_error(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL),
    )
}

/// `open_tree(dirfd, path, flags)` — returns a cloned mount fd.
pub fn open_tree(dirfd: Option<BorrowedFd<'_>>, path: &str, flags: u32) -> Result<OwnedFd, Errno> {
    let c_path = CString::new(path).map_err(|_| Errno::INVAL)?;
    let dfd = dirfd.map(|f| f.as_raw_fd()).unwrap_or(libc::AT_FDCWD);
    // SAFETY: open_tree syscall with NUL-terminated path.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            dfd,
            c_path.as_ptr(),
            flags as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(errno_last());
    }
    // SAFETY: fresh owned fd from the kernel.
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
}

/// `LSMT_ROOT` — list mounts from the caller's mount namespace root.
pub const LSMT_ROOT: u64 = u64::MAX;
/// `STATMOUNT_MNT_ROOT` (UAPI).
pub const STATMOUNT_MNT_ROOT: u64 = 0x0000_0008;
/// `STATMOUNT_MNT_POINT` (UAPI).
pub const STATMOUNT_MNT_POINT: u64 = 0x0000_0010;
/// `STATMOUNT_FS_TYPE` (UAPI).
pub const STATMOUNT_FS_TYPE: u64 = 0x0000_0020;

/// asm-generic `__NR_listmount` (not yet in libc on all arches).
const SYS_LISTMOUNT: libc::c_long = 458;
/// asm-generic `__NR_statmount`.
const SYS_STATMOUNT: libc::c_long = 457;

/// Kernel `struct mnt_id_req` for `listmount` / `statmount`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MntIdReq {
    pub size: u32,
    pub spare: u32,
    pub mnt_id: u64,
    pub param: u64,
    pub mnt_ns_id: u64,
}

/// Kernel `struct statmount` fixed header (`str[]` follows `__spare2`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StatmountHdr {
    pub size: u32,
    pub mnt_opts: u32,
    pub mask: u64,
    pub sb_dev_major: u32,
    pub sb_dev_minor: u32,
    pub sb_magic: u64,
    pub sb_flags: u32,
    pub fs_type: u32,
    pub mnt_id: u64,
    pub mnt_parent_id: u64,
    pub mnt_id_old: u32,
    pub mnt_parent_id_old: u32,
    pub mnt_attr: u64,
    pub mnt_propagation: u64,
    pub mnt_peer_group: u64,
    pub mnt_master: u64,
    pub propagate_from: u64,
    pub mnt_root: u32,
    pub mnt_point: u32,
    pub mnt_ns_id: u64,
    pub spare2: [u64; 49],
}

impl Default for StatmountHdr {
    fn default() -> Self {
        Self {
            size: 0,
            mnt_opts: 0,
            mask: 0,
            sb_dev_major: 0,
            sb_dev_minor: 0,
            sb_magic: 0,
            sb_flags: 0,
            fs_type: 0,
            mnt_id: 0,
            mnt_parent_id: 0,
            mnt_id_old: 0,
            mnt_parent_id_old: 0,
            mnt_attr: 0,
            mnt_propagation: 0,
            mnt_peer_group: 0,
            mnt_master: 0,
            propagate_from: 0,
            mnt_root: 0,
            mnt_point: 0,
            mnt_ns_id: 0,
            spare2: [0; 49],
        }
    }
}

fn read_u32_ne(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_ne(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 8)?;
    Some(u64::from_ne_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn cstr_from(buf: &[u8], off: usize) -> Option<&str> {
    let slice = buf.get(off..)?;
    let end = slice.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&slice[..end]).ok()
}

/// Parse `statmount` buffer into (`mask`, `mnt_root` string, `mnt_point` string).
pub fn statmount_root_point(buf: &[u8]) -> Option<(u64, &str, &str)> {
    // Offsets match `struct statmount` UAPI (before `str[]`):
    // mask@8, mnt_root@104, mnt_point@108; `str` starts after `__spare2[49]`.
    let mask = read_u64_ne(buf, 8)?;
    let mnt_root_off = read_u32_ne(buf, 104)? as usize;
    let mnt_point_off = read_u32_ne(buf, 108)? as usize;
    let str_base = std::mem::size_of::<StatmountHdr>();
    let root = cstr_from(buf, str_base + mnt_root_off)?;
    let point = cstr_from(buf, str_base + mnt_point_off)?;
    Some((mask, root, point))
}

/// `listmount(2)` — appends mount ids into `ids`; returns how many were written.
pub fn listmount(req: &MntIdReq, ids: &mut [u64]) -> Result<usize, Errno> {
    // SAFETY: listmount with caller-owned req and buffer.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            SYS_LISTMOUNT,
            req as *const MntIdReq,
            ids.as_mut_ptr(),
            ids.len(),
            0u32,
        )
    };
    if ret < 0 {
        Err(errno_last())
    } else {
        Ok(ret as usize)
    }
}

/// `statmount(2)` — fills `buf` (must be large enough for header + strings).
pub fn statmount(req: &MntIdReq, buf: &mut [u8]) -> Result<(), Errno> {
    // SAFETY: statmount with caller-owned req and buffer.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            SYS_STATMOUNT,
            req as *const MntIdReq,
            buf.as_mut_ptr(),
            buf.len(),
            0u32,
        )
    };
    if ret < 0 {
        Err(errno_last())
    } else {
        Ok(())
    }
}

/// `mount_setattr(fd, "", AT_EMPTY_PATH [| AT_RECURSIVE], attr)`.
pub fn mount_setattr(fd: BorrowedFd<'_>, recursive: bool, attr: &MountAttr) -> Result<(), Errno> {
    let empty = CString::new("").map_err(|_| Errno::INVAL)?;
    let mut flags = AT_EMPTY_PATH;
    if recursive {
        flags |= AT_RECURSIVE;
    }
    // SAFETY: mount_setattr on open_tree fd with empty path.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_raw_fd(),
            empty.as_ptr(),
            flags as libc::c_uint,
            attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if ret < 0 { Err(errno_last()) } else { Ok(()) }
}
