//! resctrl / Intel RDT filesystem helpers.

use rustix::io::Errno;

const INTEL_RDT_MOUNT_POINT: &str = "/sys/fs/resctrl";
const RDTGROUP_SUPER_MAGIC: i64 = 0x0765_5821;

/// Return whether `/sys/fs/resctrl` is mounted as the resctrl filesystem.
pub fn is_resctrl_mounted() -> Result<bool, Errno> {
    let cpath = std::ffi::CString::new(INTEL_RDT_MOUNT_POINT).map_err(|_| Errno::INVAL)?;
    // SAFETY: libc::statfs is a plain-old-data C struct, valid when zeroed.
    #[allow(unsafe_code)]
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: constant C-string path; statfs writes into the zeroed `sfs`.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::statfs(cpath.as_ptr(), &mut sfs) };
    if ret < 0 {
        Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOENT),
        ))
    } else {
        Ok(sfs.f_type == (RDTGROUP_SUPER_MAGIC as _))
    }
}
