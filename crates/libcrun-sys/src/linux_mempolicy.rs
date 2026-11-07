//! `set_mempolicy(2)` wrapper.

use rustix::io::Errno;

/// `set_mempolicy(mode, nodemask, maxnode)`.
///
/// `nodemask` is a bit array of `unsigned long` words; `maxnode` is the
/// highest node id + 1 (C passes `MAX_NUMA_NODES - 1` when a mask is set).
pub fn set_mempolicy(mode: usize, nodemask: Option<&[u64]>, maxnode: usize) -> Result<(), Errno> {
    let ptr = nodemask.map(|m| m.as_ptr() as usize).unwrap_or(0);
    // SAFETY: set_mempolicy with optional nodemask buffer owned by caller.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::syscall(libc::SYS_set_mempolicy, mode, ptr, maxnode) };
    if ret < 0 {
        Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOSYS),
        ))
    } else {
        Ok(())
    }
}
