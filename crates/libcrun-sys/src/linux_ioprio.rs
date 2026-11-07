//! `ioprio_set(2)` wrapper.

use rustix::io::Errno;

/// `IOPRIO_WHO_PROCESS`
pub const IOPRIO_WHO_PROCESS: i32 = 1;

/// `IOPRIO_CLASS_*` (high 16 bits of the packed value).
pub const IOPRIO_CLASS_NONE: i32 = 0;
pub const IOPRIO_CLASS_RT: i32 = 1;
pub const IOPRIO_CLASS_BE: i32 = 2;
pub const IOPRIO_CLASS_IDLE: i32 = 3;

/// Pack class + priority (`IOPRIO_PRIO_VALUE`).
pub fn ioprio_prio_value(class: i32, data: i32) -> i32 {
    (class << 13) | (data & 0xff)
}

/// `ioprio_set(which, who, ioprio)`.
pub fn ioprio_set(which: i32, who: i32, ioprio: i32) -> Result<(), Errno> {
    // SAFETY: ioprio_set syscall; ENOSYS when unsupported.
    #[allow(unsafe_code)]
    let ret = unsafe { libc::syscall(libc::SYS_ioprio_set, which, who, ioprio) };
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
