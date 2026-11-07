//! CPU affinity helpers (`sched_setaffinity`).

use rustix::io::Errno;
use rustix::process::Pid;

/// Reset affinity to an all-ones mask (C `libcrun_reset_cpu_affinity_mask`).
///
/// Uses a large mask so the kernel truncates to its cpumask size; a too-small
/// mask fails with EINVAL when the cgroup allows CPUs outside it.
pub fn reset_cpu_affinity_mask(pid: Option<Pid>) -> Result<(), Errno> {
    // 64 KiB of bits → 8 KiB bytes (matches C `MAX_CPU_MASK_BITS`).
    const MASK_BYTES: usize = (64 * 1024) / 8;
    let mask = [0xff_u8; MASK_BYTES];
    set_cpu_affinity_bytes(pid, &mask)
}

/// Apply a raw cpuset bitmask (byte array as produced by `cpuset_string_to_bitmask`).
pub fn set_cpu_affinity_bytes(pid: Option<Pid>, bitmask: &[u8]) -> Result<(), Errno> {
    if bitmask.is_empty() {
        return Ok(());
    }
    let raw = pid.map(|p| p.as_raw_nonzero().get()).unwrap_or(0);
    // SAFETY: sched_setaffinity with a caller-owned bitmask buffer.
    #[allow(unsafe_code)]
    let ret = unsafe {
        libc::sched_setaffinity(
            raw,
            bitmask.len(),
            bitmask.as_ptr() as *const libc::cpu_set_t,
        )
    };
    if ret < 0 {
        Err(Errno::from_raw_os_error(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL),
        ))
    } else {
        Ok(())
    }
}
