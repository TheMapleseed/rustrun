//! Kernel overflow UID/GID (C `get_overflow_uid` / `get_overflow_gid`).

use std::fs;
use std::sync::OnceLock;

const DEFAULT_OVERFLOW_ID: u32 = 65534;

fn read_overflow_id(path: &str) -> u32 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(DEFAULT_OVERFLOW_ID)
}

/// C `get_overflow_uid` — cached `/proc/sys/kernel/overflowuid` (default 65534).
pub fn get_overflow_uid() -> u32 {
    static CACHED: OnceLock<u32> = OnceLock::new();
    *CACHED.get_or_init(|| read_overflow_id("/proc/sys/kernel/overflowuid"))
}

/// C `get_overflow_gid` — cached `/proc/sys/kernel/overflowgid` (default 65534).
pub fn get_overflow_gid() -> u32 {
    static CACHED: OnceLock<u32> = OnceLock::new();
    *CACHED.get_or_init(|| read_overflow_id("/proc/sys/kernel/overflowgid"))
}
