//! NUMA memory policy (C `mempolicy.c`).

use crun_oci_spec::LinuxMemoryPolicy;

#[cfg(target_os = "linux")]
use crate::scheduler::cpuset_string_to_bitmask;

#[derive(Debug)]
pub enum MempolicyError {
    Message(String),
}

impl std::fmt::Display for MempolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MempolicyError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for MempolicyError {}

#[cfg(target_os = "linux")]
const MPOL_DEFAULT: usize = 0;
#[cfg(target_os = "linux")]
const MPOL_PREFERRED: usize = 1;
#[cfg(target_os = "linux")]
const MPOL_BIND: usize = 2;
#[cfg(target_os = "linux")]
const MPOL_INTERLEAVE: usize = 3;
#[cfg(target_os = "linux")]
const MPOL_LOCAL: usize = 4;
#[cfg(target_os = "linux")]
const MPOL_PREFERRED_MANY: usize = 5;
#[cfg(target_os = "linux")]
const MPOL_WEIGHTED_INTERLEAVE: usize = 6;

#[cfg(target_os = "linux")]
const MPOL_F_NUMA_BALANCING: usize = 1 << 13;
#[cfg(target_os = "linux")]
const MPOL_F_RELATIVE_NODES: usize = 1 << 14;
#[cfg(target_os = "linux")]
const MPOL_F_STATIC_NODES: usize = 1 << 15;

#[cfg(target_os = "linux")]
const MAX_NUMA_NODES: usize = 4096;

#[cfg(target_os = "linux")]
fn mode_value(name: &str) -> Result<usize, MempolicyError> {
    Ok(match name {
        "MPOL_DEFAULT" => MPOL_DEFAULT,
        "MPOL_PREFERRED" => MPOL_PREFERRED,
        "MPOL_BIND" => MPOL_BIND,
        "MPOL_INTERLEAVE" => MPOL_INTERLEAVE,
        "MPOL_LOCAL" => MPOL_LOCAL,
        "MPOL_PREFERRED_MANY" => MPOL_PREFERRED_MANY,
        "MPOL_WEIGHTED_INTERLEAVE" => MPOL_WEIGHTED_INTERLEAVE,
        _ => {
            return Err(MempolicyError::Message(format!(
                "requested linux NUMA mempolicy mode '{name}' is unknown"
            )));
        }
    })
}

#[cfg(target_os = "linux")]
fn flag_value(name: &str) -> Result<usize, MempolicyError> {
    Ok(match name {
        "MPOL_F_NUMA_BALANCING" => MPOL_F_NUMA_BALANCING,
        "MPOL_F_RELATIVE_NODES" => MPOL_F_RELATIVE_NODES,
        "MPOL_F_STATIC_NODES" => MPOL_F_STATIC_NODES,
        _ => {
            return Err(MempolicyError::Message(format!(
                "requested linux NUMA mempolicy flag '{name}' is unknown"
            )));
        }
    })
}

/// Copy a byte bitmask into a little-endian `u64` word array (C `unsigned long` mask).
#[cfg(any(target_os = "linux", test))]
fn bytes_to_u64_mask(bitmask: &[u8], words: usize) -> Result<Vec<u64>, MempolicyError> {
    let max_bytes = words * std::mem::size_of::<u64>();
    if bitmask.len() > max_bytes {
        return Err(MempolicyError::Message(
            "requested NUMA bitmask bigger than kernel supported bitmask".into(),
        ));
    }
    let mut nmask = vec![0_u64; words];
    for (i, chunk) in bitmask.chunks(8).enumerate() {
        let mut word = 0_u64;
        for (j, b) in chunk.iter().enumerate() {
            word |= u64::from(*b) << (8 * j);
        }
        nmask[i] = word;
    }
    Ok(nmask)
}

/// Apply `linux.memoryPolicy` (C `libcrun_set_mempolicy`).
#[cfg(target_os = "linux")]
pub fn set_mempolicy(policy: Option<&LinuxMemoryPolicy>) -> Result<(), MempolicyError> {
    let Some(policy) = policy else {
        return Ok(());
    };
    let mode_name = policy.mode.as_deref().ok_or_else(|| {
        MempolicyError::Message(
            "linux NUMA mempolicy mode is missing from the configuration".into(),
        )
    })?;
    let mut mode = mode_value(mode_name)?;
    if let Some(ref flags) = policy.flags {
        for f in flags {
            mode |= flag_value(f)?;
        }
    }

    let words = MAX_NUMA_NODES / (std::mem::size_of::<u64>() * 8);
    let (nodemask, maxnode) = if let Some(nodes) = policy.nodes.as_deref().filter(|s| !s.is_empty())
    {
        let bitmask =
            cpuset_string_to_bitmask(nodes).map_err(|e| MempolicyError::Message(e.to_string()))?;
        let nmask = bytes_to_u64_mask(&bitmask, words)?;
        (Some(nmask), MAX_NUMA_NODES - 1)
    } else {
        (None, 0)
    };

    libcrun_sys::set_mempolicy(mode, nodemask.as_deref(), maxnode).map_err(|e| {
        MempolicyError::Message(format!(
            "set_mempolicy: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(target_os = "linux"))]
pub fn set_mempolicy(policy: Option<&LinuxMemoryPolicy>) -> Result<(), MempolicyError> {
    if policy.is_some() {
        return Err(MempolicyError::Message(
            "memory policy requires Linux".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_bitmask_words() {
        let m = bytes_to_u64_mask(&[0x0f, 0x00], 2).unwrap();
        assert_eq!(m[0] & 0x0f, 0x0f);
    }
}
