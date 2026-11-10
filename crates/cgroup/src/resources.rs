//! Apply OCI `linux.resources` to a cgroup path (v2 primary; basic v1).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crun_oci_spec::{LinuxCpu, LinuxMemory, LinuxPids, LinuxResources};

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};

/// OCI cpu.shares → cgroup v2 `cpu.weight` (C `convert_shares_to_weight`).
pub fn convert_shares_to_weight(shares: u64) -> u64 {
    if shares == 0 {
        return 0;
    }
    if shares <= 2 {
        return 1;
    }
    if shares >= 262_144 {
        return 10_000;
    }
    let l = (shares as f64).log2();
    let exponent = (l * l + 125.0 * l) / 612.0 - 7.0 / 34.0;
    10f64.powf(exponent).ceil() as u64
}

fn cgroup_dir(cgroup_path: &str, mode: CgroupMode) -> PathBuf {
    let trimmed = cgroup_path.trim_start_matches('/');
    match mode {
        CgroupMode::Unified => Path::new(CGROUP_ROOT).join(trimmed),
        CgroupMode::Legacy | CgroupMode::Hybrid => {
            // Callers open per-subsystem dirs for v1; unified layout uses memory as base.
            Path::new(CGROUP_ROOT).join("memory").join(trimmed)
        }
    }
}

fn write_file(path: &Path, data: &str) -> Result<(), CgroupError> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| CgroupError::Message(format!("open `{}`: {e}", path.display())))?;
    f.write_all(data.as_bytes())
        .map_err(|e| CgroupError::Message(format!("write `{}`: {e}", path.display())))?;
    Ok(())
}

fn write_file_ignore_enoent(path: &Path, data: &str) -> Result<(), CgroupError> {
    match write_file(path, data) {
        Ok(()) => Ok(()),
        Err(CgroupError::Message(m)) if m.contains("No such file") || m.contains("os error 2") => {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn cg_limit(value: i64, cgroup2: bool) -> String {
    if cgroup2 && value < 0 {
        "max".into()
    } else {
        value.to_string()
    }
}

fn write_memory(dir: &Path, cgroup2: bool, memory: &LinuxMemory) -> Result<(), CgroupError> {
    let mut wrote_limit = false;
    if let Some(limit) = memory.limit {
        let name = if cgroup2 {
            "memory.max"
        } else {
            "memory.limit_in_bytes"
        };
        match write_file(&dir.join(name), &cg_limit(limit, cgroup2)) {
            Ok(()) => wrote_limit = true,
            Err(e) if !cgroup2 => {
                // v1: may need swap first; retry after swap write.
                let _ = e;
            }
            Err(e) => return Err(e),
        }
    }

    if let Some(swap) = memory.swap {
        let mut swap_val = swap;
        if cgroup2 && swap > 0 {
            let Some(limit) = memory.limit else {
                return Err(CgroupError::Message(
                    "cannot set swap limit without the memory limit".into(),
                ));
            };
            if swap < limit {
                return Err(CgroupError::Message(
                    "cannot set memory+swap limit less than the memory limit".into(),
                ));
            }
            swap_val = swap - limit;
        }
        let name = if cgroup2 {
            "memory.swap.max"
        } else {
            "memory.memsw.limit_in_bytes"
        };
        write_file_ignore_enoent(&dir.join(name), &cg_limit(swap_val, cgroup2))?;
    }

    if let Some(limit) = memory.limit {
        if !wrote_limit {
            let name = if cgroup2 {
                "memory.max"
            } else {
                "memory.limit_in_bytes"
            };
            write_file(&dir.join(name), &cg_limit(limit, cgroup2))?;
        }
    }

    if memory.kernel.is_some() && cgroup2 {
        return Err(CgroupError::Message(
            "cannot set kernel memory with cgroupv2".into(),
        ));
    }
    if let Some(kernel) = memory.kernel {
        write_file(&dir.join("memory.kmem.limit_in_bytes"), &kernel.to_string())?;
    }

    if memory.use_hierarchy.is_some() && cgroup2 {
        return Err(CgroupError::Message(
            "cannot set useHierarchy memory with cgroupv2".into(),
        ));
    }
    if let Some(uh) = memory.use_hierarchy {
        write_file(
            &dir.join("memory.use_hierarchy"),
            if uh { "1" } else { "0" },
        )?;
    }

    if let Some(res) = memory.reservation {
        let name = if cgroup2 {
            "memory.low"
        } else {
            "memory.soft_limit_in_bytes"
        };
        write_file(&dir.join(name), &res.to_string())?;
    }

    if memory.disable_oom_killer == Some(true) {
        if cgroup2 {
            return Err(CgroupError::Message(
                "cannot disable OOM killer with cgroupv2".into(),
            ));
        }
        write_file(&dir.join("memory.oom_control"), "1")?;
    }

    if memory.kernel_tcp.is_some() && cgroup2 {
        return Err(CgroupError::Message(
            "cannot set kernel TCP with cgroupv2".into(),
        ));
    }
    if let Some(kt) = memory.kernel_tcp {
        write_file(&dir.join("memory.kmem.tcp.limit_in_bytes"), &kt.to_string())?;
    }

    if memory.swappiness.is_some() && cgroup2 {
        return Err(CgroupError::Message(
            "cannot set memory swappiness with cgroupv2".into(),
        ));
    }
    if let Some(sw) = memory.swappiness {
        write_file(&dir.join("memory.swappiness"), &sw.to_string())?;
    }

    Ok(())
}

fn write_pids(dir: &Path, pids: &LinuxPids) -> Result<(), CgroupError> {
    if let Some(limit) = pids.limit {
        write_file(&dir.join("pids.max"), &cg_limit(limit, true))?;
    }
    Ok(())
}

fn write_cpu(dir: &Path, cgroup2: bool, cpu: &LinuxCpu) -> Result<(), CgroupError> {
    if let Some(shares) = cpu.shares {
        let val = if cgroup2 {
            if cpu.idle.is_none() {
                let _ = write_file_ignore_enoent(&dir.join("cpu.idle"), "0");
            }
            convert_shares_to_weight(shares)
        } else {
            shares
        };
        let name = if cgroup2 { "cpu.weight" } else { "cpu.shares" };
        write_file(&dir.join(name), &val.to_string())?;
    }

    if !cgroup2 {
        if let Some(period) = cpu.period {
            write_file(&dir.join("cpu.cfs_period_us"), &period.to_string())?;
        }
        if let Some(quota) = cpu.quota {
            write_file(&dir.join("cpu.cfs_quota_us"), &quota.to_string())?;
        }
        if let Some(p) = cpu.realtime_period {
            write_file(&dir.join("cpu.rt_period_us"), &p.to_string())?;
        }
        if let Some(r) = cpu.realtime_runtime {
            write_file(&dir.join("cpu.rt_runtime_us"), &r.to_string())?;
        }
    } else {
        if cpu.realtime_period.is_some() {
            return Err(CgroupError::Message(
                "realtime period not supported on cgroupv2".into(),
            ));
        }
        if cpu.realtime_runtime.is_some() {
            return Err(CgroupError::Message(
                "realtime runtime not supported on cgroupv2".into(),
            ));
        }
        let mut period = cpu.period.map(|p| p as i64).unwrap_or(-1);
        let quota = cpu.quota.unwrap_or(-1);
        if quota > 0 || period > 0 {
            if period < 0 {
                period = 100_000;
            }
            let payload = if quota < 0 {
                format!("max {period}")
            } else {
                format!("{quota} {period}")
            };
            write_file(&dir.join("cpu.max"), &payload)?;
        }
    }

    if let Some(idle) = cpu.idle {
        write_file(&dir.join("cpu.idle"), &idle.to_string())?;
    }

    if let Some(burst) = cpu.burst {
        let name = if cgroup2 {
            "cpu.max.burst"
        } else {
            "cpu.cfs_burst_us"
        };
        write_file(&dir.join(name), &burst.to_string())?;
    }

    if cgroup2 {
        if let Some(ref cpus) = cpu.cpus {
            write_file(&dir.join("cpuset.cpus"), cpus)?;
        }
        if let Some(ref mems) = cpu.mems {
            write_file(&dir.join("cpuset.mems"), mems)?;
        }
    }

    Ok(())
}

fn write_unified(dir: &Path, resources: &LinuxResources) -> Result<(), CgroupError> {
    let Some(ref map) = resources.unified else {
        return Ok(());
    };
    let controllers = std::fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
    let available: std::collections::HashSet<&str> = controllers.split_whitespace().collect();
    for (key, value) in map {
        if key.contains('/') {
            return Err(CgroupError::Message(format!(
                "key `{key}` must be a file name without any slash"
            )));
        }
        if value.is_empty() {
            continue;
        }
        // C `open_file_and_check_controllers_at`: key must be CONTROLLER.VALUE
        // (except `cgroup.*`), and CONTROLLER must be enabled.
        if let Some((ctrl, _)) = key.split_once('.') {
            if ctrl != "cgroup" && !available.contains(ctrl) {
                let abs = dir
                    .join("cgroup.controllers")
                    .canonicalize()
                    .unwrap_or_else(|_| dir.join("cgroup.controllers"));
                return Err(CgroupError::Message(format!(
                    "controller `{ctrl}` is not available under {}",
                    abs.display()
                )));
            }
        } else {
            return Err(CgroupError::Message(format!(
                "the specified key has not the form CONTROLLER.VALUE `{key}`"
            )));
        }
        let path = dir.join(key);
        for line in value.lines() {
            write_file(&path, line)?;
        }
    }
    Ok(())
}

fn write_block_io(
    dir: &Path,
    cgroup2: bool,
    resources: &LinuxResources,
) -> Result<(), CgroupError> {
    let Some(ref bio) = resources.block_io else {
        return Ok(());
    };
    if let Some(w) = bio.weight {
        let name = if cgroup2 {
            "io.bfq.weight"
        } else {
            "blkio.weight"
        };
        // Prefer bfq on v2; fall back silently if missing.
        if cgroup2 {
            if write_file(&dir.join(name), &format!("default {w}")).is_err() {
                write_file_ignore_enoent(&dir.join("io.weight"), &format!("default {w}"))?;
            }
        } else {
            write_file(&dir.join(name), &w.to_string())?;
        }
    }
    Ok(())
}

fn apply_v2(dir: &Path, resources: &LinuxResources) -> Result<(), CgroupError> {
    if resources.network.is_some() {
        return Err(CgroupError::Message(
            "network limits not supported on cgroupv2".into(),
        ));
    }
    if let Some(ref memory) = resources.memory {
        write_memory(dir, true, memory)?;
    }
    if let Some(ref pids) = resources.pids {
        write_pids(dir, pids)?;
    }
    if let Some(ref cpu) = resources.cpu {
        write_cpu(dir, true, cpu)?;
    }
    write_block_io(dir, true, resources)?;
    write_unified(dir, resources)?;
    #[cfg(target_os = "linux")]
    crate::devices_ebpf::apply_devices_v2(dir, resources.devices.as_deref())?;
    Ok(())
}

fn apply_v1(cgroup_path: &str, resources: &LinuxResources) -> Result<(), CgroupError> {
    let trimmed = cgroup_path.trim_start_matches('/');
    if let Some(ref memory) = resources.memory {
        let dir = Path::new(CGROUP_ROOT).join("memory").join(trimmed);
        write_memory(&dir, false, memory)?;
    }
    if let Some(ref pids) = resources.pids {
        let dir = Path::new(CGROUP_ROOT).join("pids").join(trimmed);
        write_pids(&dir, pids)?;
    }
    if let Some(ref cpu) = resources.cpu {
        let cpu_dir = Path::new(CGROUP_ROOT).join("cpu").join(trimmed);
        write_cpu(&cpu_dir, false, cpu)?;
        let cpuset_dir = Path::new(CGROUP_ROOT).join("cpuset").join(trimmed);
        if let Some(ref cpus) = cpu.cpus {
            write_file(&cpuset_dir.join("cpuset.cpus"), cpus)?;
        }
        if let Some(ref mems) = cpu.mems {
            write_file(&cpuset_dir.join("cpuset.mems"), mems)?;
        }
    }
    write_block_io(
        &Path::new(CGROUP_ROOT).join("blkio").join(trimmed),
        false,
        resources,
    )?;
    Ok(())
}

/// Apply OCI resources JSON object to the container cgroup path.
pub fn update_cgroup_resources(
    cgroup_path: &str,
    resources: &LinuxResources,
) -> Result<(), CgroupError> {
    if cgroup_path.is_empty() {
        let has_limits = resources.memory.is_some()
            || resources.cpu.is_some()
            || resources.pids.is_some()
            || resources.block_io.is_some()
            || resources
                .hugepage_limits
                .as_ref()
                .is_some_and(|h| !h.is_empty())
            || resources.network.is_some()
            || resources.devices.as_ref().is_some_and(|d| !d.is_empty())
            || resources.unified.as_ref().is_some_and(|u| !u.is_empty());
        if has_limits {
            return Err(CgroupError::Message(
                "cannot set limits without cgroups".into(),
            ));
        }
        return Ok(());
    }

    let mode = cgroup_mode()?;
    match mode {
        CgroupMode::Unified => {
            let dir = cgroup_dir(cgroup_path, mode);
            apply_v2(&dir, resources)
        }
        CgroupMode::Legacy | CgroupMode::Hybrid => apply_v1(cgroup_path, resources),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_to_weight_bounds() {
        assert_eq!(convert_shares_to_weight(0), 0);
        assert_eq!(convert_shares_to_weight(2), 1);
        assert_eq!(convert_shares_to_weight(262_144), 10_000);
        // Default OCI shares 1024 → weight 100.
        assert_eq!(convert_shares_to_weight(1024), 100);
    }

    #[test]
    fn empty_path_without_limits_ok() {
        update_cgroup_resources("", &LinuxResources::default()).unwrap();
    }

    #[test]
    fn empty_path_with_limits_errors() {
        let r = LinuxResources {
            pids: Some(LinuxPids { limit: Some(10) }),
            ..LinuxResources::default()
        };
        assert!(update_cgroup_resources("", &r).is_err());
    }
}
