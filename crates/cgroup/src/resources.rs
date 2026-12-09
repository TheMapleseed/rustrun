//! Apply OCI `linux.resources` to a cgroup path (v2 primary; basic v1).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crun_oci_spec::{
    LinuxCpu, LinuxDeviceCgroup, LinuxHugepageLimit, LinuxMemory, LinuxPids, LinuxResources,
    LinuxThrottleDevice,
};

use crate::mode::{CGROUP_ROOT, CgroupError, CgroupMode, cgroup_mode};

/// C `parse_cpu_max` — `"QUOTA [PERIOD]"` where QUOTA is a positive number or `max` (−1).
pub fn parse_cpu_max(value: &str) -> Result<(i64, Option<u64>), CgroupError> {
    let mut it = value.trim_start_matches([' ', '\t']);
    let (quota, rest) = if let Some(rest) = it.strip_prefix("max") {
        (-1_i64, rest)
    } else {
        let end = it.find(|c: char| !c.is_ascii_digit()).unwrap_or(it.len());
        if end == 0 {
            return Err(CgroupError::Message(format!(
                "invalid value for `cpu.max`: `{value}`"
            )));
        }
        let n: i64 = it[..end]
            .parse()
            .map_err(|_| CgroupError::Message(format!("invalid value for `cpu.max`: `{value}`")))?;
        if n <= 0 {
            return Err(CgroupError::Message(format!(
                "invalid value for `cpu.max`: `{value}`"
            )));
        }
        (n, &it[end..])
    };
    it = rest.trim_start_matches([' ', '\t']);
    if it.is_empty() || it.starts_with('\n') {
        return Ok((quota, None));
    }
    let end = it.find(|c: char| !c.is_ascii_digit()).unwrap_or(it.len());
    if end == 0 {
        return Err(CgroupError::Message(format!(
            "invalid value for `cpu.max`: `{value}`"
        )));
    }
    let period: u64 = it[..end]
        .parse()
        .map_err(|_| CgroupError::Message(format!("invalid value for `cpu.max`: `{value}`")))?;
    let tail = &it[end..];
    if !tail.is_empty() && !tail.starts_with('\n') {
        return Err(CgroupError::Message(format!(
            "invalid value for `cpu.max`: `{value}`"
        )));
    }
    Ok((quota, Some(period)))
}

/// C `check_memory_before_update` — refuse a v2 limit at or below current usage.
pub fn check_memory_before_update(
    cgroup_path: &str,
    resources: &LinuxResources,
) -> Result<(), CgroupError> {
    let Some(memory) = resources.memory.as_ref() else {
        return Ok(());
    };
    if memory.check_before_update != Some(true) {
        return Ok(());
    }
    if cgroup_path.is_empty() {
        return Ok(());
    }
    if !matches!(cgroup_mode().ok(), Some(CgroupMode::Unified)) {
        return Ok(());
    }
    let dir = Path::new(CGROUP_ROOT).join(cgroup_path.trim_start_matches('/'));
    let current = fs::read_to_string(dir.join("memory.current")).map_err(|e| {
        CgroupError::Message(format!(
            "open `{}/memory.current`: {}",
            dir.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let swap_current = fs::read_to_string(dir.join("memory.swap.current")).map_err(|e| {
        CgroupError::Message(format!(
            "open `{}/memory.swap.current`: {}",
            dir.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let val: u64 = current
        .trim()
        .parse()
        .map_err(|_| CgroupError::Message("parse memory.current".into()))?;
    let val_swap: u64 = swap_current
        .trim()
        .parse()
        .map_err(|_| CgroupError::Message("parse memory.swap.current".into()))?;
    let mut limit: u64 = 0;
    if let Some(l) = memory.limit
        && l >= 0
    {
        limit = l as u64;
    }
    if let Some(s) = memory.swap
        && s >= 0
    {
        limit = limit.saturating_add(s as u64);
    }
    if limit <= val.saturating_add(val_swap) {
        return Err(CgroupError::Message(
            "cannot set the memory limit lower than its current usage".into(),
        ));
    }
    Ok(())
}

/// C `complete_cpu_max` — on unified, fill the missing half of `cpu.max` from the live file.
pub fn complete_cpu_max(
    cgroup_path: &str,
    resources: &mut LinuxResources,
) -> Result<(), CgroupError> {
    let Some(cpu) = resources.cpu.as_mut() else {
        return Ok(());
    };
    let has_quota = cpu.quota.is_some();
    let has_period = cpu.period.is_some();
    if has_quota == has_period {
        return Ok(());
    }
    if !matches!(cgroup_mode().ok(), Some(CgroupMode::Unified)) {
        return Ok(());
    }
    if cgroup_path.is_empty() {
        return Ok(());
    }
    let path = Path::new(CGROUP_ROOT)
        .join(cgroup_path.trim_start_matches('/'))
        .join("cpu.max");
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(_) => {
            // cpu controller might not be enabled.
            return Ok(());
        }
    };
    let (quota, period) = parse_cpu_max(&content)?;
    if !has_quota {
        cpu.quota = Some(quota);
    } else if let Some(period) = period {
        cpu.period = Some(period);
    }
    Ok(())
}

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
    // C `write_cgroup_file` / `write_file_at_with_flags`.
    let mut f = fs::OpenOptions::new().write(true).open(path).map_err(|e| {
        CgroupError::Message(format!(
            "open `{}` for writing: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    f.write_all(data.as_bytes()).map_err(|e| {
        CgroupError::Message(format!(
            "write to `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok(())
}

fn write_file_ignore_enoent(path: &Path, data: &str) -> Result<(), CgroupError> {
    match write_file(path, data) {
        Ok(()) => Ok(()),
        Err(CgroupError::Message(m))
            if crun_utils::errno_message_matches(
                &m,
                libcrun_sys::rustix::io::Errno::NOENT.raw_os_error(),
            ) =>
        {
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

    if let Some(limit) = memory.limit
        && !wrote_limit
    {
        let name = if cgroup2 {
            "memory.max"
        } else {
            "memory.limit_in_bytes"
        };
        write_file(&dir.join(name), &cg_limit(limit, cgroup2))?;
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

const ENOENT: i32 = libcrun_sys::rustix::io::Errno::NOENT.raw_os_error();
const EPERM: i32 = libcrun_sys::rustix::io::Errno::PERM.raw_os_error();
const EACCES: i32 = libcrun_sys::rustix::io::Errno::ACCESS.raw_os_error();

fn open_for_write(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new().write(true).open(path)
}

fn open_error(name: &str, e: &std::io::Error) -> CgroupError {
    CgroupError::Message(format!(
        "open `{name}`: {}",
        crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
    ))
}

fn write_error(name: &str, e: &std::io::Error) -> CgroupError {
    CgroupError::Message(format!(
        "write `{name}`: {}",
        crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
    ))
}

/// C `check_cgroup_v2_controller_available_wrapper`: when a v2 control file
/// cannot be opened, report a disabled controller instead of the raw errno.
fn controller_error(dir: &Path, name: &str, e: &std::io::Error) -> CgroupError {
    let original = open_error(name, e);
    let errno = e.raw_os_error().unwrap_or(0);
    if errno != ENOENT && errno != EPERM && errno != EACCES {
        return original;
    }
    let Some((key, _)) = name.split_once('.') else {
        return CgroupError::Message(format!(
            "the specified key has not the form CONTROLLER.VALUE `{name}`"
        ));
    };
    if key == "cgroup" {
        return original;
    }
    let Ok(controllers) = fs::read_to_string(dir.join("cgroup.controllers")) else {
        return original;
    };
    if controllers.split([' ', '\n']).any(|c| c == key) {
        return original;
    }
    match dir.join("cgroup.controllers").canonicalize() {
        Ok(abs) => CgroupError::Message(format!(
            "controller `{key}` is not available under {}",
            abs.display()
        )),
        Err(_) => CgroupError::Message(format!(
            "the requested cgroup controller `{key}` is not available"
        )),
    }
}

/// Open `name`, or `alias` when `name` does not exist (C `openat_with_alias`).
fn open_with_alias<'a>(
    dir: &Path,
    name: &'a str,
    alias: &'a str,
) -> Result<(fs::File, &'a str), CgroupError> {
    match open_for_write(&dir.join(name)) {
        Ok(f) => Ok((f, name)),
        Err(e) if e.raw_os_error() == Some(ENOENT) => open_for_write(&dir.join(alias))
            .map(|f| (f, alias))
            .map_err(|e| open_error(name, &e)),
        Err(e) => Err(open_error(name, &e)),
    }
}

fn write_line(f: &mut fs::File, name: &str, line: &str) -> Result<(), CgroupError> {
    f.write_all(line.as_bytes())
        .map_err(|e| write_error(name, &e))
}

/// C `write_cgroup_file_or_alias`.
fn write_file_or_alias(dir: &Path, name: &str, alias: &str, data: &str) -> Result<(), CgroupError> {
    let (mut f, used) = open_with_alias(dir, name, alias)?;
    write_line(&mut f, used, data)
}

/// C linear conversion of a blkio weight in [10, 1000] to `io.weight` [1, 10000].
fn blkio_weight_to_io_weight(weight: u16) -> u32 {
    let w = u32::from(weight);
    1 + w.saturating_sub(10) * 9999 / 990
}

fn write_throttle_v1(
    dir: &Path,
    name: &str,
    devices: Option<&[LinuxThrottleDevice]>,
) -> Result<(), CgroupError> {
    let Some(devices) = devices else {
        return Ok(());
    };
    let mut f = open_for_write(&dir.join(name)).map_err(|e| open_error(name, &e))?;
    for d in devices {
        write_line(
            &mut f,
            name,
            &format!("{}:{} {}\n", d.major, d.minor, d.rate),
        )?;
    }
    Ok(())
}

fn write_throttle_v2(
    f: &mut fs::File,
    key: &str,
    devices: Option<&[LinuxThrottleDevice]>,
) -> Result<(), CgroupError> {
    for d in devices.unwrap_or_default() {
        write_line(
            f,
            key,
            &format!("{}:{} {key}={}\n", d.major, d.minor, d.rate),
        )?;
    }
    Ok(())
}

/// C `write_blkio_resources`.
fn write_block_io(
    dir: &Path,
    cgroup2: bool,
    resources: &LinuxResources,
) -> Result<(), CgroupError> {
    let Some(ref bio) = resources.block_io else {
        return Ok(());
    };
    if let Some(w) = bio.weight.filter(|w| *w != 0) {
        if !cgroup2 {
            write_file_or_alias(dir, "blkio.weight", "blkio.bfq.weight", &w.to_string())?;
        } else {
            let bfq = dir.join("io.bfq.weight");
            match open_for_write(&bfq) {
                Ok(mut f) => write_line(&mut f, "io.bfq.weight", &w.to_string())?,
                Err(e) if e.raw_os_error() == Some(ENOENT) => {
                    let path = dir.join("io.weight");
                    match write_file(&path, &blkio_weight_to_io_weight(w).to_string()) {
                        Ok(()) => {}
                        Err(CgroupError::Message(m))
                            if crun_utils::errno_message_matches(&m, ENOENT) =>
                        {
                            // C `write_file_and_check_controllers_at`: when the
                            // control file is missing, report a disabled
                            // controller instead of a bare ENOENT path.
                            return Err(controller_error(
                                dir,
                                "io.weight",
                                &std::io::Error::from_raw_os_error(ENOENT),
                            ));
                        }
                        Err(other) => return Err(other),
                    }
                }
                Err(e) => {
                    return Err(CgroupError::Message(format!(
                        "open `{}` for writing: {}",
                        bfq.display(),
                        crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                    )));
                }
            }
        }
    }
    if let Some(lw) = bio.leaf_weight.filter(|w| *w != 0) {
        if cgroup2 {
            return Err(CgroupError::Message(
                "cannot set leaf_weight with cgroupv2".into(),
            ));
        }
        write_file(&dir.join("blkio.leaf_weight"), &lw.to_string())?;
    }
    if let Some(devices) = bio.weight_device.as_deref().filter(|d| !d.is_empty()) {
        if cgroup2 {
            let mut f = open_for_write(&dir.join("io.bfq.weight"))
                .map_err(|e| open_error("io.bfq.weight", &e))?;
            for d in devices {
                let line = format!("{}:{} {}\n", d.major, d.minor, d.weight.unwrap_or(0));
                write_line(&mut f, "io.bfq.weight", &line)?;
            }
        } else {
            let (mut wf, wname) =
                open_with_alias(dir, "blkio.weight_device", "blkio.bfq.weight_device")?;
            let mut leaf = open_with_alias(
                dir,
                "blkio.leaf_weight_device",
                "blkio.bfq.leaf_weight_device",
            )
            .ok();
            for d in devices {
                let line = format!("{}:{} {}\n", d.major, d.minor, d.weight.unwrap_or(0));
                write_line(&mut wf, wname, &line)?;
                if let Some((lf, lname)) = leaf.as_mut() {
                    let line = format!("{}:{} {}\n", d.major, d.minor, d.leaf_weight.unwrap_or(0));
                    write_line(lf, lname, &line)?;
                }
            }
        }
    }
    if cgroup2 {
        let mut f =
            open_for_write(&dir.join("io.max")).map_err(|e| controller_error(dir, "io.max", &e))?;
        write_throttle_v2(&mut f, "rbps", bio.throttle_read_bps_device.as_deref())?;
        write_throttle_v2(&mut f, "wbps", bio.throttle_write_bps_device.as_deref())?;
        write_throttle_v2(&mut f, "riops", bio.throttle_read_iops_device.as_deref())?;
        write_throttle_v2(&mut f, "wiops", bio.throttle_write_iops_device.as_deref())?;
    } else {
        write_throttle_v1(
            dir,
            "blkio.throttle.read_bps_device",
            bio.throttle_read_bps_device.as_deref(),
        )?;
        write_throttle_v1(
            dir,
            "blkio.throttle.write_bps_device",
            bio.throttle_write_bps_device.as_deref(),
        )?;
        write_throttle_v1(
            dir,
            "blkio.throttle.read_iops_device",
            bio.throttle_read_iops_device.as_deref(),
        )?;
        write_throttle_v1(
            dir,
            "blkio.throttle.write_iops_device",
            bio.throttle_write_iops_device.as_deref(),
        )?;
    }
    Ok(())
}

/// C `write_hugetlb_resources`: `hugetlb.<size>.{max|limit_in_bytes}`, plus the
/// reservation counter (`hugetlb.<size>.rsvd.*`, Linux >= 5.7) when present.
fn write_hugetlb(
    dir: &Path,
    cgroup2: bool,
    limits: &[LinuxHugepageLimit],
) -> Result<(), CgroupError> {
    let suffix = if cgroup2 { "max" } else { "limit_in_bytes" };
    let mut skip_rsvd = false;
    for entry in limits {
        let (Some(page_size), Some(limit)) = (entry.page_size.as_deref(), entry.limit) else {
            continue;
        };
        // The page size becomes part of a file name; refuse path syntax.
        if page_size.is_empty() || page_size.contains(['/', '\0']) || page_size.starts_with('.') {
            return Err(CgroupError::Message(format!(
                "invalid hugepage size `{page_size}`"
            )));
        }
        let value = limit.to_string();
        let main_name = format!("hugetlb.{page_size}.{suffix}");
        let main = dir.join(&main_name);
        match write_file(&main, &value) {
            Ok(()) => {}
            Err(CgroupError::Message(m))
                if cgroup2 && crun_utils::errno_message_matches(&m, ENOENT) =>
            {
                return Err(controller_error(
                    dir,
                    &main_name,
                    &std::io::Error::from_raw_os_error(ENOENT),
                ));
            }
            Err(e) => return Err(e),
        }
        if skip_rsvd {
            continue;
        }
        let rsvd = dir.join(format!("hugetlb.{page_size}.rsvd.{suffix}"));
        match write_file(&rsvd, &value) {
            Ok(()) => {}
            Err(CgroupError::Message(m))
                if crun_utils::errno_message_matches(
                    &m,
                    libcrun_sys::rustix::io::Errno::NOENT.raw_os_error(),
                ) =>
            {
                skip_rsvd = true;
            }
            Err(e) => return Err(e),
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
    if let Some(ref hugepages) = resources.hugepage_limits {
        write_hugetlb(dir, true, hugepages)?;
    }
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
    if let Some(ref hugepages) = resources.hugepage_limits {
        write_hugetlb(
            &Path::new(CGROUP_ROOT).join("hugetlb").join(trimmed),
            false,
            hugepages,
        )?;
    }
    if let Some(ref network) = resources.network {
        write_network_v1(trimmed, network)?;
    }
    if let Some(ref devices) = resources.devices
        && !devices.is_empty()
    {
        write_devices_v1(
            &Path::new(CGROUP_ROOT).join("devices").join(trimmed),
            devices,
        )?;
    }
    Ok(())
}

/// C `write_network_resources`: `net_cls.classid` and `net_prio.ifpriomap`.
fn write_network_v1(trimmed: &str, network: &serde_json::Value) -> Result<(), CgroupError> {
    write_network_v1_at(
        &Path::new(CGROUP_ROOT).join("net_cls").join(trimmed),
        &Path::new(CGROUP_ROOT).join("net_prio").join(trimmed),
        network,
    )
}

fn write_network_v1_at(
    net_cls: &Path,
    net_prio: &Path,
    network: &serde_json::Value,
) -> Result<(), CgroupError> {
    if let Some(class_id) = network
        .get("classID")
        .and_then(serde_json::Value::as_u64)
        .filter(|id| *id != 0)
    {
        write_file(&net_cls.join("net_cls.classid"), &class_id.to_string())?;
    }
    if let Some(priorities) = network
        .get("priorities")
        .and_then(serde_json::Value::as_array)
        .filter(|p| !p.is_empty())
    {
        let path = net_prio.join("net_prio.ifpriomap");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|e| {
                CgroupError::Message(format!(
                    "open `net_prio.ifpriomap`: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        for prio in priorities {
            // The kernel parses one `<ifname> <priority>` record per write.
            let line = format!(
                "{} {}\n",
                prio.get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(""),
                prio.get("priority")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
            );
            f.write_all(line.as_bytes()).map_err(|e| {
                CgroupError::Message(format!(
                    "write `net_prio.ifpriomap`: {}",
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                ))
            })?;
        }
    }
    Ok(())
}

/// Baseline devices every container may use (C `default_devices`).
const V1_DEFAULT_DEVICES: &[(char, Option<u32>, Option<u32>, &str)] = &[
    ('c', None, None, "m"),
    ('b', None, None, "m"),
    ('c', Some(1), Some(3), "rwm"),
    ('c', Some(1), Some(8), "rwm"),
    ('c', Some(1), Some(7), "rwm"),
    ('c', Some(5), Some(0), "rwm"),
    ('c', Some(1), Some(5), "rwm"),
    ('c', Some(1), Some(9), "rwm"),
    ('c', Some(5), Some(1), "rwm"),
    ('c', Some(136), None, "rwm"),
    ('c', Some(5), Some(2), "rwm"),
    ('c', Some(10), Some(200), "rwm"),
];

/// C `write_devices_resources_v1`: the OCI rules first, then the default allow list.
fn write_devices_v1(dir: &Path, devices: &[LinuxDeviceCgroup]) -> Result<(), CgroupError> {
    let number = |n: Option<i64>| n.map_or_else(|| "*".to_string(), |v| v.to_string());
    for dev in devices {
        let file = if dev.allow == Some(true) {
            "devices.allow"
        } else {
            "devices.deny"
        };
        let rule = match dev.r#type.as_deref() {
            None => "a".to_string(),
            Some(t) if t.starts_with('a') => "a".to_string(),
            Some(t) => format!(
                "{t} {}:{} {}",
                number(dev.major),
                number(dev.minor),
                dev.access.as_deref().unwrap_or("")
            ),
        };
        write_file(&dir.join(file), &rule)?;
    }
    for (kind, major, minor, access) in V1_DEFAULT_DEVICES {
        let n = |v: &Option<u32>| v.map_or_else(|| "*".to_string(), |v| v.to_string());
        let rule = format!("{kind} {}:{} {access}", n(major), n(minor));
        write_file(&dir.join("devices.allow"), &rule)?;
    }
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

    let mut resources = resources.clone();
    check_memory_before_update(cgroup_path, &resources)?;
    complete_cpu_max(cgroup_path, &mut resources)?;

    let mode = cgroup_mode()?;
    match mode {
        CgroupMode::Unified => {
            let dir = cgroup_dir(cgroup_path, mode);
            apply_v2(&dir, &resources)
        }
        CgroupMode::Legacy | CgroupMode::Hybrid => apply_v1(cgroup_path, &resources),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hugepage(size: &str, limit: u64) -> LinuxHugepageLimit {
        LinuxHugepageLimit {
            page_size: Some(size.into()),
            limit: Some(limit),
        }
    }

    #[test]
    fn hugetlb_writes_limit_and_rsvd_when_present() {
        let dir = std::env::temp_dir().join(format!("crun-hugetlb-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for f in ["hugetlb.2MB.max", "hugetlb.2MB.rsvd.max", "hugetlb.1GB.max"] {
            fs::write(dir.join(f), "max").unwrap();
        }
        // 1GB has no rsvd file: skipped silently, 2MB gets both.
        write_hugetlb(
            &dir,
            true,
            &[hugepage("2MB", 2_097_152), hugepage("1GB", 1_073_741_824)],
        )
        .unwrap();
        let read = |f: &str| fs::read_to_string(dir.join(f)).unwrap();
        assert_eq!(read("hugetlb.2MB.max"), "2097152");
        assert_eq!(read("hugetlb.2MB.rsvd.max"), "2097152");
        assert_eq!(read("hugetlb.1GB.max"), "1073741824");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn devices_v1_writes_rules_then_default_allow_list() {
        let dir = std::env::temp_dir().join(format!("crun-devv1-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for f in ["devices.allow", "devices.deny"] {
            fs::write(dir.join(f), "").unwrap();
        }
        let rules = [
            LinuxDeviceCgroup {
                allow: Some(false),
                ..LinuxDeviceCgroup::default()
            },
            LinuxDeviceCgroup {
                allow: Some(true),
                r#type: Some("c".into()),
                major: Some(10),
                minor: None,
                access: Some("rw".into()),
            },
        ];
        write_devices_v1(&dir, &rules).unwrap();
        // The file keeps only the last write; the default list ends with `c 10:200 rwm`.
        assert_eq!(fs::read_to_string(dir.join("devices.deny")).unwrap(), "a");
        assert_eq!(
            fs::read_to_string(dir.join("devices.allow")).unwrap(),
            "c 10:200 rwm"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_v1_writes_classid_and_priorities() {
        let root = std::env::temp_dir().join(format!("crun-netv1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (cls, prio) = (root.join("net_cls"), root.join("net_prio"));
        fs::create_dir_all(&cls).unwrap();
        fs::create_dir_all(&prio).unwrap();
        fs::write(cls.join("net_cls.classid"), "0").unwrap();
        fs::write(prio.join("net_prio.ifpriomap"), "").unwrap();
        let network: serde_json::Value = serde_json::from_str(
            r#"{"classID": 1048577, "priorities": [{"name": "lo", "priority": 5}]}"#,
        )
        .unwrap();
        write_network_v1_at(&cls, &prio, &network).unwrap();
        assert_eq!(
            fs::read_to_string(cls.join("net_cls.classid")).unwrap(),
            "1048577"
        );
        assert_eq!(
            fs::read_to_string(prio.join("net_prio.ifpriomap")).unwrap(),
            "lo 5\n"
        );
        let _ = fs::remove_dir_all(&root);
    }

    fn blkio_dir(tag: &str, files: &[&str]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crun-blkio-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for f in files {
            fs::write(dir.join(f), "").unwrap();
        }
        dir
    }

    fn throttle(major: i64, minor: i64, rate: u64) -> Option<Vec<LinuxThrottleDevice>> {
        Some(vec![LinuxThrottleDevice { major, minor, rate }])
    }

    #[test]
    fn blkio_v2_scales_io_weight_and_writes_io_max() {
        let dir = blkio_dir("v2", &["io.weight", "io.max"]);
        let r = LinuxResources {
            block_io: Some(crun_oci_spec::LinuxBlockIo {
                weight: Some(500),
                throttle_read_bps_device: throttle(8, 0, 1000),
                throttle_write_iops_device: throttle(8, 16, 20),
                ..Default::default()
            }),
            ..LinuxResources::default()
        };
        write_block_io(&dir, true, &r).unwrap();
        assert_eq!(fs::read_to_string(dir.join("io.weight")).unwrap(), "4950");
        assert_eq!(
            fs::read_to_string(dir.join("io.max")).unwrap(),
            "8:0 rbps=1000\n8:16 wiops=20\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blkio_v2_prefers_bfq_weight_and_rejects_leaf_weight() {
        let dir = blkio_dir("v2bfq", &["io.bfq.weight", "io.weight", "io.max"]);
        let mut bio = crun_oci_spec::LinuxBlockIo {
            weight: Some(300),
            ..Default::default()
        };
        let r = LinuxResources {
            block_io: Some(bio.clone()),
            ..LinuxResources::default()
        };
        write_block_io(&dir, true, &r).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("io.bfq.weight")).unwrap(),
            "300"
        );
        assert_eq!(fs::read_to_string(dir.join("io.weight")).unwrap(), "");

        bio.leaf_weight = Some(10);
        let r = LinuxResources {
            block_io: Some(bio),
            ..LinuxResources::default()
        };
        assert!(write_block_io(&dir, true, &r).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blkio_v1_uses_bfq_aliases_and_throttle_files() {
        let dir = blkio_dir(
            "v1",
            &[
                "blkio.bfq.weight",
                "blkio.bfq.weight_device",
                "blkio.throttle.read_bps_device",
            ],
        );
        let r = LinuxResources {
            block_io: Some(crun_oci_spec::LinuxBlockIo {
                weight: Some(200),
                weight_device: Some(vec![crun_oci_spec::LinuxWeightDevice {
                    major: 8,
                    minor: 0,
                    weight: Some(100),
                    leaf_weight: Some(50),
                }]),
                throttle_read_bps_device: throttle(8, 0, 4096),
                ..Default::default()
            }),
            ..LinuxResources::default()
        };
        write_block_io(&dir, false, &r).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("blkio.bfq.weight")).unwrap(),
            "200"
        );
        assert_eq!(
            fs::read_to_string(dir.join("blkio.bfq.weight_device")).unwrap(),
            "8:0 100\n"
        );
        assert_eq!(
            fs::read_to_string(dir.join("blkio.throttle.read_bps_device")).unwrap(),
            "8:0 4096\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blkio_weight_scaling_matches_c() {
        assert_eq!(blkio_weight_to_io_weight(10), 1);
        assert_eq!(blkio_weight_to_io_weight(1000), 10000);
    }

    #[test]
    fn hugetlb_rejects_path_syntax_in_page_size() {
        let dir = std::env::temp_dir();
        assert!(write_hugetlb(&dir, true, &[hugepage("../x", 1)]).is_err());
        assert!(write_hugetlb(&dir, true, &[hugepage("", 1)]).is_err());
    }

    #[test]
    fn shares_to_weight_bounds() {
        assert_eq!(convert_shares_to_weight(0), 0);
        assert_eq!(convert_shares_to_weight(2), 1);
        assert_eq!(convert_shares_to_weight(262_144), 10_000);
        // Default OCI shares 1024 → weight 100.
        assert_eq!(convert_shares_to_weight(1024), 100);
    }

    #[test]
    fn parse_cpu_max_cases() {
        assert_eq!(parse_cpu_max("max").unwrap(), (-1, None));
        assert_eq!(parse_cpu_max("max 200000").unwrap(), (-1, Some(200_000)));
        assert_eq!(
            parse_cpu_max("50000 100000").unwrap(),
            (50_000, Some(100_000))
        );
        assert_eq!(parse_cpu_max("  50000\n").unwrap(), (50_000, None));
        assert!(parse_cpu_max("0").is_err());
        assert!(parse_cpu_max("max 100000x").is_err());
        assert!(parse_cpu_max("abc").is_err());
    }

    #[test]
    fn check_memory_before_update_noop_without_flag() {
        let r = LinuxResources {
            memory: Some(LinuxMemory {
                limit: Some(1),
                check_before_update: Some(false),
                ..LinuxMemory::default()
            }),
            ..LinuxResources::default()
        };
        assert!(check_memory_before_update("/x", &r).is_ok());
        let r2 = LinuxResources {
            memory: Some(LinuxMemory {
                limit: Some(1),
                ..LinuxMemory::default()
            }),
            ..LinuxResources::default()
        };
        assert!(check_memory_before_update("/x", &r2).is_ok());
    }

    #[test]
    fn complete_cpu_max_noop_when_both_or_neither() {
        let mut both = LinuxResources {
            cpu: Some(LinuxCpu {
                quota: Some(50_000),
                period: Some(100_000),
                ..LinuxCpu::default()
            }),
            ..LinuxResources::default()
        };
        complete_cpu_max("/nope", &mut both).unwrap();
        assert_eq!(both.cpu.as_ref().unwrap().quota, Some(50_000));
        assert_eq!(both.cpu.as_ref().unwrap().period, Some(100_000));

        let mut neither = LinuxResources {
            cpu: Some(LinuxCpu::default()),
            ..LinuxResources::default()
        };
        complete_cpu_max("/nope", &mut neither).unwrap();
        assert!(neither.cpu.as_ref().unwrap().quota.is_none());
        assert!(neither.cpu.as_ref().unwrap().period.is_none());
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
