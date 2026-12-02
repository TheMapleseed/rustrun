//! systemd cgroup manager (`StartTransientUnit` scope).
//!
//! Enabled with the `systemd` feature (zbus). Without it, callers get a clear error.

use std::collections::HashMap;
use std::path::Path;

use crate::mode::CgroupError;
#[cfg(feature = "systemd")]
use crate::resources::{convert_shares_to_weight, parse_cpu_max, update_cgroup_resources};
use crun_oci_spec::LinuxResources;

/// C `SYSTEMD_MISSING_PROPERTIES_DIR` under the runtime run directory
/// (`libcrun_get_state_directory(state_root, NULL)` → run root).
#[cfg(feature = "systemd")]
const SYSTEMD_MISSING_PROPERTIES_DIR: &str = ".cache/systemd-missing-properties";

/// Resolve systemd scope and slice names from OCI `cgroupsPath` / id.
pub fn scope_and_slice(id: &str, cgroups_path: Option<&str>, user_slice: bool) -> (String, String) {
    match cgroups_path {
        None | Some("") => {
            let slice = if user_slice {
                "user.slice".into()
            } else {
                "system.slice".into()
            };
            (format!("crun-{id}.scope"), slice)
        }
        Some(path) => {
            let (slice_part, scope_part) = match path.split_once(':') {
                Some((s, rest)) => (s, rest),
                None => ("", path),
            };
            let mut scope = format!("{scope_part}.scope");
            if let Some(p) = scope.find(':') {
                scope.replace_range(p..=p, "-");
            }
            let slice = if slice_part.is_empty() {
                if user_slice {
                    "user.slice".into()
                } else {
                    "system.slice".into()
                }
            } else {
                slice_part.to_string()
            };
            (scope, slice)
        }
    }
}

/// Result of entering a systemd scope.
#[derive(Debug, Clone)]
pub struct SystemdCgroupStatus {
    pub path: String,
    pub scope: String,
}

#[cfg(feature = "systemd")]
const SYSTEMD_PROPERTY_PREFIX: &str = "org.systemd.property.";

/// Parse one quoted entry from a systemd string-array fragment (C `parse_sd_array`).
///
/// `s` is the remainder after `[` or after a previous `,`. Returns `(value, next)`
/// where `next` is `Some(rest)` after a comma, or `None` at `]` / end.
pub fn parse_sd_array(s: &str) -> Result<(Option<String>, Option<&str>), CgroupError> {
    let s = s.trim_start();
    if s.is_empty() {
        return Ok((None, None));
    }
    let bytes = s.as_bytes();
    let endchr = match bytes[0] {
        b'\'' | b'"' => bytes[0],
        _ => {
            return Err(CgroupError::Message(format!("invalid string `{s}`")));
        }
    };
    let mut i = 1usize;
    let mut escaped = false;
    let mut out = String::new();
    while i < bytes.len() {
        let c = bytes[i];
        if c == endchr && !escaped {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b',' {
                i += 1;
                return Ok((Some(out), Some(&s[i..])));
            }
            if i >= bytes.len() || bytes[i] == b']' {
                return Ok((Some(out), None));
            }
            return Err(CgroupError::Message(format!(
                "invalid character found `{}`",
                bytes[i] as char
            )));
        }
        escaped = if c == b'\\' { !escaped } else { false };
        if !escaped {
            out.push(c as char);
        }
        i += 1;
    }
    Err(CgroupError::Message(format!("invalid string `{s}`")))
}

/// Truncate `cgroup_path` at the directory named `scope` (C `get_cgroup_scope_path`).
pub fn get_cgroup_scope_path(cgroup_path: &str, scope: &str) -> Option<String> {
    if cgroup_path.is_empty() {
        return None;
    }
    let bytes = cgroup_path.as_bytes();
    let Some(mut cur) = bytes.iter().position(|&b| b == b'/') else {
        return Some(cgroup_path.to_string());
    };
    loop {
        if cur + 1 >= bytes.len() {
            break;
        }
        let Some(rel) = bytes[cur + 1..].iter().position(|&b| b == b'/') else {
            break;
        };
        let next = cur + 1 + rel;
        let component = &cgroup_path[cur..next];
        if component == scope {
            return Some(cgroup_path[..next].to_string());
        }
        // C: cur = next; while (*cur == '/') cur++;
        cur = next;
        while cur < bytes.len() && bytes[cur] == b'/' {
            cur += 1;
        }
        if cur >= bytes.len() {
            break;
        }
    }
    Some(cgroup_path.to_string())
}

/// Move `pid` into a transient systemd scope (feature `systemd`).
///
/// When `subgroup` is set (`run.oci.systemd.subgroup`), creates that directory
/// under the scope and moves `pid` into it.
///
/// Resource limits are passed as systemd properties on create (C `append_resources`);
/// cgroupfs files are still updated afterwards for fields systemd may not map.
#[cfg(feature = "systemd")]
#[allow(clippy::too_many_arguments)]
pub fn enter_systemd(
    id: &str,
    cgroups_path: Option<&str>,
    pid: i32,
    resources: Option<&LinuxResources>,
    user: bool,
    subgroup: Option<&str>,
    annotations: Option<&HashMap<String, Option<String>>>,
    state_dir: Option<&Path>,
) -> Result<SystemdCgroupStatus, CgroupError> {
    use zbus::blocking::Connection;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

    let (scope, slice) = scope_and_slice(id, cgroups_path, user);
    let missing = load_missing_properties(state_dir);
    let conn = if user {
        Connection::session()
    } else {
        Connection::system()
    }
    .map_err(|e| CgroupError::Message(format!("cannot open sd-bus: {e}")))?;

    let proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .map_err(|e| CgroupError::Message(format!("cannot open sd-bus: {e}")))?;

    fn ov<'a, T: Into<Value<'a>>>(v: T) -> Result<OwnedValue, CgroupError> {
        OwnedValue::try_from(v.into())
            .map_err(|e| CgroupError::Message(format!("systemd property: {e}")))
    }

    let mut owned_props: Vec<(String, OwnedValue)> = vec![
        ("Slice".into(), ov(slice.as_str())?),
        ("Description".into(), ov("libcrun container")?),
        ("DefaultDependencies".into(), ov(false)?),
        ("Delegate".into(), ov(true)?),
        ("CPUAccounting".into(), ov(true)?),
        ("MemoryAccounting".into(), ov(true)?),
        ("IOAccounting".into(), ov(true)?),
        ("TasksAccounting".into(), ov(true)?),
        ("PIDs".into(), ov(vec![pid as u32])?),
    ];

    append_resource_props(&mut owned_props, resources, &missing)?;
    let devices_via_bpf =
        append_device_props(&mut owned_props, &scope, resources, &missing, false)?;
    append_annotation_props(&mut owned_props, annotations)?;

    // Keep OwnedValues alive for the duration of the call.
    let props: Vec<(&str, Value<'_>)> = owned_props
        .iter()
        .map(|(k, v)| {
            let value = Value::try_from(v)
                .map_err(|e| CgroupError::Message(format!("systemd property clone: {e}")))?;
            Ok((k.as_str(), value))
        })
        .collect::<Result<Vec<_>, CgroupError>>()?;
    let aux: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();

    // Subscribe before the call so the completion signal cannot be missed
    // (C `systemd_check_job_status_setup`).
    let mut job_removed = proxy
        .receive_signal("JobRemoved")
        .map_err(|e| CgroupError::Message(format!("sd-bus match signal: {e}")))?;

    let job: OwnedObjectPath = proxy
        .call("StartTransientUnit", &(scope.as_str(), "fail", props, aux))
        .map_err(|e| {
            // C `sd-bus call: %s` (D-Bus error message / name).
            let msg = format!("sd-bus call: {e}");
            maybe_register_missing_property(state_dir, &msg);
            CgroupError::Message(msg)
        })?;

    // `StartTransientUnit` only queues a job. Until it finishes the pid has
    // not been moved into the scope yet, so reading its cgroup now would
    // return the caller's own cgroup (and a later kill would take that down).
    wait_for_job(&mut job_removed, job.as_str(), "creating")?;

    let mut path = read_unified_cgroup_for_pid(pid).unwrap_or_else(|| format!("/{scope}"));
    if let Some(sub) = subgroup.filter(|s| !s.is_empty() && *s != ".") {
        let sub_path = format!("{}/{}", path.trim_end_matches('/'), sub.trim_matches('/'));
        let abs = format!("{}{}", crate::mode::CGROUP_ROOT, sub_path);
        // C `crun_ensure_directory` → `create directory `%s``.
        std::fs::create_dir_all(&abs).map_err(|e| {
            CgroupError::Message(format!(
                "create directory `{abs}`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
        crate::move_pid::move_process_to_cgroup(pid, &sub_path, None)?;
        path = sub_path;
    }
    // C `systemd_finalize`: enable the controllers along the scope path (a
    // controller systemd does not manage, e.g. hugetlb, is otherwise missing
    // from the scope when the resources are written).
    crate::enable_controllers(&path)?;
    if let Some(res) = resources {
        // When systemd attached the device filter via BPFProgram, skip
        // re-applying devices through cgroupfs (C `bpf_dev_set`).
        let applied = if devices_via_bpf {
            let mut res_no_dev = res.clone();
            res_no_dev.devices = None;
            update_cgroup_resources(&path, &res_no_dev)
        } else {
            update_cgroup_resources(&path, res)
        };
        // C `fail_destroy`: the caller never gets a status for a scope whose
        // resources were refused, so stop it here and report the error.
        if let Err(e) = applied {
            let _ = crate::cgroup_killall_path(&path, libcrun_sys::rustix::process::Signal::KILL);
            let _ = destroy_systemd_scope(&scope, user);
            return Err(e);
        }
    }

    // C post-StartTransientUnit: check the scope (not the delegate subgroup)
    // for freeze, then verify systemd attached the device BPF filter there.
    let scope_path = get_cgroup_scope_path(&path, &scope).unwrap_or_else(|| path.clone());
    crate::freezer::ensure_not_frozen(&scope_path)?;
    if devices_via_bpf {
        crate::devices_ebpf::verify_ebpf_device_filter_installed(&scope_path)?;
    }

    Ok(SystemdCgroupStatus { path, scope })
}

/// Append `BPFProgram` or `DeviceAllow` properties (C `add_bpf_program` / `append_devices`).
///
/// Returns `true` when devices were handled via `BPFProgram` (or marked handled
/// on update with no device list — C `*devices_set = true`) so the caller
/// should not re-apply the device eBPF filter on the cgroup path.
///
/// When `is_update` is true and `resources.devices` is omitted/empty, skip
/// pinning and DeviceAllow entirely (C `add_bpf_program` + `append_resources`
/// gate: do not touch device policy on memory/CPU-only updates).
#[cfg(all(feature = "systemd", target_os = "linux"))]
fn append_device_props(
    props: &mut Vec<(String, zbus::zvariant::OwnedValue)>,
    scope: &str,
    resources: Option<&LinuxResources>,
    missing: &[String],
    is_update: bool,
) -> Result<bool, CgroupError> {
    use zbus::zvariant::{OwnedValue, Value};

    fn ov<'a, T: Into<Value<'a>>>(v: T) -> Result<OwnedValue, CgroupError> {
        OwnedValue::try_from(v.into())
            .map_err(|e| CgroupError::Message(format!("systemd property: {e}")))
    }

    let Some(res) = resources else {
        return Ok(false);
    };
    let device_rules: &[crun_oci_spec::LinuxDeviceCgroup] = res.devices.as_deref().unwrap_or(&[]);

    // Prefer BPFProgram when possible (C `add_bpf_program`).
    if can_use_bpf_program(missing)? {
        if is_update {
            if device_rules.is_empty() {
                // C: `*devices_set = true; return 0;` — leave existing pin alone.
                return Ok(true);
            }
            // C update: compare to pinned program; refuse real changes.
            if crate::devices_ebpf::systemd_bpf_devices_unchanged(scope, device_rules)? {
                return Ok(true);
            }
            return Err(CgroupError::Message(
                "updating device access list not supported when using BPFProgram".into(),
            ));
        }
        if let Ok(pin_path) =
            crate::devices_ebpf::pin_devices_program_for_systemd(scope, device_rules)
        {
            let path_s = pin_path.to_string_lossy().into_owned();
            let entries: Vec<(String, String)> = vec![("device".into(), path_s)];
            props.push(("BPFProgram".into(), ov(entries)?));
            return Ok(true);
        }
    }

    // C `append_resources`: DeviceAllow only when `!devices_set && (!is_update || devices)`.
    if is_update && device_rules.is_empty() {
        return Ok(false);
    }

    append_device_allow_props(device_rules, props)?;
    Ok(false)
}

#[cfg(all(feature = "systemd", not(target_os = "linux")))]
fn append_device_props(
    _props: &mut Vec<(String, zbus::zvariant::OwnedValue)>,
    _scope: &str,
    _resources: Option<&LinuxResources>,
    _missing: &[String],
    _is_update: bool,
) -> Result<bool, CgroupError> {
    Ok(false)
}

/// C `add_bpf_program` gate: root + bpf fs + not in a user namespace + property known.
#[cfg(all(feature = "systemd", target_os = "linux"))]
fn can_use_bpf_program(missing: &[String]) -> Result<bool, CgroupError> {
    if property_missing_p(missing, "BPFProgram") {
        return Ok(false);
    }
    if !crate::devices_ebpf::has_bpf_fs() {
        return Ok(false);
    }
    if libcrun_sys::rustix::process::getuid().as_raw() != 0 {
        return Ok(false);
    }
    // Only root in the initial user namespace can pin a bpf program.
    if crun_linux::check_running_in_user_namespace()
        .map_err(|e| CgroupError::Message(e.to_string()))?
    {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(all(feature = "systemd", target_os = "linux"))]
fn append_device_allow_props(
    devices: &[crun_oci_spec::LinuxDeviceCgroup],
    props: &mut Vec<(String, zbus::zvariant::OwnedValue)>,
) -> Result<(), CgroupError> {
    use zbus::zvariant::{OwnedValue, Value};

    fn ov<'a, T: Into<Value<'a>>>(v: T) -> Result<OwnedValue, CgroupError> {
        OwnedValue::try_from(v.into())
            .map_err(|e| CgroupError::Message(format!("systemd property: {e}")))
    }

    if device_list_allows_all(devices) {
        props.push(("DevicePolicy".into(), ov("auto")?));
        let empty: Vec<(String, String)> = Vec::new();
        props.push(("DeviceAllow".into(), ov(empty)?));
        return Ok(());
    }

    props.push(("DevicePolicy".into(), ov("strict")?));

    // Each DeviceAllow is its own (sv) with a(ss) of one pair (C append_device_allow).
    for (name, access) in crate::devices_ebpf::default_device_allows() {
        let entry: Vec<(String, String)> = vec![(name, access)];
        props.push(("DeviceAllow".into(), ov(entry)?));
    }

    let start = first_non_default_device_rule(devices);
    for d in &devices[start..] {
        if d.allow == Some(false) {
            return Err(CgroupError::Message(
                "systemd does not support deny rules for devices".into(),
            ));
        }
        let type_ch = d
            .r#type
            .as_deref()
            .and_then(|s| s.chars().next())
            .unwrap_or('a');
        let major = d.major.map(|m| m as i32).unwrap_or(-1);
        let minor = d.minor.map(|m| m as i32).unwrap_or(-1);
        let access = d.access.clone().unwrap_or_default();
        if type_ch == 'a' {
            for t in ['c', 'b'] {
                if let Some(name) = crate::devices_ebpf::device_allow_name(t, major, minor) {
                    let entry: Vec<(String, String)> = vec![(name, access.clone())];
                    props.push(("DeviceAllow".into(), ov(entry)?));
                }
            }
        } else if let Some(name) = crate::devices_ebpf::device_allow_name(type_ch, major, minor) {
            let entry: Vec<(String, String)> = vec![(name, access)];
            props.push(("DeviceAllow".into(), ov(entry)?));
        }
    }
    Ok(())
}

#[cfg(all(feature = "systemd", target_os = "linux"))]
fn device_list_allows_all(devices: &[crun_oci_spec::LinuxDeviceCgroup]) -> bool {
    devices.iter().any(|d| {
        d.allow == Some(true)
            && (d.r#type.as_deref().is_none() || d.r#type.as_deref() == Some("a"))
            && d.major.unwrap_or(-1) < 0
            && d.minor.unwrap_or(-1) < 0
            && d.access
                .as_deref()
                .map(|a| {
                    let mut r = false;
                    let mut w = false;
                    let mut m = false;
                    for c in a.chars() {
                        match c {
                            'r' => r = true,
                            'w' => w = true,
                            'm' => m = true,
                            _ => {}
                        }
                    }
                    r && w && m
                })
                .unwrap_or(true)
    })
}

/// Skip leading rules that only restate default allows (C `find_first_rule_no_default`).
#[cfg(all(feature = "systemd", target_os = "linux"))]
fn first_non_default_device_rule(devices: &[crun_oci_spec::LinuxDeviceCgroup]) -> usize {
    let defaults = crate::devices_ebpf::default_device_allows();
    let mut i = 0;
    while i < devices.len() {
        let d = &devices[i];
        if d.allow != Some(true) {
            break;
        }
        let type_ch = d
            .r#type
            .as_deref()
            .and_then(|s| s.chars().next())
            .unwrap_or('a');
        let major = d.major.map(|m| m as i32).unwrap_or(-1);
        let minor = d.minor.map(|m| m as i32).unwrap_or(-1);
        let access = d.access.as_deref().unwrap_or("rwm");
        let Some(name) = crate::devices_ebpf::device_allow_name(
            if type_ch == 'a' { 'c' } else { type_ch },
            major,
            minor,
        ) else {
            break;
        };
        let is_default = defaults.iter().any(|(n, a)| n == &name && a == access);
        if !is_default {
            break;
        }
        i += 1;
    }
    i
}

/// C `DEFAULT_CPU_QUOTA_PERIOD` (100ms).
#[cfg(feature = "systemd")]
const DEFAULT_CPU_QUOTA_PERIOD: u64 = 100_000;

/// C `append_cpu_quota` — `CPUQuotaPeriodUSec` / `CPUQuotaPerSecUSec`.
#[cfg(feature = "systemd")]
fn append_cpu_quota(
    props: &mut Vec<(String, zbus::zvariant::OwnedValue)>,
    missing: &[String],
    resources: &LinuxResources,
) -> Result<(), CgroupError> {
    use zbus::zvariant::{OwnedValue, Value};

    fn ov<'a, T: Into<Value<'a>>>(v: T) -> Result<OwnedValue, CgroupError> {
        OwnedValue::try_from(v.into())
            .map_err(|e| CgroupError::Message(format!("systemd property: {e}")))
    }

    let mut period = resources.cpu.as_ref().and_then(|c| c.period).unwrap_or(0);
    let mut quota = resources.cpu.as_ref().and_then(|c| c.quota).unwrap_or(0);

    if let Some(cpu_max) = resources.unified.as_ref().and_then(|u| u.get("cpu.max")) {
        let (q, p) = parse_cpu_max(cpu_max)?;
        quota = q;
        if let Some(p) = p {
            period = p;
        }
    }

    if period != 0 && !property_missing_p(missing, "CPUQuotaPeriodUSec") {
        props.push(("CPUQuotaPeriodUSec".into(), ov(period)?));
    }

    if (quota != 0 || period != 0) && !property_missing_p(missing, "CPUQuotaPerSecUSec") {
        // USEC_INFINITY in systemd.
        let mut quota_per_sec = u64::MAX;
        if quota > 0 {
            let denom = if period != 0 {
                period
            } else {
                DEFAULT_CPU_QUOTA_PERIOD
            };
            quota_per_sec = ((quota as u64) * 1_000_000) / denom;
            // Round up to next 10ms so the container is not under-provisioned.
            if quota_per_sec % 10_000 != 0 {
                quota_per_sec = ((quota_per_sec / 10_000) + 1) * 10_000;
            }
        }
        props.push(("CPUQuotaPerSecUSec".into(), ov(quota_per_sec)?));
    }

    Ok(())
}

#[cfg(feature = "systemd")]
fn append_resource_props(
    props: &mut Vec<(String, zbus::zvariant::OwnedValue)>,
    resources: Option<&LinuxResources>,
    missing: &[String],
) -> Result<(), CgroupError> {
    use zbus::zvariant::{OwnedValue, Value};

    fn ov<'a, T: Into<Value<'a>>>(v: T) -> Result<OwnedValue, CgroupError> {
        OwnedValue::try_from(v.into())
            .map_err(|e| CgroupError::Message(format!("systemd property: {e}")))
    }

    fn push_u64(
        props: &mut Vec<(String, OwnedValue)>,
        missing: &[String],
        name: &str,
        value: u64,
    ) -> Result<(), CgroupError> {
        if property_missing_p(missing, name) {
            return Ok(());
        }
        props.push((name.into(), ov(value)?));
        Ok(())
    }

    let Some(resources) = resources else {
        return Ok(());
    };

    if let Some(mem) = resources.memory.as_ref() {
        if let Some(limit) = mem.limit {
            let v = if limit < 0 { u64::MAX } else { limit as u64 };
            push_u64(props, missing, "MemoryMax", v)?;
        }
        if let Some(res) = mem.reservation
            && res >= 0
        {
            push_u64(props, missing, "MemoryLow", res as u64)?;
        }
        if let Some(swap) = mem.swap
            && let Some(v) = memory_swap_max(mem.limit, swap)?
        {
            push_u64(props, missing, "MemorySwapMax", v)?;
        }
        if let Some(unified) = resources.unified.as_ref() {
            if mem.limit.is_none()
                && let Some(v) = parse_unified_u64(unified.get("memory.max"))
            {
                push_u64(props, missing, "MemoryMax", v)?;
            }
            if mem.reservation.is_none()
                && let Some(v) = parse_unified_u64(unified.get("memory.low"))
            {
                push_u64(props, missing, "MemoryLow", v)?;
            }
            if let Some(v) = parse_unified_u64(unified.get("memory.min")) {
                push_u64(props, missing, "MemoryMin", v)?;
            }
            if let Some(v) = parse_unified_u64(unified.get("memory.high")) {
                push_u64(props, missing, "MemoryHigh", v)?;
            }
        }
    } else if let Some(unified) = resources.unified.as_ref() {
        if let Some(v) = parse_unified_u64(unified.get("memory.max")) {
            push_u64(props, missing, "MemoryMax", v)?;
        }
        if let Some(v) = parse_unified_u64(unified.get("memory.low")) {
            push_u64(props, missing, "MemoryLow", v)?;
        }
        if let Some(v) = parse_unified_u64(unified.get("memory.min")) {
            push_u64(props, missing, "MemoryMin", v)?;
        }
        if let Some(v) = parse_unified_u64(unified.get("memory.high")) {
            push_u64(props, missing, "MemoryHigh", v)?;
        }
        if let Some(v) = parse_unified_u64(unified.get("memory.swap.max")) {
            push_u64(props, missing, "MemorySwapMax", v)?;
        }
    }

    if let Some(pids) = resources.pids.as_ref() {
        if let Some(limit) = pids.limit {
            let v = if limit < 0 { u64::MAX } else { limit as u64 };
            push_u64(props, missing, "TasksMax", v)?;
        }
    } else if let Some(v) = resources
        .unified
        .as_ref()
        .and_then(|u| parse_unified_u64(u.get("pids.max")))
    {
        push_u64(props, missing, "TasksMax", v)?;
    }

    if let Some(weight) = cpu_weight(resources)? {
        push_u64(props, missing, "CPUWeight", weight)?;
    }

    append_cpu_quota(props, missing, resources)?;

    let cpus = resources
        .cpu
        .as_ref()
        .and_then(|c| c.cpus.as_deref())
        .or_else(|| {
            resources
                .unified
                .as_ref()
                .and_then(|u| u.get("cpuset.cpus").map(String::as_str))
        });
    if let Some(cpus) = cpus
        && !property_missing_p(missing, "AllowedCPUs")
    {
        let mask = cpuset_string_to_bitmask(cpus)?;
        props.push(("AllowedCPUs".into(), ov(mask)?));
    }
    let mems = resources
        .cpu
        .as_ref()
        .and_then(|c| c.mems.as_deref())
        .or_else(|| {
            resources
                .unified
                .as_ref()
                .and_then(|u| u.get("cpuset.mems").map(String::as_str))
        });
    if let Some(mems) = mems
        && !property_missing_p(missing, "AllowedMemoryNodes")
    {
        let mask = cpuset_string_to_bitmask(mems)?;
        props.push(("AllowedMemoryNodes".into(), ov(mask)?));
    }

    Ok(())
}

/// C `property_missing_p`.
#[cfg(feature = "systemd")]
fn property_missing_p(missing: &[String], property: &str) -> bool {
    missing.iter().any(|m| m == property)
}

/// C: load names under `state_dir/.cache/systemd-missing-properties`.
#[cfg(feature = "systemd")]
fn load_missing_properties(state_dir: Option<&Path>) -> Vec<String> {
    let Some(state_dir) = state_dir else {
        return Vec::new();
    };
    let dir = state_dir.join(SYSTEMD_MISSING_PROPERTIES_DIR);
    crun_utils::read_dir_entries(&dir.to_string_lossy()).unwrap_or_default()
}

/// C `register_missing_property_from_message`: on
/// `Cannot set property X,`, touch a marker under the cache dir.
#[cfg(feature = "systemd")]
fn maybe_register_missing_property(state_dir: Option<&Path>, message: &str) {
    let Some(state_dir) = state_dir else {
        return;
    };
    // C matches only a leading prefix; zbus wraps the sd-bus text, so search.
    let Some(idx) = message.find("Cannot set property ") else {
        return;
    };
    let rest = &message[idx + "Cannot set property ".len()..];
    // C requires a comma after the property name.
    let Some((property, _)) = rest.split_once(',') else {
        return;
    };
    let property = property.trim();
    if property.is_empty() {
        return;
    }
    let dir = state_dir.join(SYSTEMD_MISSING_PROPERTIES_DIR);
    let _ = crun_utils::ensure_directory(
        &dir.to_string_lossy(),
        libcrun_sys::rustix::fs::Mode::from_bits_truncate(0o755),
        true,
    );
    let file = dir.join(property);
    let _ = crun_utils::write_file(&file, b"");
}

/// C `cpuset_string_to_bitmask` (local copy; avoids a `crun-linux` dependency).
#[cfg(feature = "systemd")]
fn cpuset_string_to_bitmask(s: &str) -> Result<Vec<u8>, CgroupError> {
    let mut mask: Vec<u8> = Vec::new();
    let mut p = s.trim();
    if p.is_empty() {
        return Ok(mask);
    }
    while !p.is_empty() {
        let (start, rest) = parse_nonneg_cpuset(p, s)?;
        p = rest;
        let end = if let Some(r) = p.strip_prefix('-') {
            let (e, rest2) = parse_nonneg_cpuset(r, s)?;
            if e < start {
                return Err(CgroupError::Message(format!("cannot parse input `{s}`")));
            }
            p = rest2;
            e
        } else {
            start
        };
        if end > (1 << 20) {
            return Err(CgroupError::Message(format!("cannot parse input `{s}`")));
        }
        let need = (end / 8) + 1;
        if mask.len() < need {
            mask.resize(need, 0);
        }
        for i in start..=end {
            mask[i / 8] |= 1 << (i % 8);
        }
        if let Some(r) = p.strip_prefix(',') {
            p = r;
        } else if !p.is_empty() {
            return Err(CgroupError::Message(format!("cannot parse input `{s}`")));
        }
    }
    Ok(mask)
}

#[cfg(feature = "systemd")]
fn parse_nonneg_cpuset<'a>(s: &'a str, full: &str) -> Result<(usize, &'a str), CgroupError> {
    let mut i = 0;
    while i < s.len() && s.as_bytes()[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return Err(CgroupError::Message(format!("cannot parse input `{full}`")));
    }
    let n: usize = s[..i]
        .parse()
        .map_err(|_| CgroupError::Message(format!("cannot parse input `{full}`")))?;
    Ok((n, &s[i..]))
}

/// OCI memory+swap → systemd `MemorySwapMax` (swap only).
#[cfg(feature = "systemd")]
fn memory_swap_max(mem_limit: Option<i64>, swap: i64) -> Result<Option<u64>, CgroupError> {
    if swap == -1 || (mem_limit == Some(-1) && swap == 0) {
        return Ok(Some(u64::MAX));
    }
    if swap == 0 {
        return Ok(None);
    }
    let mem = match mem_limit {
        Some(m) if m > 0 => m,
        _ => {
            return Err(CgroupError::Message(
                "cannot set swap limit without the memory limit".into(),
            ));
        }
    };
    if swap < mem {
        return Err(CgroupError::Message(
            "cannot set memory+swap limit less than the memory limit".into(),
        ));
    }
    Ok(Some((swap - mem) as u64))
}

#[cfg(feature = "systemd")]
fn parse_unified_u64(raw: Option<&String>) -> Option<u64> {
    let s = raw?.trim();
    if s.is_empty() || s == "max" {
        return Some(u64::MAX);
    }
    s.parse().ok()
}

#[cfg(feature = "systemd")]
fn cpu_weight(resources: &LinuxResources) -> Result<Option<u64>, CgroupError> {
    let mut has_idle = false;
    if let Some(unified) = resources.unified.as_ref() {
        if parse_unified_u64(unified.get("cpu.idle")) == Some(1) {
            has_idle = true;
        }
        if let Some(w) = parse_unified_u64(unified.get("cpu.weight")) {
            if has_idle {
                return Err(CgroupError::Message(
                    "cannot set both `cpu.idle` and `cpu.weight`".into(),
                ));
            }
            return Ok(Some(w));
        }
    }
    if let Some(cpu) = resources.cpu.as_ref() {
        if cpu.idle == Some(1) {
            has_idle = true;
        }
        if let Some(shares) = cpu.shares {
            if has_idle {
                return Err(CgroupError::Message(
                    "cannot set both `cpu.idle` and `cpu.shares`".into(),
                ));
            }
            if shares == 0 {
                return Ok(None);
            }
            return Ok(Some(convert_shares_to_weight(shares)));
        }
    }
    if has_idle {
        // CPUWeight=0 tells systemd to set cpu.idle.
        return Ok(Some(0));
    }
    Ok(None)
}

/// Parse `org.systemd.property.*` annotations (C `append_systemd_annotation`).
#[cfg(feature = "systemd")]
fn append_annotation_props(
    props: &mut Vec<(String, zbus::zvariant::OwnedValue)>,
    annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<(), CgroupError> {
    let Some(annotations) = annotations else {
        return Ok(());
    };
    for (key, value) in annotations {
        let Some(value) = value.as_deref() else {
            continue;
        };
        let Some(name) = key.strip_prefix(SYSTEMD_PROPERTY_PREFIX) else {
            continue;
        };
        if name.len() < 3 {
            return Err(CgroupError::Message(format!(
                "invalid systemd property name `{key}`"
            )));
        }
        let (prop_name, owned) = parse_systemd_annotation(name, value)?;
        props.push((prop_name, owned));
    }
    Ok(())
}

#[cfg(feature = "systemd")]
fn parse_systemd_annotation(
    name: &str,
    value: &str,
) -> Result<(String, zbus::zvariant::OwnedValue), CgroupError> {
    use zbus::zvariant::{OwnedValue, Value};

    fn ov<'a, T: Into<Value<'a>>>(v: T) -> Result<OwnedValue, CgroupError> {
        OwnedValue::try_from(v.into())
            .map_err(|e| CgroupError::Message(format!("systemd property: {e}")))
    }

    let value = value.trim_start();
    let mut prop_name = name.to_string();
    let mut factor: f64 = 1.0;

    // NameSec → NameUSec with seconds→microseconds conversion (C/runc parity).
    if name.len() > 4
        && !name.as_bytes()[name.len() - 4].eq_ignore_ascii_case(&b'u')
        && name.ends_with("Sec")
    {
        factor = 1_000_000.0;
        prop_name = format!("{}USec", &name[..name.len() - 3]);
    }

    if factor != 1.0 {
        let mut num = value;
        for prefix in ["uint64 ", "int64 ", "uint32 ", "int32 "] {
            if let Some(rest) = num.strip_prefix(prefix) {
                num = rest;
                break;
            }
        }
        let v: f64 = num.parse().map_err(|_| {
            CgroupError::Message(format!("invalid value for `{prop_name}`: `{value}`"))
        })?;
        if v < 0.0 || v * factor >= u64::MAX as f64 {
            return Err(CgroupError::Message(format!(
                "invalid value for `{prop_name}`: `{value}`"
            )));
        }
        return Ok((prop_name, ov((v * factor) as u64)?));
    }

    if value == "true" || value == "false" {
        return Ok((prop_name, ov(value == "true")?));
    }
    if let Some(inner) = value.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok((prop_name, ov(inner)?));
    }
    if let Some(rest) = value.strip_prefix('[') {
        let mut parts: Vec<String> = Vec::new();
        let mut part = rest;
        loop {
            let (out, next) = parse_sd_array(part)?;
            if let Some(s) = out {
                parts.push(s);
            }
            match next {
                Some(n) => part = n,
                None => break,
            }
        }
        return Ok((prop_name, ov(parts)?));
    }
    for (prefix, parse) in [
        ("uint64 ", AnnotationKind::U64),
        ("int64 ", AnnotationKind::I64),
        ("uint32 ", AnnotationKind::U32),
        ("int32 ", AnnotationKind::I32),
        ("string ", AnnotationKind::Str),
    ] {
        if let Some(rest) = value.strip_prefix(prefix) {
            return Ok((prop_name, parse_typed(rest, parse)?));
        }
    }
    // Bare number → uint64 (common for Limits).
    if let Ok(v) = value.parse::<u64>() {
        return Ok((prop_name, ov(v)?));
    }
    Err(CgroupError::Message(format!(
        "invalid variant `{value}` for systemd property `{prop_name}`"
    )))
}

#[cfg(feature = "systemd")]
enum AnnotationKind {
    U64,
    I64,
    U32,
    I32,
    Str,
}

#[cfg(feature = "systemd")]
fn parse_typed(raw: &str, kind: AnnotationKind) -> Result<zbus::zvariant::OwnedValue, CgroupError> {
    use zbus::zvariant::{OwnedValue, Value};
    fn ov<'a, T: Into<Value<'a>>>(v: T) -> Result<OwnedValue, CgroupError> {
        OwnedValue::try_from(v.into())
            .map_err(|e| CgroupError::Message(format!("systemd property: {e}")))
    }
    match kind {
        AnnotationKind::U64 => ov(raw
            .parse::<u64>()
            .map_err(|e| CgroupError::Message(format!("invalid uint64 `{raw}`: {e}")))?),
        AnnotationKind::I64 => ov(raw
            .parse::<i64>()
            .map_err(|e| CgroupError::Message(format!("invalid int64 `{raw}`: {e}")))?),
        AnnotationKind::U32 => ov(raw
            .parse::<u32>()
            .map_err(|e| CgroupError::Message(format!("invalid uint32 `{raw}`: {e}")))?),
        AnnotationKind::I32 => ov(raw
            .parse::<i32>()
            .map_err(|e| CgroupError::Message(format!("invalid int32 `{raw}`: {e}")))?),
        AnnotationKind::Str => ov(raw),
    }
}

#[cfg(feature = "systemd")]
fn read_unified_cgroup_for_pid(pid: i32) -> Option<String> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.to_string());
        }
    }
    None
}

#[cfg(not(feature = "systemd"))]
#[allow(clippy::too_many_arguments)]
pub fn enter_systemd(
    _id: &str,
    _cgroups_path: Option<&str>,
    _pid: i32,
    _resources: Option<&LinuxResources>,
    _user: bool,
    _subgroup: Option<&str>,
    _annotations: Option<&HashMap<String, Option<String>>>,
    _state_dir: Option<&Path>,
) -> Result<SystemdCgroupStatus, CgroupError> {
    Err(CgroupError::Message(
        "systemd cgroup support not built (enable crun-cgroup feature `systemd`)".into(),
    ))
}

#[cfg(not(feature = "systemd"))]
pub fn update_systemd_resources(
    _scope: &str,
    _cgroup_path: &str,
    _resources: &LinuxResources,
    _user: bool,
    _state_dir: Option<&Path>,
) -> Result<(), CgroupError> {
    Err(CgroupError::Message(
        "systemd cgroup support not built (enable crun-cgroup feature `systemd`)".into(),
    ))
}

/// Update resources on a live systemd scope (C `libcrun_update_resources_systemd`).
///
/// Calls `SetUnitProperties` with the same resource/device property set as
/// create, then syncs remaining fields through cgroupfs.
#[cfg(feature = "systemd")]
pub fn update_systemd_resources(
    scope: &str,
    cgroup_path: &str,
    resources: &LinuxResources,
    user: bool,
    state_dir: Option<&Path>,
) -> Result<(), CgroupError> {
    use zbus::blocking::Connection;
    use zbus::zvariant::{OwnedValue, Value};

    if scope.is_empty() {
        return Err(CgroupError::Message(
            "systemd update requires a scope name".into(),
        ));
    }

    let missing = load_missing_properties(state_dir);
    let conn = if user {
        Connection::session()
    } else {
        Connection::system()
    }
    .map_err(|e| CgroupError::Message(format!("cannot open sd-bus: {e}")))?;

    let proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .map_err(|e| CgroupError::Message(format!("cannot open sd-bus: {e}")))?;

    let mut owned_props: Vec<(String, OwnedValue)> = Vec::new();
    append_resource_props(&mut owned_props, Some(resources), &missing)?;
    let devices_via_bpf =
        append_device_props(&mut owned_props, scope, Some(resources), &missing, true)?;

    // Runtime=true: apply immediately (C `sb` append with 1).
    let props: Vec<(&str, Value<'_>)> = owned_props
        .iter()
        .map(|(k, v)| {
            let value = Value::try_from(v)
                .map_err(|e| CgroupError::Message(format!("systemd property clone: {e}")))?;
            Ok((k.as_str(), value))
        })
        .collect::<Result<Vec<_>, CgroupError>>()?;

    let _: () = proxy
        .call("SetUnitProperties", &(scope, true, props))
        .map_err(|e| {
            let msg = format!("sd-bus call: {e}");
            maybe_register_missing_property(state_dir, &msg);
            CgroupError::Message(msg)
        })?;

    if !cgroup_path.is_empty() {
        if devices_via_bpf {
            let mut res_no_dev = resources.clone();
            res_no_dev.devices = None;
            let _ = update_cgroup_resources(cgroup_path, &res_no_dev);
        } else {
            let _ = update_cgroup_resources(cgroup_path, resources);
        }
    }
    Ok(())
}

/// Stop a transient scope (best-effort).
#[cfg(feature = "systemd")]
pub fn destroy_systemd_scope(scope: &str, user: bool) -> Result<(), CgroupError> {
    if scope.is_empty() {
        return Ok(());
    }
    use zbus::blocking::Connection;
    use zbus::zvariant::OwnedObjectPath;

    let conn = if user {
        Connection::session()
    } else {
        Connection::system()
    }
    .map_err(|e| CgroupError::Message(format!("cannot open sd-bus: {e}")))?;

    let proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .map_err(|e| CgroupError::Message(format!("cannot open sd-bus: {e}")))?;

    let job_removed = proxy
        .receive_signal("JobRemoved")
        .map_err(|e| CgroupError::Message(format!("sd-bus match signal: {e}")));
    let stop_result = proxy.call("StopUnit", &(scope, "replace"));
    // C unlinks the BPF pin after StopUnit regardless of stop errors.
    #[cfg(target_os = "linux")]
    crate::devices_ebpf::unlink_bpfprog_for_scope(scope);
    let job: OwnedObjectPath =
        stop_result.map_err(|e| CgroupError::Message(format!("sd-bus call: {e}")))?;
    wait_for_job(&mut job_removed?, job.as_str(), "removing")
}

/// Block until systemd reports the given job finished (C
/// `systemd_check_job_status`). Any result other than `done` is an error.
#[cfg(feature = "systemd")]
fn wait_for_job(
    signals: &mut impl Iterator<Item = zbus::Message>,
    job: &str,
    op: &str,
) -> Result<(), CgroupError> {
    use zbus::zvariant::OwnedObjectPath;

    for msg in signals {
        let Ok((_id, path, unit, result)) = msg
            .body()
            .deserialize::<(u32, OwnedObjectPath, String, String)>()
        else {
            continue;
        };
        if path.as_str() != job {
            continue;
        }
        if result != "done" {
            return Err(CgroupError::Message(format!(
                "error `{op}` systemd unit `{unit}`: got `{result}`"
            )));
        }
        return Ok(());
    }
    Err(CgroupError::Message(format!(
        "sd-bus process: signal stream closed while `{op}` systemd unit"
    )))
}

#[cfg(not(feature = "systemd"))]
pub fn destroy_systemd_scope(_scope: &str, _user: bool) -> Result<(), CgroupError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scope() {
        let (scope, slice) = scope_and_slice("ctr", None, false);
        assert_eq!(scope, "crun-ctr.scope");
        assert_eq!(slice, "system.slice");
    }

    #[test]
    fn path_with_slice() {
        let (scope, slice) = scope_and_slice("ctr", Some("foo.slice:crun-bar"), false);
        assert_eq!(scope, "crun-bar.scope");
        assert_eq!(slice, "foo.slice");
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn swap_max_conversion() {
        assert_eq!(memory_swap_max(Some(100), 250).unwrap(), Some(150));
        assert_eq!(memory_swap_max(Some(100), -1).unwrap(), Some(u64::MAX));
        assert!(
            memory_swap_max(None, 100)
                .unwrap_err()
                .to_string()
                .contains("without")
        );
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn annotation_bool_and_usec() {
        let (name, _) = parse_systemd_annotation("TimeoutStopSec", "2").unwrap();
        assert_eq!(name, "TimeoutStopUSec");
        let (name, _) = parse_systemd_annotation("Foo", "true").unwrap();
        assert_eq!(name, "Foo");
        let (name, _) = parse_systemd_annotation("Bar", "'hello'").unwrap();
        assert_eq!(name, "Bar");
        let (name, _) =
            parse_systemd_annotation("Wants", "['firewalld.service', 'foo.service']").unwrap();
        assert_eq!(name, "Wants");
    }

    #[test]
    fn parse_sd_array_cases() {
        // Mirrors `tests/tests_libcrun_utils.c` test_parse_sd_array.
        let (out, next) = parse_sd_array("       'firewalld.service'    ").unwrap();
        assert_eq!(out.as_deref(), Some("firewalld.service"));
        assert!(next.is_none());

        let (out, next) = parse_sd_array("'fir\\ewalld.ser\\vi\\ce']").unwrap();
        assert_eq!(out.as_deref(), Some("firewalld.service"));
        assert!(next.is_none());

        let (out, next) = parse_sd_array("'fi\\rew\\alld.s\\erv\\ice', 'foo.service']").unwrap();
        assert_eq!(out.as_deref(), Some("firewalld.service"));
        assert_eq!(next, Some(" 'foo.service']"));
    }

    #[test]
    fn get_cgroup_scope_path_cases() {
        // Mirrors `tests/tests_libcrun_utils.c` test_get_scope_path.
        assert_eq!(
            get_cgroup_scope_path("foo.scope", "foo.scope").as_deref(),
            Some("foo.scope")
        );
        assert_eq!(
            get_cgroup_scope_path("/foo/bar/user.slice/foo.scope/a/b/c", "foo.scope").as_deref(),
            Some("/foo/bar/user.slice/foo.scope")
        );
        assert_eq!(
            get_cgroup_scope_path("/foo/bar-foo.scope/user.slice/foo.scope/a/b/c", "foo.scope")
                .as_deref(),
            Some("/foo/bar-foo.scope/user.slice/foo.scope")
        );
        assert_eq!(
            get_cgroup_scope_path("/foo/foo.scope-bar/user.slice/foo.scope/a/b/c", "foo.scope")
                .as_deref(),
            Some("/foo/foo.scope-bar/user.slice/foo.scope")
        );
        assert_eq!(
            get_cgroup_scope_path("////foo.scope", "foo.scope").as_deref(),
            Some("////foo.scope")
        );
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn cpuset_bitmask_basic() {
        let m = cpuset_string_to_bitmask("0-3,8").unwrap();
        assert_eq!(m[0] & 0x0f, 0x0f);
        assert_eq!(m[1] & 0x01, 0x01);
        assert!(cpuset_string_to_bitmask("3-1").is_err());
    }

    #[cfg(feature = "systemd")]
    #[test]
    fn missing_properties_register_and_skip() {
        let dir = tempfile_dir();
        maybe_register_missing_property(
            Some(&dir),
            "StartTransientUnit `x`: Cannot set property MemoryHigh, unknown",
        );
        // No comma → ignored (C parity).
        maybe_register_missing_property(Some(&dir), "Cannot set property MemoryMin without comma");
        let missing = load_missing_properties(Some(&dir));
        assert!(property_missing_p(&missing, "MemoryHigh"));
        assert!(!property_missing_p(&missing, "MemoryMin"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "systemd")]
    fn tempfile_dir() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "crun-cgroup-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&p);
        p
    }
}
