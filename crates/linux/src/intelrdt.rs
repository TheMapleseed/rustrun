//! Intel RDT / resctrl helpers (C `intelrdt.c` / `libcrun_apply_intelrdt`).

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

use crun_oci_spec::LinuxIntelRdt;

#[derive(Debug)]
pub enum IntelRdtError {
    Message(String),
}

impl std::fmt::Display for IntelRdtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IntelRdtError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for IntelRdtError {}

#[cfg(target_os = "linux")]
const INTEL_RDT_MOUNT_POINT: &str = "/sys/fs/resctrl";

/// Action bits for [`apply_intelrdt`] (C `LIBCRUN_INTELRDT_*`).
#[derive(Debug, Clone, Copy)]
pub struct IntelRdtActions {
    bits: u32,
}

impl IntelRdtActions {
    pub const CREATE: Self = Self { bits: 1 << 0 };
    pub const UPDATE: Self = Self { bits: 1 << 1 };
    pub const MOVE: Self = Self { bits: 1 << 2 };
    pub const CREATE_UPDATE_MOVE: Self = Self {
        bits: (1 << 0) | (1 << 1) | (1 << 2),
    };

    pub fn contains(self, other: Self) -> bool {
        self.bits & other.bits == other.bits
    }
}

#[cfg(target_os = "linux")]
fn is_default_clos(name: &str) -> bool {
    name == "/"
}

#[cfg(target_os = "linux")]
fn resctrl_path(name: &str, file: Option<&str>) -> PathBuf {
    let mut p = PathBuf::from(INTEL_RDT_MOUNT_POINT);
    p.push(name.trim_start_matches('/'));
    if let Some(f) = file {
        p.push(f);
    }
    p
}

/// Filter `MB:` lines out of an L3 schema (C `intelrdt_clean_l3_cache_schema`).
pub fn clean_l3_cache_schema(l3: &str) -> String {
    let mut out = String::with_capacity(l3.len());
    let bytes = l3.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'M' && bytes[i + 1] == b'B' && bytes[i + 2] == b':' {
            i += 3;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            // C `for` increment also skips the trailing newline.
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Compare two RDT schemata lines ignoring key order (C `compare_rdt_configurations`).
///
/// Returns `true` when the configurations match.
pub fn compare_rdt_configurations(a: &str, b: &str) -> bool {
    fn strip_prefix(s: &str) -> &str {
        s.split_once(':').map(|(_, rest)| rest).unwrap_or(s)
    }
    fn parse_parts(s: &str) -> Option<Vec<(i64, i64)>> {
        let mut out = Vec::new();
        for part in s.split(';') {
            if part.is_empty() {
                continue;
            }
            let (k, v) = part.split_once('=')?;
            let key = k.trim().parse::<i64>().ok()?;
            let value = i64::from_str_radix(v.trim(), 16).ok()?;
            out.push((key, value));
        }
        Some(out)
    }

    let a_parts = match parse_parts(strip_prefix(a)) {
        Some(p) => p,
        None => return false,
    };
    let b_parts = match parse_parts(strip_prefix(b)) {
        Some(p) => p,
        None => return false,
    };
    if a_parts.len() != b_parts.len() {
        return false;
    }
    let mut sorted = a_parts;
    sorted.sort_by_key(|(k, _)| *k);
    for (key, value) in b_parts {
        match sorted.binary_search_by_key(&key, |(k, _)| *k) {
            Ok(idx) if sorted[idx].1 == value => {}
            _ => return false,
        }
    }
    true
}

#[cfg(any(target_os = "linux", test))]
fn format_rdt_value(l3: Option<&str>, mb: Option<&str>, schemata: Option<&[String]>) -> String {
    let mut parts = Vec::new();
    if let Some(s) = l3.filter(|t| !t.is_empty()) {
        parts.push(s.to_string());
    }
    if let Some(s) = mb.filter(|t| !t.is_empty()) {
        parts.push(s.to_string());
    }
    if let Some(list) = schemata {
        for s in list {
            if !s.is_empty() {
                parts.push(s.clone());
            }
        }
    }
    let mut out = parts.join("\n");
    out.push('\n');
    out
}

#[cfg(target_os = "linux")]
fn clos_name<'a>(ctr_name: &'a str, rdt: &'a LinuxIntelRdt) -> (&'a str, bool) {
    match rdt.clos_id.as_deref().filter(|s| !s.is_empty()) {
        Some(id) => (id, true),
        None => (ctr_name, false),
    }
}

#[cfg(target_os = "linux")]
fn is_rdt_mounted() -> Result<bool, IntelRdtError> {
    libcrun_sys::is_resctrl_mounted().map_err(|e| {
        IntelRdtError::Message(format!(
            "statfs `{INTEL_RDT_MOUNT_POINT}`: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(target_os = "linux")]
fn resctl_create(name: &str, explicit: bool, rdt: &LinuxIntelRdt) -> Result<bool, IntelRdtError> {
    if !is_rdt_mounted()? {
        return Err(IntelRdtError::Message(
            "the resctl file system is not mounted".into(),
        ));
    }
    let path = resctrl_path(name, None);
    let exist = path.exists();
    let mut l3 = rdt.l3_cache_schema.as_deref();
    let cleaned;
    if let Some(schema) = l3
        && schema.contains("MB:")
    {
        cleaned = clean_l3_cache_schema(schema);
        l3 = Some(cleaned.as_str());
    }
    let mb = rdt.mem_bw_schema.as_deref();
    let schemata_empty = rdt.schemata.as_ref().map(|s| s.is_empty()).unwrap_or(true);

    if explicit
        && l3.map(|s| s.is_empty()).unwrap_or(true)
        && mb.map(|s| s.is_empty()).unwrap_or(true)
        && schemata_empty
    {
        if exist || is_default_clos(name) {
            return Ok(false);
        }
        return Err(IntelRdtError::Message(format!(
            "the resctl group `{name}` does not exist"
        )));
    }

    // C: if the clos exists and schemas are set, they must match.
    if exist && (l3.is_some() || mb.is_some()) {
        validate_rdt_configuration(name, l3, mb)?;
        return Ok(false);
    }

    if is_default_clos(name) {
        return Ok(false);
    }
    if exist {
        return Ok(false);
    }
    fs::create_dir_all(&path).map_err(|e| {
        IntelRdtError::Message(format!(
            "mkdir `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let _ = (l3, mb);
    Ok(true)
}

#[cfg(target_os = "linux")]
fn validate_rdt_configuration(
    name: &str,
    l3_cache_schema: Option<&str>,
    mem_bw_schema: Option<&str>,
) -> Result<(), IntelRdtError> {
    let path = resctrl_path(name, Some("schemata"));
    let existing = fs::read_to_string(&path).map_err(|e| {
        IntelRdtError::Message(format!(
            "open `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    for line in existing.lines() {
        if let Some(mb) = mem_bw_schema
            && line.starts_with("MB:")
            && !compare_rdt_configurations(line, mb)
        {
            return Err(IntelRdtError::Message(format!(
                "the resctl group `{name}` has a different configuration"
            )));
        }
        if let Some(l3) = l3_cache_schema
            && line.starts_with("L3:")
            && !compare_rdt_configurations(line, l3)
        {
            return Err(IntelRdtError::Message(format!(
                "the resctl group `{name}` has a different configuration"
            )));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resctl_update(name: &str, rdt: &LinuxIntelRdt) -> Result<(), IntelRdtError> {
    let l3 = rdt.l3_cache_schema.as_deref();
    let mb = rdt.mem_bw_schema.as_deref();
    let schemata = rdt.schemata.as_deref();
    if l3.is_none() && mb.is_none() && schemata.is_none() {
        return Ok(());
    }
    let cleaned;
    let actual_l3 = if let Some(schema) = l3 {
        if schema.contains("MB:") {
            cleaned = clean_l3_cache_schema(schema);
            Some(cleaned.as_str())
        } else {
            l3
        }
    } else {
        None
    };
    let path = resctrl_path(name, Some("schemata"));
    let body = format_rdt_value(actual_l3, mb, schemata);
    // C `open `%s` for writing` / `write `%s``.
    let mut f = fs::OpenOptions::new().write(true).open(&path).map_err(|e| {
        IntelRdtError::Message(format!(
            "open `{}` for writing: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    f.write_all(body.as_bytes()).map_err(|e| {
        IntelRdtError::Message(format!(
            "write `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn resctl_move_task(
    name: &str,
    monitoring_name: Option<&str>,
    pid: i32,
) -> Result<(), IntelRdtError> {
    let path = resctrl_path(name, Some("tasks"));
    let body = format!("{pid}");
    // C `write_file` → open-for-writing / write-to.
    crun_utils::write_file(&path, body.as_bytes()).map_err(|e| {
        IntelRdtError::Message(e.to_string())
    })?;
    if let Some(mon) = monitoring_name {
        let mon_path = Path::new(INTEL_RDT_MOUNT_POINT)
            .join(name.trim_start_matches('/'))
            .join("mon_groups")
            .join(mon)
            .join("tasks");
        crun_utils::write_file(&mon_path, body.as_bytes())
            .map_err(|e| IntelRdtError::Message(e.to_string()))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resctl_create_monitoring(name: &str, container_id: &str) -> Result<(), IntelRdtError> {
    let path = Path::new(INTEL_RDT_MOUNT_POINT)
        .join(name.trim_start_matches('/'))
        .join("mon_groups")
        .join(container_id);
    fs::create_dir_all(&path).map_err(|e| {
        IntelRdtError::Message(format!(
            "mkdir `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn resctl_destroy_monitoring(name: &str, container_id: &str) -> Result<(), IntelRdtError> {
    let path = Path::new(INTEL_RDT_MOUNT_POINT)
        .join(name.trim_start_matches('/'))
        .join("mon_groups")
        .join(container_id);
    match fs::remove_dir(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(IntelRdtError::Message(format!(
            "rmdir `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))),
    }
}

#[cfg(target_os = "linux")]
fn resctl_destroy(name: &str) -> Result<(), IntelRdtError> {
    if is_default_clos(name) {
        return Ok(());
    }
    let path = resctrl_path(name, None);
    match fs::remove_dir(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(IntelRdtError::Message(format!(
            "rmdir `{}`: {}",
            path.display(),
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))),
    }
}

/// Apply Intel RDT for a container (C `libcrun_apply_intelrdt`).
#[cfg(target_os = "linux")]
pub fn apply_intelrdt(
    ctr_name: &str,
    rdt: Option<&LinuxIntelRdt>,
    pid: i32,
    actions: IntelRdtActions,
) -> Result<(), IntelRdtError> {
    let Some(rdt) = rdt else {
        return Ok(());
    };
    let (name, explicit) = clos_name(ctr_name, rdt);
    let mut created = false;
    let mut has_monitoring = false;

    let result = (|| -> Result<(), IntelRdtError> {
        if actions.contains(IntelRdtActions::CREATE) {
            created = resctl_create(name, explicit, rdt)?;
            if rdt.enable_monitoring == Some(true) {
                resctl_create_monitoring(name, ctr_name)?;
                has_monitoring = true;
            }
        }
        if actions.contains(IntelRdtActions::UPDATE) {
            resctl_update(name, rdt)?;
        }
        if actions.contains(IntelRdtActions::MOVE) {
            let mon = if rdt.enable_monitoring == Some(true) {
                Some(ctr_name)
            } else {
                None
            };
            resctl_move_task(name, mon, pid)?;
        }
        Ok(())
    })();

    if let Err(e) = result {
        if has_monitoring {
            let _ = resctl_destroy_monitoring(name, ctr_name);
        }
        if created {
            let _ = resctl_destroy(name);
        }
        return Err(e);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn apply_intelrdt(
    _ctr_name: &str,
    rdt: Option<&LinuxIntelRdt>,
    _pid: i32,
    _actions: IntelRdtActions,
) -> Result<(), IntelRdtError> {
    if rdt.is_some() {
        return Err(IntelRdtError::Message("intel rdt requires Linux".into()));
    }
    Ok(())
}

/// Destroy Intel RDT resources for a container (C `libcrun_destroy_intelrdt`).
#[cfg(target_os = "linux")]
pub fn destroy_intelrdt(
    container_id: &str,
    rdt: Option<&LinuxIntelRdt>,
) -> Result<(), IntelRdtError> {
    let Some(rdt) = rdt else {
        return Ok(());
    };
    let (name, explicit) = clos_name(container_id, rdt);
    if rdt.enable_monitoring == Some(true) {
        resctl_destroy_monitoring(name, container_id)?;
    }
    if explicit {
        return Ok(());
    }
    resctl_destroy(name)
}

#[cfg(not(target_os = "linux"))]
pub fn destroy_intelrdt(
    _container_id: &str,
    rdt: Option<&LinuxIntelRdt>,
) -> Result<(), IntelRdtError> {
    if rdt.is_some() {
        return Err(IntelRdtError::Message("intel rdt requires Linux".into()));
    }
    Ok(())
}

/// Update schemata for an existing clos (C `libcrun_update_intel_rdt`).
///
/// Writes only the fields supplied in the update (same as C `resctl_update`);
/// `rdt` is used for the clos name / existence check, not as a merge base.
#[cfg(target_os = "linux")]
pub fn update_intel_rdt(
    ctr_name: &str,
    rdt: Option<&LinuxIntelRdt>,
    l3_cache_schema: Option<&str>,
    mem_bw_schema: Option<&str>,
    schemata: Option<&[String]>,
) -> Result<(), IntelRdtError> {
    let Some(base) = rdt else {
        return Ok(());
    };
    if l3_cache_schema.is_none() && mem_bw_schema.is_none() && schemata.is_none() {
        return Ok(());
    }
    let (name, _) = clos_name(ctr_name, base);
    let tmp = LinuxIntelRdt {
        clos_id: base.clos_id.clone(),
        l3_cache_schema: l3_cache_schema.map(str::to_string),
        mem_bw_schema: mem_bw_schema.map(str::to_string),
        schemata: schemata.map(|s| s.to_vec()),
        enable_monitoring: base.enable_monitoring,
    };
    resctl_update(name, &tmp)
}

#[cfg(not(target_os = "linux"))]
pub fn update_intel_rdt(
    _ctr_name: &str,
    rdt: Option<&LinuxIntelRdt>,
    _l3: Option<&str>,
    _mb: Option<&str>,
    _schemata: Option<&[String]>,
) -> Result<(), IntelRdtError> {
    if rdt.is_some() {
        return Err(IntelRdtError::Message("intel rdt requires Linux".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_mb_from_l3() {
        // Mirrors `tests/tests_libcrun_intelrdt.c` clean_l3 cases.
        assert_eq!(
            clean_l3_cache_schema("L3:2=2e;1=8e1;"),
            "L3:2=2e;1=8e1;"
        );
        assert_eq!(
            clean_l3_cache_schema("L3:2=2e;1=8e1;\nMB:13"),
            "L3:2=2e;1=8e1;\n"
        );
        assert_eq!(
            clean_l3_cache_schema("MB:13\nL3:2=2e;1=8e1"),
            "L3:2=2e;1=8e1"
        );
        assert_eq!(
            clean_l3_cache_schema("L3:2=2e;1=8e1\nMB:foo1=bar1\n"),
            "L3:2=2e;1=8e1\n"
        );
        let cleaned = clean_l3_cache_schema("L3:0=ffff\nMB:0=50\nL3:1=ffff");
        assert!(!cleaned.contains("MB:"));
        assert!(cleaned.contains("L3:0=ffff"));
    }

    #[test]
    fn formats_schemata() {
        assert_eq!(format_rdt_value(None, None, None), "\n");
        assert_eq!(format_rdt_value(Some("L3=foo"), None, None), "L3=foo\n");
        assert_eq!(format_rdt_value(None, Some("MB=bar"), None), "MB=bar\n");
        assert_eq!(
            format_rdt_value(Some("L3=foo"), Some("MB=bar"), None),
            "L3=foo\nMB=bar\n"
        );
        let schemata = ["S1".into(), "S2".into()];
        assert_eq!(
            format_rdt_value(None, None, Some(&schemata)),
            "S1\nS2\n"
        );
        assert_eq!(
            format_rdt_value(Some("L3=foo"), Some("MB=bar"), Some(&schemata)),
            "L3=foo\nMB=bar\nS1\nS2\n"
        );
        let v = format_rdt_value(Some("L3:0=f"), Some("MB:0=50"), Some(&["SMBA:0=1".into()]));
        assert_eq!(v, "L3:0=f\nMB:0=50\nSMBA:0=1\n");
    }

    #[test]
    fn compares_rdt_configurations() {
        assert!(compare_rdt_configurations(
            "L3:1=1f;0=7f0;",
            "L3:0=7f0;1=01f;"
        ));
        assert!(compare_rdt_configurations(
            "L3:1=1f;0=7f0;",
            "L3:0=7f0;1=01f"
        ));
        assert!(compare_rdt_configurations("MB:0=20;1=70", "MB:0=20;1=70"));
        assert!(compare_rdt_configurations(
            "MB:0=20;1=70;",
            "0= 20;1= 70"
        ));
        assert!(!compare_rdt_configurations(
            "L3:1=1f;0=7f0;",
            "L3:0=7f0;1=02f"
        ));
    }
}
