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
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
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
    libcrun_sys::is_resctrl_mounted()
        .map_err(|e| IntelRdtError::Message(format!("statfs `{INTEL_RDT_MOUNT_POINT}`: {e}")))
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
    if let Some(schema) = l3 {
        if schema.contains("MB:") {
            cleaned = clean_l3_cache_schema(schema);
            l3 = Some(cleaned.as_str());
        }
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

    if is_default_clos(name) {
        return Ok(false);
    }
    if exist {
        return Ok(false);
    }
    fs::create_dir_all(&path)
        .map_err(|e| IntelRdtError::Message(format!("mkdir `{}`: {e}", path.display())))?;
    let _ = (l3, mb);
    Ok(true)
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
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| IntelRdtError::Message(format!("open `{}`: {e}", path.display())))?;
    f.write_all(body.as_bytes())
        .map_err(|e| IntelRdtError::Message(format!("write `{}`: {e}", path.display())))?;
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
    fs::write(&path, &body)
        .map_err(|e| IntelRdtError::Message(format!("write `{}`: {e}", path.display())))?;
    if let Some(mon) = monitoring_name {
        let mon_path = Path::new(INTEL_RDT_MOUNT_POINT)
            .join(name.trim_start_matches('/'))
            .join("mon_groups")
            .join(mon)
            .join("tasks");
        fs::write(&mon_path, &body)
            .map_err(|e| IntelRdtError::Message(format!("write `{}`: {e}", mon_path.display())))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resctl_create_monitoring(name: &str, container_id: &str) -> Result<(), IntelRdtError> {
    let path = Path::new(INTEL_RDT_MOUNT_POINT)
        .join(name.trim_start_matches('/'))
        .join("mon_groups")
        .join(container_id);
    fs::create_dir_all(&path)
        .map_err(|e| IntelRdtError::Message(format!("mkdir `{}`: {e}", path.display())))?;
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
            "rmdir `{}`: {e}",
            path.display()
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
            "rmdir `{}`: {e}",
            path.display()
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
    let (name, _) = clos_name(ctr_name, base);
    let mut tmp = base.clone();
    if l3_cache_schema.is_some() {
        tmp.l3_cache_schema = l3_cache_schema.map(str::to_string);
    }
    if mem_bw_schema.is_some() {
        tmp.mem_bw_schema = mem_bw_schema.map(str::to_string);
    }
    if schemata.is_some() {
        tmp.schemata = schemata.map(|s| s.to_vec());
    }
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
        let cleaned = clean_l3_cache_schema("L3:0=ffff\nMB:0=50\nL3:1=ffff");
        assert!(!cleaned.contains("MB:"));
        assert!(cleaned.contains("L3:0=ffff"));
    }

    #[test]
    fn formats_schemata() {
        let v = format_rdt_value(Some("L3:0=f"), Some("MB:0=50"), Some(&["SMBA:0=1".into()]));
        assert_eq!(v, "L3:0=f\nMB:0=50\nSMBA:0=1\n");
    }
}
