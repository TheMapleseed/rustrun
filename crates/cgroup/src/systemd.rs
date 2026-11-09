//! systemd cgroup manager (`StartTransientUnit` scope).
//!
//! Enabled with the `systemd` feature (zbus). Without it, callers get a clear error.

use crate::mode::CgroupError;
#[cfg(feature = "systemd")]
use crate::resources::update_cgroup_resources;
use crun_oci_spec::LinuxResources;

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

/// Move `pid` into a transient systemd scope (feature `systemd`).
///
/// When `subgroup` is set (`run.oci.systemd.subgroup`), creates that directory
/// under the scope and moves `pid` into it.
#[cfg(feature = "systemd")]
pub fn enter_systemd(
    id: &str,
    cgroups_path: Option<&str>,
    pid: i32,
    resources: Option<&LinuxResources>,
    user: bool,
    subgroup: Option<&str>,
) -> Result<SystemdCgroupStatus, CgroupError> {
    use zbus::blocking::Connection;
    use zbus::zvariant::{ObjectPath, OwnedValue, Value};

    let (scope, slice) = scope_and_slice(id, cgroups_path, user);
    let conn = if user {
        Connection::session()
    } else {
        Connection::system()
    }
    .map_err(|e| CgroupError::Message(format!("systemd bus connect: {e}")))?;

    let proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .map_err(|e| CgroupError::Message(format!("systemd proxy: {e}")))?;

    fn ov<'a, T: Into<Value<'a>>>(v: T) -> Result<OwnedValue, CgroupError> {
        OwnedValue::try_from(v.into())
            .map_err(|e| CgroupError::Message(format!("systemd property: {e}")))
    }

    let props: Vec<(String, OwnedValue)> = vec![
        ("Slice".into(), ov(slice.as_str())?),
        ("DefaultDependencies".into(), ov(false)?),
        ("Delegate".into(), ov(true)?),
        ("CPUAccounting".into(), ov(true)?),
        ("MemoryAccounting".into(), ov(true)?),
        ("IOAccounting".into(), ov(true)?),
        ("TasksAccounting".into(), ov(true)?),
        ("PIDs".into(), ov(vec![pid as u32])?),
    ];
    // Convert for the call: a(sv)
    let props_sv: Vec<(&str, Value<'_>)> = props
        .iter()
        .map(|(k, v)| (k.as_str(), Value::from(v)))
        .collect();
    let aux: &[(&str, &[(&str, Value<'_>)])] = &[];

    let _job: ObjectPath<'_> = proxy
        .call(
            "StartTransientUnit",
            &(scope.as_str(), "fail", props_sv, aux),
        )
        .map_err(|e| CgroupError::Message(format!("StartTransientUnit `{scope}`: {e}")))?;

    let mut path = read_unified_cgroup_for_pid(pid).unwrap_or_else(|| format!("/{scope}"));
    if let Some(sub) = subgroup.filter(|s| !s.is_empty() && *s != ".") {
        let sub_path = format!("{}/{}", path.trim_end_matches('/'), sub.trim_matches('/'));
        let abs = format!("{}{}", crate::mode::CGROUP_ROOT, sub_path);
        std::fs::create_dir_all(&abs)
            .map_err(|e| CgroupError::Message(format!("create systemd subgroup `{abs}`: {e}")))?;
        crate::move_pid::move_process_to_cgroup(pid, &sub_path, None)?;
        path = sub_path;
    }
    if let Some(res) = resources {
        let _ = update_cgroup_resources(&path, res);
    }
    Ok(SystemdCgroupStatus { path, scope })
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
pub fn enter_systemd(
    _id: &str,
    _cgroups_path: Option<&str>,
    _pid: i32,
    _resources: Option<&LinuxResources>,
    _user: bool,
    _subgroup: Option<&str>,
) -> Result<SystemdCgroupStatus, CgroupError> {
    Err(CgroupError::Message(
        "systemd cgroup support not built (enable crun-cgroup feature `systemd`)".into(),
    ))
}

/// Stop a transient scope (best-effort).
#[cfg(feature = "systemd")]
pub fn destroy_systemd_scope(scope: &str, user: bool) -> Result<(), CgroupError> {
    if scope.is_empty() {
        return Ok(());
    }
    use zbus::blocking::Connection;
    use zbus::zvariant::ObjectPath;

    let conn = if user {
        Connection::session()
    } else {
        Connection::system()
    }
    .map_err(|e| CgroupError::Message(format!("systemd bus connect: {e}")))?;

    let proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .map_err(|e| CgroupError::Message(format!("systemd proxy: {e}")))?;

    let _job: ObjectPath<'_> = proxy
        .call("StopUnit", &(scope, "replace"))
        .map_err(|e| CgroupError::Message(format!("StopUnit `{scope}`: {e}")))?;
    Ok(())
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
}
