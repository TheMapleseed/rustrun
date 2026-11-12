//! Supplementary groups setup (C `libcrun_container_setgroups`).

use std::collections::HashMap;

use crun_oci_spec::Process;

#[derive(Debug)]
pub enum GroupsError {
    Message(String),
}

impl std::fmt::Display for GroupsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroupsError::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for GroupsError {}

#[cfg(target_os = "linux")]
fn annotation_value<'a>(
    annotations: Option<&'a HashMap<String, Option<String>>>,
    key: &str,
) -> Option<&'a str> {
    annotations?
        .get(key)
        .and_then(|v| v.as_deref())
        .filter(|s| !s.is_empty())
}

/// Whether `/proc/self/setgroups` allows changing supplementary groups.
#[cfg(target_os = "linux")]
fn can_setgroups(
    annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<bool, GroupsError> {
    // `run.oci.keep_original_groups` (anything other than "0") skips setgroups.
    if let Some(v) = annotation_value(annotations, "run.oci.keep_original_groups") {
        return Ok(v == "0");
    }
    match std::fs::read_to_string("/proc/self/setgroups") {
        Ok(content) => Ok(!content.starts_with("deny")),
        // C `can_setgroups`: ENOENT → setgroups always allowed.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(GroupsError::Message(format!(
            "openat `/proc/self/setgroups`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))),
    }
}

/// Apply `process.user.additionalGids` via `setgroups` only (C
/// `libcrun_container_setgroups`). Primary uid/gid are applied later in
/// `libcrun_set_caps` / [`crate::caps::apply_process_security`].
#[cfg(target_os = "linux")]
pub fn set_container_groups(
    process: &Process,
    annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<(), GroupsError> {
    use libcrun_sys::rustix::process::Gid;
    use libcrun_sys::rustix::thread::set_thread_groups;

    let Some(ref user) = process.user else {
        return Ok(());
    };

    let additional = user.additional_gids.as_deref().unwrap_or(&[]);
    let can = can_setgroups(annotations)?;
    if !can {
        if let Some(v) = annotation_value(annotations, "run.oci.keep_original_groups")
            && v != "0"
        {
            // Keep host groups; uid/gid still applied by caps path.
            return Ok(());
        }
        let primary = user.gid.unwrap_or(0);
        for &g in additional {
            if g != primary {
                return Err(GroupsError::Message(format!(
                    "cannot set additional gid `{g}`: setgroups is denied in the user namespace"
                )));
            }
        }
        return Ok(());
    }
    let list: Vec<Gid> = additional.iter().map(|g| Gid::from_raw(*g)).collect();
    set_thread_groups(&list).map_err(|e| {
        GroupsError::Message(format!(
            "setgroups: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_container_groups(
    _process: &Process,
    _annotations: Option<&HashMap<String, Option<String>>>,
) -> Result<(), GroupsError> {
    Ok(())
}
