//! Cgroup v1 subsystem initialization (C `cgroup-setup.c`).

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use crun_oci_spec::LinuxResources;

use crate::mode::CgroupError;

fn open_cpuset_file(dir: &Path, names: &[&str]) -> Result<fs::File, CgroupError> {
    let mut last_err = None;
    // C always names the primary file in the open error (`cpuset.cpus` / `cpuset.mems`).
    let primary = names.first().copied().unwrap_or("cpuset.cpus");
    for name in names {
        let path = dir.join(name);
        match fs::OpenOptions::new().read(true).write(true).open(&path) {
            Ok(f) => return Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                last_err = Some(e);
                continue;
            }
            Err(e) => {
                return Err(CgroupError::Message(format!(
                    "open `{}/{}`: {}",
                    dir.display(),
                    primary,
                    crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
                )));
            }
        }
    }
    Err(CgroupError::Message(format!(
        "open `{}/{}`: {}",
        dir.display(),
        primary,
        last_err
            .map(|e| crun_utils::errno_message(e.raw_os_error().unwrap_or(0)))
            .unwrap_or_else(|| "No such file or directory".into())
    )))
}

fn read_cpuset_value(file: &mut fs::File, label: &str) -> Result<String, CgroupError> {
    let mut buf = String::new();
    file.read_to_string(&mut buf).map_err(|e| {
        CgroupError::Message(format!(
            "read from `{label}`: {}",
            crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
        ))
    })?;
    let mut s = buf;
    if s.starts_with('\n') {
        s.clear();
    } else {
        s = s.trim_end_matches('\n').to_string();
    }
    Ok(s)
}

/// Walk parents until `cpuset.cpus` / `cpuset.mems` are non-empty, then write
/// those (or OCI resource overrides) into the leaf. C `initialize_cpuset_subsystem_rec`.
fn initialize_cpuset_subsystem_rec(
    path: &Path,
    cpus: &mut String,
    mems: &mut String,
    resources: Option<&LinuxResources>,
) -> Result<(), CgroupError> {
    let mut cpus_file = if cpus.is_empty() {
        Some(open_cpuset_file(path, &["cpuset.cpus", "cpus"])?)
    } else {
        None
    };
    let mut mems_file = if mems.is_empty() {
        Some(open_cpuset_file(path, &["cpuset.mems", "mems"])?)
    } else {
        None
    };

    let mut has_cpus = false;
    let mut has_mems = false;

    if let Some(ref mut f) = cpus_file {
        *cpus = read_cpuset_value(f, "cpuset.cpus")?;
        if !cpus.is_empty() {
            has_cpus = true;
        }
    }
    if let Some(ref mut f) = mems_file {
        *mems = read_cpuset_value(f, "cpuset.mems")?;
        if !mems.is_empty() {
            has_mems = true;
        }
    }

    if (cpus.is_empty() || mems.is_empty())
        && let Some(parent) = path.parent()
        && parent != Path::new("/")
        && parent.as_os_str().len() > 1
    {
        // Ignore parent errors; still try to write what we have.
        let _ = initialize_cpuset_subsystem_rec(parent, cpus, mems, resources);
    }

    if let Some(cpu) = resources.and_then(|r| r.cpu.as_ref()) {
        if let Some(ref c) = cpu.cpus
            && !has_cpus
        {
            *cpus = c.clone();
        }
        if let Some(ref m) = cpu.mems
            && !has_mems
        {
            *mems = m.clone();
        }
    }

    if let Some(ref mut f) = cpus_file
        && !cpus.is_empty()
    {
        f.write_all(cpus.as_bytes()).map_err(|e| {
            CgroupError::Message(format!(
                "write `cpuset.cpus`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }
    if let Some(ref mut f) = mems_file
        && !mems.is_empty()
    {
        f.write_all(mems.as_bytes()).map_err(|e| {
            CgroupError::Message(format!(
                "write `cpuset.mems`: {}",
                crun_utils::errno_message(e.raw_os_error().unwrap_or(0))
            ))
        })?;
    }

    Ok(())
}

/// C `initialize_cpuset_subsystem`.
pub fn initialize_cpuset_subsystem(path: &Path) -> Result<(), CgroupError> {
    initialize_cpuset_subsystem_resources(path, None)
}

/// C `initialize_cpuset_subsystem_resources`.
pub fn initialize_cpuset_subsystem_resources(
    path: &Path,
    resources: Option<&LinuxResources>,
) -> Result<(), CgroupError> {
    let mut cpus = String::new();
    let mut mems = String::new();
    initialize_cpuset_subsystem_rec(path, &mut cpus, &mut mems, resources)
}

/// C `initialize_memory_subsystem` — reset legacy memory limits to unlimited.
pub fn initialize_memory_subsystem(path: &Path) -> Result<(), CgroupError> {
    const FILES: &[&str] = &[
        "memory.limit_in_bytes",
        "memory.kmem.limit_in_bytes",
        "memory.memsw.limit_in_bytes",
    ];
    for name in FILES {
        let file = path.join(name);
        if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&file) {
            let _ = f.write_all(b"-1");
        }
    }
    Ok(())
}

/// After creating a v1 subsystem dir, run the matching C init helpers.
pub fn maybe_init_v1_subsystem(subsystem: &str, abs_dir: &Path) -> Result<(), CgroupError> {
    match subsystem {
        "cpuset" => initialize_cpuset_subsystem(abs_dir),
        "memory" => initialize_memory_subsystem(abs_dir),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_init_missing_dir_ok() {
        assert!(initialize_memory_subsystem(Path::new("/no/such/cgroup/dir")).is_ok());
    }
}
