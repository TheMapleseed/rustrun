//! Annotation lookup helpers (`find_annotation` / `run.oci.*`).

use std::collections::HashMap;

/// Look up a non-empty annotation value (C `find_annotation`).
pub fn find_annotation<'a>(
    annotations: Option<&'a HashMap<String, Option<String>>>,
    key: &str,
) -> Option<&'a str> {
    annotations?
        .get(key)
        .and_then(|v| v.as_deref())
        .filter(|s| !s.is_empty())
}

/// `run.oci.systemd.subgroup` — optional cgroup subgroup under the scope.
pub fn systemd_subgroup(annotations: Option<&HashMap<String, Option<String>>>) -> Option<&str> {
    find_annotation(annotations, "run.oci.systemd.subgroup")
}

/// `run.oci.delegate-cgroup` — delegate cgroup path (best-effort consumers).
pub fn delegate_cgroup(annotations: Option<&HashMap<String, Option<String>>>) -> Option<&str> {
    find_annotation(annotations, "run.oci.delegate-cgroup")
}

/// `run.oci.systemd.force_cgroup_v1` — destination path for name=systemd override.
pub fn force_cgroup_v1_dest(annotations: Option<&HashMap<String, Option<String>>>) -> Option<&str> {
    find_annotation(annotations, "run.oci.systemd.force_cgroup_v1")
}

/// True when `run.oci.systemd.force_cgroup_v1` is set.
pub fn force_cgroup_v1(annotations: Option<&HashMap<String, Option<String>>>) -> bool {
    force_cgroup_v1_dest(annotations).is_some()
}

/// `run.oci.mount_context_type` — SELinux/AppArmor mount context type.
pub fn mount_context_type(annotations: Option<&HashMap<String, Option<String>>>) -> Option<&str> {
    find_annotation(annotations, "run.oci.mount_context_type")
}

/// `run.oci.seccomp_fail_unknown_syscall` — treat unknown syscalls as hard errors.
pub fn seccomp_fail_unknown_syscall(annotations: Option<&HashMap<String, Option<String>>>) -> bool {
    match find_annotation(annotations, "run.oci.seccomp_fail_unknown_syscall") {
        Some(v) => v != "0" && !v.eq_ignore_ascii_case("false"),
        None => false,
    }
}

/// `run.oci.handler` — custom handler name.
pub fn handler_name(annotations: Option<&HashMap<String, Option<String>>>) -> Option<&str> {
    find_annotation(annotations, "run.oci.handler")
}

/// `run.oci.seccomp.plugins` — colon-separated seccomp notify plugin paths.
pub fn seccomp_plugins(annotations: Option<&HashMap<String, Option<String>>>) -> Option<&str> {
    find_annotation(annotations, "run.oci.seccomp.plugins")
}

/// `run.oci.seccomp.receiver` — alternate seccomp notify receiver path.
pub fn seccomp_receiver(annotations: Option<&HashMap<String, Option<String>>>) -> Option<&str> {
    find_annotation(annotations, "run.oci.seccomp.receiver")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_present_and_skips_empty() {
        let mut m = HashMap::new();
        m.insert("run.oci.handler".into(), Some("wasm".into()));
        m.insert("run.oci.empty".into(), Some(String::new()));
        m.insert("run.oci.null".into(), None);
        assert_eq!(find_annotation(Some(&m), "run.oci.handler"), Some("wasm"));
        assert!(find_annotation(Some(&m), "run.oci.empty").is_none());
        assert!(find_annotation(Some(&m), "run.oci.null").is_none());
        assert!(find_annotation(None, "x").is_none());
    }
}
