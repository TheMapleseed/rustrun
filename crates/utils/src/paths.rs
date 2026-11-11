//! Path joining helpers (C `append_paths`).

/// Maximum path components accepted by C `append_paths` (`MAX_PARTS`).
pub const APPEND_PATHS_MAX_PARTS: usize = 32;

/// Join path components, collapsing extra slashes (C `append_paths`).
///
/// Returns `Err` when more than [`APPEND_PATHS_MAX_PARTS`] non-empty parts
/// are provided.
pub fn append_paths(parts: &[&str]) -> Result<String, String> {
    let mut cleaned: Vec<&str> = Vec::new();
    for part in parts {
        let mut p = *part;
        // C uses "first kept component" rules, not first argument index.
        if cleaned.is_empty() {
            while p.starts_with("//") {
                p = &p[1..];
            }
        } else {
            p = p.trim_start_matches('/');
        }
        if p.is_empty() {
            continue;
        }
        let mut end = p.len();
        while end > 1 && p.as_bytes()[end - 1] == b'/' {
            end -= 1;
        }
        cleaned.push(&p[..end]);
        if cleaned.len() > APPEND_PATHS_MAX_PARTS {
            return Err("too many paths specified".into());
        }
    }

    if cleaned.is_empty() {
        return Ok(String::new());
    }

    let mut out = String::new();
    for (i, part) in cleaned.iter().enumerate() {
        if i > 0 && !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(part);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_paths_cases() {
        assert_eq!(
            append_paths(&["/sys/fs/cgroup/", "memory", "some/path"]).unwrap(),
            "/sys/fs/cgroup/memory/some/path"
        );
        assert_eq!(
            append_paths(&["/sys/fs/cgroup", "memory", "some/path"]).unwrap(),
            "/sys/fs/cgroup/memory/some/path"
        );
        assert_eq!(
            append_paths(&[
                "/sys/fs/cgroup////////",
                "memory////////",
                "some/path//////"
            ])
            .unwrap(),
            "/sys/fs/cgroup/memory/some/path"
        );
        assert_eq!(
            append_paths(&[
                "/sys/fs/cgroup////////",
                "memory////////",
                "///////some/path//////"
            ])
            .unwrap(),
            "/sys/fs/cgroup/memory/some/path"
        );
        assert_eq!(append_paths(&["", "//", "", "", ""]).unwrap(), "/");
        assert_eq!(append_paths(&["///", "/", "", "///", "a"]).unwrap(), "/a");
        assert_eq!(
            append_paths(&["////", "/////", "///", "", ""]).unwrap(),
            "/"
        );
        assert_eq!(append_paths(&["", "", "", "", ""]).unwrap(), "");
        assert_eq!(
            append_paths(&["", "///sys/fs/cgroup////////", "", "some/path"]).unwrap(),
            "/sys/fs/cgroup/some/path"
        );
        let many: Vec<&str> = (0..33).map(|_| "a").collect();
        assert!(append_paths(&many).is_err());
    }
}
