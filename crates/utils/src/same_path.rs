//! Path component comparison (C `same_path` / `next_path_component`).

/// Advance past leading slashes and `.` components; return `(component, rest)`.
///
/// Empty component with empty rest means end of path.
fn next_path_component(path: &str) -> (&str, &str) {
    let mut p = path.trim_start_matches('/');
    loop {
        if p.is_empty() {
            return ("", "");
        }
        let len = p.find('/').unwrap_or(p.len());
        let comp = &p[..len];
        let rest = if len < p.len() { &p[len + 1..] } else { "" };
        // Skip "." components (C `next_path_component`).
        if comp == "." {
            p = rest.trim_start_matches('/');
            continue;
        }
        return (comp, rest);
    }
}

/// Whether `a` and `b` are the same path ignoring repeated/leading/trailing
/// slashes and `.` components. `".."` is compared literally (C `same_path`).
pub fn same_path(a: &str, b: &str) -> bool {
    let mut a = a;
    let mut b = b;
    loop {
        let (ca, ra) = next_path_component(a);
        let (cb, rb) = next_path_component(b);
        if ca != cb {
            return false;
        }
        if ca.is_empty() {
            return true;
        }
        a = ra;
        b = rb;
    }
}

/// Whether `paths[i]` matches any earlier entry under [`same_path`].
pub fn is_duplicate_path(paths: &[impl AsRef<str>], i: usize) -> bool {
    let Some(cur) = paths.get(i) else {
        return false;
    };
    let cur = cur.as_ref();
    if cur.is_empty() {
        return false;
    }
    paths[..i].iter().any(|p| same_path(p.as_ref(), cur))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_path_ignores_slashes_and_dots() {
        assert!(same_path("/a/b", "a/b"));
        assert!(same_path("/a//b/", "a/./b"));
        assert!(same_path("a/../b", "a/../b"));
        assert!(!same_path("a/b", "a/c"));
        assert!(!same_path("a/../b", "b")); // ".." not resolved
        assert!(same_path("/", ""));
        assert!(same_path("///", "."));
    }

    #[test]
    fn duplicate_detection() {
        let paths = ["/proc/acpi", "/proc/./acpi/", "/sys"];
        assert!(!is_duplicate_path(&paths, 0));
        assert!(is_duplicate_path(&paths, 1));
        assert!(!is_duplicate_path(&paths, 2));
    }
}
