//! Small string helpers (C `has_prefix` / `has_suffix` / `str_join_array`).

/// C `is_empty_string` — `None` or empty counts as empty.
pub fn is_empty_string(s: Option<&str>) -> bool {
    s.is_none_or(|v| v.is_empty())
}

/// C `has_prefix`.
pub fn has_prefix(s: &str, prefix: &str) -> bool {
    s.starts_with(prefix)
}

/// C `has_suffix`.
pub fn has_suffix(s: &str, suffix: &str) -> bool {
    s.ends_with(suffix)
}

/// Join `items[start..end]` with `sep` (C `str_join_array`).
pub fn str_join_array(start: usize, end: usize, items: &[&str], sep: &str) -> String {
    items[start.min(items.len())..end.min(items.len())].join(sep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_string() {
        assert!(is_empty_string(None));
        assert!(is_empty_string(Some("")));
        assert!(!is_empty_string(Some("x")));
    }

    #[test]
    fn prefix_suffix() {
        assert!(has_prefix("hello world", "hello"));
        assert!(has_prefix("hello", "hello"));
        assert!(has_prefix("hello", ""));
        assert!(!has_prefix("hello", "world"));
        assert!(!has_prefix("hello", "hello world"));
        assert!(!has_prefix("", "hello"));

        assert!(has_suffix("hello world", "world"));
        assert!(has_suffix("world", "world"));
        assert!(has_suffix("hello", ""));
        assert!(!has_suffix("hello", "world"));
        assert!(!has_suffix("world", "hello world"));
        assert!(!has_suffix("", "hello"));
    }

    #[test]
    fn join_array() {
        let a = ["a", "b", "c"];
        assert_eq!(str_join_array(0, 3, &a, ","), "a,b,c");
        let b = ["hello", "world"];
        assert_eq!(str_join_array(0, 2, &b, " "), "hello world");
        assert_eq!(str_join_array(0, 0, &a, ","), "");
    }
}
