//! Time helpers (C `get_current_timestamp`).

use std::time::{SystemTime, UNIX_EPOCH};

/// Format the current UTC time as `YYYY-MM-DDTHH:MM:SS.uuuuuuZ` (C `get_current_timestamp`).
pub fn get_current_timestamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let usec = dur.subsec_micros();
    format_timestamp_parts(secs, usec)
}

/// Format a Unix timestamp + microseconds (for tests).
pub fn format_timestamp_parts(secs: i64, usec: u32) -> String {
    // Civil UTC date from Unix seconds without pulling in chrono.
    let (y, mo, d, h, mi, s) = civil_utc_from_unix(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{usec:06}Z")
}

fn civil_utc_from_unix(secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    // Algorithm from Howard Hinnant's `civil_from_days` (public domain).
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let tod = secs.rem_euclid(86_400) as u32;
    let h = tod / 3600;
    let mi = (tod % 3600) / 60;
    let s = tod % 60;
    (y as i32, m, d, h, mi, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_format_shape() {
        let t = get_current_timestamp();
        assert!(t.starts_with('2'), "year prefix: {t}");
        assert!(t.contains('T'), "missing T: {t}");
        assert!(t.ends_with('Z'), "missing Z: {t}");
        assert_eq!(t.len(), "YYYY-MM-DDTHH:MM:SS.uuuuuuZ".len());
    }

    #[test]
    fn known_unix_epoch() {
        assert_eq!(format_timestamp_parts(0, 0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(
            format_timestamp_parts(1_704_067_200, 123_456),
            "2024-01-01T00:00:00.123456Z"
        );
    }
}
