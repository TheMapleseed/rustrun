//! Raw signal number → rustix `Signal` (incl. realtime range).

use rustix::process::Signal;

/// Build a rustix [`Signal`] from a raw positive number (incl. realtime).
///
/// C `str2sig` returns arbitrary values from `strtol` / the gperf table;
/// rustix's safe constructors omit the RT range, so this wraps
/// `Signal::from_raw_nonzero_unchecked`.
pub fn signal_from_number(sig: i32) -> Option<Signal> {
    let n = std::num::NonZeroI32::new(sig)?;
    // SAFETY: `sig` is a positive signal number used only for kill(2).
    #[allow(unsafe_code)]
    Some(unsafe { Signal::from_raw_nonzero_unchecked(n) })
}
