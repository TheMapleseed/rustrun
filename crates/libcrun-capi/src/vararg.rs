//! C variadic ABI for `libcrun_make_error` / log printers (`libcrun.h`).
//!
//! Stable Rust 1.99+ supports `c_variadic`. We format with libc `vasprintf`
//! (same as the former `c/vararg.c` trampoline) then hand the string to Rust
//! helpers — no first-party C compile step.

use std::ffi::{VaList, c_char, c_int};
use std::ptr;

use crate::error::{LibcrunErrorT, crun_capi_error_wrap_str, crun_capi_make_error_str};
use crate::logging::{crun_capi_fail_with_error_str, crun_capi_write_log_str};

const VERBOSITY_ERROR: c_int = 0;
const VERBOSITY_WARNING: c_int = 1;
const VERBOSITY_DEBUG: c_int = 2;

unsafe extern "C" {
    /// GNU / glibc: allocate and format into `*strp` (caller frees).
    fn vasprintf(strp: *mut *mut c_char, fmt: *const c_char, ap: VaList<'_>) -> c_int;
}

/// Format `fmt`/`ap` into an owned C string (NUL-terminated). On failure,
/// returns a strdup-style copy of `fmt` or `"error"`.
unsafe fn format_msg(fmt: *const c_char, ap: VaList<'_>) -> *mut c_char {
    let mut formatted: *mut c_char = ptr::null_mut();
    // SAFETY: `fmt` is caller-provided; `ap` is a live VaList; vasprintf writes
    // a malloc'd string or returns < 0.
    let rc = unsafe { vasprintf(&mut formatted, fmt, ap) };
    if rc >= 0 && !formatted.is_null() {
        return formatted;
    }
    let fallback = if fmt.is_null() {
        c"error".as_ptr()
    } else {
        fmt
    };
    // SAFETY: strdup of a NUL-terminated C string.
    let dup = unsafe { libc::strdup(fallback) };
    if dup.is_null() {
        // Match historic trampoline: abort if we cannot allocate a message.
        eprintln!("crun: out of memory formatting error message");
        std::process::abort();
    }
    dup
}

unsafe fn with_formatted_msg<R>(
    fmt: *const c_char,
    args: VaList<'_>,
    f: impl FnOnce(*mut c_char) -> R,
) -> R {
    // SAFETY: format then free the malloc'd buffer after `f` returns.
    let formatted = unsafe { format_msg(fmt, args) };
    let out = f(formatted);
    unsafe {
        libc::free(formatted.cast());
    }
    out
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_make_error(
    err: *mut LibcrunErrorT,
    status: c_int,
    fmt: *const c_char,
    args: ...
) -> c_int {
    // SAFETY: public C ABI; format then transfer to Rust error helper.
    unsafe { with_formatted_msg(fmt, args, |msg| crun_capi_make_error_str(err, status, msg)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crun_error_wrap(
    err: *mut LibcrunErrorT,
    fmt: *const c_char,
    args: ...
) -> c_int {
    if err.is_null() {
        return 0;
    }
    // SAFETY: null `*err` short-circuit matches C trampoline.
    unsafe {
        if (*err).is_null() {
            return 0;
        }
        with_formatted_msg(fmt, args, |msg| crun_capi_error_wrap_str(err, msg))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_debug(fmt: *const c_char, args: ...) {
    unsafe {
        with_formatted_msg(fmt, args, |msg| {
            crun_capi_write_log_str(0, VERBOSITY_DEBUG, msg);
        });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_warning(fmt: *const c_char, args: ...) {
    unsafe {
        with_formatted_msg(fmt, args, |msg| {
            crun_capi_write_log_str(0, VERBOSITY_WARNING, msg);
        });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_error(errno_: c_int, fmt: *const c_char, args: ...) {
    unsafe {
        with_formatted_msg(fmt, args, |msg| {
            crun_capi_write_log_str(errno_, VERBOSITY_ERROR, msg);
        });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_fail_with_error(
    errno_: c_int,
    fmt: *const c_char,
    args: ...
) -> ! {
    // SAFETY: format then noreturn log/exit (historic trampoline leaked on abort).
    let formatted = unsafe { format_msg(fmt, args) };
    unsafe { crun_capi_fail_with_error_str(errno_, formatted) }
}
