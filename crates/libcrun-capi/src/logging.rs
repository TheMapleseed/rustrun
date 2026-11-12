//! Verbosity / log format + string log helpers for the C vararg trampoline.

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicI32, Ordering};

use crate::error::LibcrunErrorT;

const VERBOSITY_ERROR: c_int = 0;
const LOG_FORMAT_TEXT: i32 = 0;
const LOG_FORMAT_JSON: i32 = 1;

static VERBOSITY: AtomicI32 = AtomicI32::new(VERBOSITY_ERROR);
static LOG_FORMAT: AtomicI32 = AtomicI32::new(LOG_FORMAT_TEXT);

#[unsafe(no_mangle)]
pub extern "C" fn libcrun_set_verbosity(verbosity: c_int) {
    VERBOSITY.store(verbosity, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
pub extern "C" fn libcrun_get_verbosity() -> c_int {
    VERBOSITY.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_set_log_format(
    format: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    let Some(fmt) = (unsafe { crate::util::cstr_opt(format) }) else {
        return unsafe { crate::error::set_error(err, libc::EINVAL, "null format") };
    };
    match fmt {
        "text" => LOG_FORMAT.store(LOG_FORMAT_TEXT, Ordering::Relaxed),
        "json" => LOG_FORMAT.store(LOG_FORMAT_JSON, Ordering::Relaxed),
        _ => {
            return unsafe {
                crate::error::set_error(err, 0, &format!("unknown log format `{fmt}`"))
            };
        }
    }
    0
}

/// Called from `c/vararg.c`; takes a heap message the trampoline frees.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crun_capi_write_log_str(
    errno_: c_int,
    verbosity: c_int,
    msg: *mut c_char,
) {
    let current = VERBOSITY.load(Ordering::Relaxed);
    if verbosity > current {
        return;
    }
    let text = if msg.is_null() {
        String::new()
    } else {
        // SAFETY: trampoline NUL-terminated string.
        unsafe { CStr::from_ptr(msg).to_string_lossy().into_owned() }
    };
    if errno_ != 0 {
        let err_s = unsafe {
            let p = libc::strerror(errno_);
            if p.is_null() {
                format!("errno {errno_}")
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        eprintln!("{text}: {err_s}");
    } else {
        eprintln!("{text}");
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crun_capi_fail_with_error_str(errno_: c_int, msg: *mut c_char) -> ! {
    unsafe {
        crun_capi_write_log_str(errno_, VERBOSITY_ERROR, msg);
    }
    std::process::exit(1);
}

pub(crate) fn log_format_is_json() -> bool {
    LOG_FORMAT.load(Ordering::Relaxed) == LOG_FORMAT_JSON
}
