//! `libcrun_error_*` and string helpers used by the C vararg trampoline.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::ptr;

/// C `struct libcrun_error_s`.
#[repr(C)]
pub struct LibcrunError {
    pub status: c_int,
    pub msg: *mut c_char,
}

pub type LibcrunErrorT = *mut LibcrunError;

/// Set `*err` from a Rust error message (status 0 → return -1).
pub(crate) unsafe fn set_error(err: *mut LibcrunErrorT, status: c_int, msg: &str) -> c_int {
    if err.is_null() {
        return if status == 0 { -1 } else { -status - 1 };
    }
    let c_msg = match CString::new(msg) {
        Ok(c) => c,
        Err(_) => match CString::new("error") {
            Ok(c) => c,
            Err(_) => return if status == 0 { -1 } else { -status - 1 },
        },
    };
    let boxed = Box::new(LibcrunError {
        status,
        msg: c_msg.into_raw(),
    });
    // SAFETY: caller owns `*err` per libcrun.h; we allocate a fresh object.
    unsafe {
        *err = Box::into_raw(boxed);
    }
    if status == 0 { -1 } else { -status - 1 }
}

pub(crate) unsafe fn set_error_from_display(
    err: *mut LibcrunErrorT,
    e: &dyn std::fmt::Display,
) -> c_int {
    // SAFETY: forwarded to [`set_error`].
    unsafe { set_error(err, 0, &e.to_string()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_error_get_status(err: LibcrunErrorT) -> c_int {
    if err.is_null() {
        return 0;
    }
    // SAFETY: `err` from libcrun_make_error / set_error.
    unsafe { (*err).status }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_error_get_message(err: LibcrunErrorT) -> *const c_char {
    if err.is_null() {
        return ptr::null();
    }
    // SAFETY: `err` from set_error; msg is a CString raw pointer.
    unsafe { (*err).msg }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_error_release(err: *mut LibcrunErrorT) -> c_int {
    if err.is_null() {
        return 0;
    }
    // SAFETY: take ownership of pointer previously from Box::into_raw.
    unsafe {
        let p = *err;
        if !p.is_null() {
            let boxed = Box::from_raw(p);
            if !boxed.msg.is_null() {
                drop(CString::from_raw(boxed.msg));
            }
            *err = ptr::null_mut();
        }
    }
    0
}

/// Called from `c/vararg.c` after `vasprintf`. Takes ownership of `msg` (freed by caller).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crun_capi_make_error_str(
    err: *mut LibcrunErrorT,
    status: c_int,
    msg: *mut c_char,
) -> c_int {
    let text = if msg.is_null() {
        "error".to_string()
    } else {
        // SAFETY: trampoline passes a NUL-terminated heap string.
        unsafe { CStr::from_ptr(msg).to_string_lossy().into_owned() }
    };
    unsafe { set_error(err, status, &text) }
}

/// Prefix an existing error message (C `crun_error_wrap`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crun_capi_error_wrap_str(
    err: *mut LibcrunErrorT,
    prefix: *mut c_char,
) -> c_int {
    if err.is_null() {
        return 0;
    }
    unsafe {
        let p = *err;
        if p.is_null() {
            return 0;
        }
        let old = if (*p).msg.is_null() {
            String::new()
        } else {
            CStr::from_ptr((*p).msg).to_string_lossy().into_owned()
        };
        let pref = if prefix.is_null() {
            String::new()
        } else {
            CStr::from_ptr(prefix).to_string_lossy().into_owned()
        };
        let new_msg = if pref.is_empty() {
            old
        } else if old.is_empty() {
            pref
        } else {
            format!("{pref}: {old}")
        };
        if !(*p).msg.is_null() {
            drop(CString::from_raw((*p).msg));
        }
        (*p).msg = match CString::new(new_msg) {
            Ok(c) => c.into_raw(),
            Err(_) => ptr::null_mut(),
        };
        -(*p).status - 1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_error_report_and_release(err: *mut LibcrunErrorT) {
    if err.is_null() {
        return;
    }
    // SAFETY: read then release.
    unsafe {
        let p = *err;
        if !p.is_null() {
            let status = (*p).status;
            let msg = if (*p).msg.is_null() {
                ""
            } else {
                CStr::from_ptr((*p).msg).to_str().unwrap_or("")
            };
            if status != 0 {
                eprintln!("{msg}: {}", crun_errno_str(status));
            } else {
                eprintln!("{msg}");
            }
        }
        let _ = libcrun_error_release(err);
    }
}

fn crun_errno_str(status: c_int) -> String {
    // SAFETY: strerror is the C ABI message source for status.
    unsafe {
        let p = libc::strerror(status);
        if p.is_null() {
            return format!("errno {status}");
        }
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}
