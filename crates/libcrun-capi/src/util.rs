//! Shared FFI helpers.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;

pub(crate) unsafe fn cstr_opt<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    // SAFETY: caller passes a valid C string or null.
    unsafe { CStr::from_ptr(p).to_str().ok() }
}

/// Allocate a C string with `libc::malloc` so callers can `free()` it.
pub(crate) fn malloc_cstring(s: &str) -> Result<*mut c_char, ()> {
    let bytes = s.as_bytes();
    let len = bytes.len();
    // SAFETY: malloc + copy; null-terminate.
    unsafe {
        let p = libc::malloc(len + 1) as *mut c_char;
        if p.is_null() {
            return Err(());
        }
        ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, p, len);
        *p.add(len) = 0;
        Ok(p)
    }
}

pub(crate) fn owned_cstring(s: &str) -> CString {
    CString::new(s).unwrap_or_else(|_| CString::default())
}
