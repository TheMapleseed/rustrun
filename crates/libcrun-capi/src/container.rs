//! Container load / free / accessors.

use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::ptr;

use crun_rs::Container;

use crate::error::{LibcrunErrorT, set_error, set_error_from_display};
use crate::util::{cstr_opt, owned_cstring};

pub struct LibcrunContainer {
    pub inner: Container,
    /// Null-terminated config JSON for `get_config_json`.
    config_c: std::ffi::CString,
    /// Cached annotation key/value CStrings for `get_annotation_at`.
    ann_cache: Vec<(std::ffi::CString, std::ffi::CString)>,
}

fn wrap_container(inner: Container) -> LibcrunContainer {
    let config_c = owned_cstring(inner.config_json());
    let mut ann_cache = Vec::new();
    if let Some(map) = inner.spec.annotations.as_ref() {
        for (k, v) in map {
            let val = v.as_deref().unwrap_or("");
            ann_cache.push((owned_cstring(k), owned_cstring(val)));
        }
    }
    LibcrunContainer {
        inner,
        config_c,
        ann_cache,
    }
}

pub type LibcrunContainerT = *mut LibcrunContainer;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_load_from_file(
    path: *const c_char,
    err: *mut LibcrunErrorT,
) -> LibcrunContainerT {
    // SAFETY: path C string.
    let Some(path) = (unsafe { cstr_opt(path) }) else {
        unsafe {
            set_error(err, libc::EINVAL, "null path");
        }
        return ptr::null_mut();
    };
    match Container::from_file(Path::new(path)) {
        Ok(inner) => Box::into_raw(Box::new(wrap_container(inner))),
        Err(e) => {
            unsafe {
                set_error_from_display(err, &e);
            }
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_load_from_memory(
    json: *const c_char,
    err: *mut LibcrunErrorT,
) -> LibcrunContainerT {
    let Some(json) = (unsafe { cstr_opt(json) }) else {
        unsafe {
            set_error(err, libc::EINVAL, "null json");
        }
        return ptr::null_mut();
    };
    match Container::from_memory(json) {
        Ok(inner) => Box::into_raw(Box::new(wrap_container(inner))),
        Err(e) => {
            unsafe {
                set_error_from_display(err, &e);
            }
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_free(container: LibcrunContainerT) {
    if container.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(container));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_get_config_json(
    container: LibcrunContainerT,
    err: *mut LibcrunErrorT,
) -> *const c_char {
    if container.is_null() {
        unsafe {
            set_error(err, libc::EINVAL, "null container");
        }
        return ptr::null();
    }
    let _ = err;
    unsafe { (*container).config_c.as_ptr() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_get_annotation(
    container: LibcrunContainerT,
    key: *const c_char,
) -> *const c_char {
    if container.is_null() {
        return ptr::null();
    }
    let Some(key) = (unsafe { cstr_opt(key) }) else {
        return ptr::null();
    };
    let ctr = unsafe { &*container };
    for (k, v) in &ctr.ann_cache {
        if k.to_str().ok() == Some(key) {
            return v.as_ptr();
        }
    }
    ptr::null()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_get_annotations_len(
    container: LibcrunContainerT,
) -> usize {
    if container.is_null() {
        return 0;
    }
    unsafe { (*container).inner.annotations_len() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_get_annotation_at(
    container: LibcrunContainerT,
    index: usize,
    key: *mut *const c_char,
    value: *mut *const c_char,
) -> c_int {
    if container.is_null() || key.is_null() || value.is_null() {
        return -1;
    }
    let ctr = unsafe { &*container };
    if index >= ctr.ann_cache.len() {
        return -1;
    }
    let (k, v) = &ctr.ann_cache[index];
    unsafe {
        *key = k.as_ptr();
        *value = v.as_ptr();
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_get_uid(container: LibcrunContainerT) -> libc::uid_t {
    if container.is_null() {
        return 0;
    }
    unsafe { (*container).inner.host_uid }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_get_gid(container: LibcrunContainerT) -> libc::gid_t {
    if container.is_null() {
        return 0;
    }
    unsafe { (*container).inner.host_gid }
}
