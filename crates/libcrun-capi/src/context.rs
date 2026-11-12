//! `libcrun_context_*`.

use std::os::raw::{c_char, c_int};
use std::ptr;

use crun_rs::RuntimeContext;

use crate::error::LibcrunErrorT;
use crate::util::{cstr_opt, owned_cstring};

/// Opaque context: heap `RuntimeContext` plus cached CStrings for getters.
pub struct LibcrunContext {
    pub inner: RuntimeContext,
    state_root_c: Option<std::ffi::CString>,
    pid_file_c: Option<std::ffi::CString>,
}

pub type LibcrunContextT = *mut LibcrunContext;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_new(
    id: *const c_char,
    state_root: *const c_char,
    err: *mut LibcrunErrorT,
) -> LibcrunContextT {
    // SAFETY: optional C strings from caller.
    let id = unsafe { cstr_opt(id) }.map(str::to_string);
    let state_root = unsafe { cstr_opt(state_root) }.map(str::to_string);
    let inner = RuntimeContext {
        id,
        state_root,
        ..Default::default()
    };
    let boxed = Box::new(LibcrunContext {
        state_root_c: inner
            .state_root
            .as_deref()
            .map(owned_cstring),
        pid_file_c: None,
        inner,
    });
    let _ = err;
    Box::into_raw(boxed)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_free(ctx: LibcrunContextT) {
    if ctx.is_null() {
        return;
    }
    // SAFETY: paired with context_new.
    unsafe {
        drop(Box::from_raw(ctx));
    }
}

macro_rules! ctx_set_string {
    ($name:ident, $field:ident) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: LibcrunContextT, value: *const c_char) {
            if ctx.is_null() {
                return;
            }
            // SAFETY: ctx from context_new; value optional C string.
            unsafe {
                (*ctx).inner.$field = cstr_opt(value).map(str::to_string);
            }
        }
    };
}

ctx_set_string!(libcrun_context_set_id, id);
ctx_set_string!(libcrun_context_set_state_root, state_root);
ctx_set_string!(libcrun_context_set_bundle, bundle);
ctx_set_string!(libcrun_context_set_console_socket, console_socket);
ctx_set_string!(libcrun_context_set_pid_file, pid_file);
ctx_set_string!(libcrun_context_set_notify_socket, notify_socket);
ctx_set_string!(libcrun_context_set_handler, handler);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_get_state_root(ctx: LibcrunContextT) -> *const c_char {
    if ctx.is_null() {
        return ptr::null();
    }
    // SAFETY: refresh cache then return pointer owned by ctx.
    unsafe {
        (*ctx).state_root_c = (*ctx).inner.state_root.as_deref().map(owned_cstring);
        match &(*ctx).state_root_c {
            Some(c) => c.as_ptr(),
            None => ptr::null(),
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_get_pid_file(ctx: LibcrunContextT) -> *const c_char {
    if ctx.is_null() {
        return ptr::null();
    }
    unsafe {
        (*ctx).pid_file_c = (*ctx).inner.pid_file.as_deref().map(owned_cstring);
        match &(*ctx).pid_file_c {
            Some(c) => c.as_ptr(),
            None => ptr::null(),
        }
    }
}

macro_rules! ctx_set_bool {
    ($name:ident, $field:ident) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: LibcrunContextT, value: bool) {
            if ctx.is_null() {
                return;
            }
            unsafe {
                (*ctx).inner.$field = value;
            }
        }
    };
}

ctx_set_bool!(libcrun_context_set_systemd_cgroup, systemd_cgroup);
ctx_set_bool!(libcrun_context_set_detach, detach);
ctx_set_bool!(libcrun_context_set_no_new_keyring, no_new_keyring);
ctx_set_bool!(libcrun_context_set_no_pivot, no_pivot);
ctx_set_bool!(libcrun_context_set_force_no_cgroup, force_no_cgroup);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_set_preserve_fds(ctx: LibcrunContextT, n: c_int) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        (*ctx).inner.preserve_fds = n.max(0) as u32;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_get_preserve_fds(ctx: LibcrunContextT) -> c_int {
    if ctx.is_null() {
        return 0;
    }
    unsafe { (*ctx).inner.preserve_fds as c_int }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_set_listen_fds(ctx: LibcrunContextT, n: c_int) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        (*ctx).inner.listen_fds = n.max(0) as u32;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_set_args(
    _ctx: LibcrunContextT,
    _argc: c_int,
    _argv: *mut *mut c_char,
) {
    // C stores argv for process name rewrite; Rust CLI handles this before
    // calling into libcrun. No-op for bindings.
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_close_inherited_fds(
    ctx: LibcrunContextT,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        // SAFETY: use error helper.
        return unsafe { crate::error::set_error(err, libc::EINVAL, "null context") };
    }
    // Bindings rarely need the full CLOEXEC walk; succeed as a no-op.
    let _ = (ctx, err);
    0
}

pub type LibcrunOutputHandler =
    Option<unsafe extern "C" fn(c_int, *const c_char, c_int, *mut std::ffi::c_void)>;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_set_output_handler(
    _ctx: LibcrunContextT,
    _handler: LibcrunOutputHandler,
    _arg: *mut std::ffi::c_void,
) {
    // Rust CLI uses process-wide logging; bindings keep the default stderr path.
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_init_logging(
    _ctx: LibcrunContextT,
    log: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    let path = unsafe { cstr_opt(log) }.map(str::to_string);
    let format = if crate::logging::log_format_is_json() {
        Some("json")
    } else {
        Some("text")
    };
    crun_utils::init_logging(path, format);
    let _ = err;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_context_get_handler_feature_tags(
    _ctx: LibcrunContextT,
    err: *mut LibcrunErrorT,
) -> *mut *mut c_char {
    let tags = crun_rs::HandlerManager::new().feature_tags();
    if tags.is_empty() {
        let _ = err;
        return ptr::null_mut();
    }
    // Allocate NULL-terminated array of malloc'd strings (caller frees each + array).
    let n = tags.len();
    let arr = unsafe { libc::malloc((n + 1) * std::mem::size_of::<*mut c_char>()) as *mut *mut c_char };
    if arr.is_null() {
        unsafe {
            crate::error::set_error(err, libc::ENOMEM, "out of memory");
        }
        return ptr::null_mut();
    }
    for (i, t) in tags.iter().enumerate() {
        match crate::util::malloc_cstring(t) {
            Ok(p) => unsafe {
                *arr.add(i) = p;
            },
            Err(()) => {
                for j in 0..i {
                    unsafe {
                        libc::free(*arr.add(j) as *mut _);
                    }
                }
                unsafe {
                    libc::free(arr as *mut _);
                    crate::error::set_error(err, libc::ENOMEM, "out of memory");
                }
                return ptr::null_mut();
            }
        }
    }
    unsafe {
        *arr.add(n) = ptr::null_mut();
    }
    arr
}
