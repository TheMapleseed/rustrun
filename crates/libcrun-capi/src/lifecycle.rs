//! Lifecycle + JSON helpers + list.

use std::os::raw::{c_char, c_int};
use std::ptr;

use crun_rs::{ExecOptions, FeaturesConfig, default_spec_json, features_json};

use crate::container::LibcrunContainerT;
use crate::context::LibcrunContextT;
use crate::error::{LibcrunErrorT, set_error, set_error_from_display};
use crate::util::{cstr_opt, malloc_cstring};

const CREATE_OPTIONS_PREFORK: u32 = 1 << 0;
const RUN_OPTIONS_PREFORK: u32 = 1 << 0;
const RUN_OPTIONS_KEEP: u32 = 1 << 1;

/// # Safety
/// `ctx` must be non-null and from `libcrun_context_new`.
unsafe fn ctx_id_bundle(ctx: LibcrunContextT) -> Result<(String, String), String> {
    // SAFETY: caller validated non-null.
    let ctx = unsafe { &*ctx };
    let id = ctx
        .inner
        .id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "container id not set".to_string())?
        .to_string();
    let bundle = ctx
        .inner
        .bundle
        .as_deref()
        .unwrap_or(".")
        .to_string();
    Ok((id, bundle))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_run(
    ctx: LibcrunContextT,
    container: LibcrunContainerT,
    options: u32,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() || container.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null ctx/container") };
    }
    if options & RUN_OPTIONS_PREFORK != 0 {
        unsafe {
            (*ctx).inner.prefork = true;
        }
    }
    if options & RUN_OPTIONS_KEEP != 0 {
        unsafe {
            (*ctx).inner.keep = true;
        }
    }
    let (id, bundle) = match unsafe { ctx_id_bundle(ctx) } {
        Ok(v) => v,
        Err(m) => return unsafe { set_error(err, 0, &m) },
    };
    let ctr = unsafe { (*container).inner.clone() };
    match unsafe { (*ctx).inner.run_with_container(&id, &bundle, ctr) } {
        Ok(code) => code,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_create(
    ctx: LibcrunContextT,
    container: LibcrunContainerT,
    options: u32,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() || container.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null ctx/container") };
    }
    if options & CREATE_OPTIONS_PREFORK != 0 {
        unsafe {
            (*ctx).inner.prefork = true;
        }
    }
    let (id, bundle) = match unsafe { ctx_id_bundle(ctx) } {
        Ok(v) => v,
        Err(m) => return unsafe { set_error(err, 0, &m) },
    };
    let ctr = unsafe { (*container).inner.clone() };
    match unsafe { (*ctx).inner.create_with_container(&id, &bundle, ctr, true) } {
        Ok(created) => {
            // Drop wait fds — C create returns pid; bindings don't hold masters.
            drop(created);
            0
        }
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_start(
    ctx: LibcrunContextT,
    id: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    match unsafe { (*ctx).inner.start(id) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_delete(
    ctx: LibcrunContextT,
    id: *const c_char,
    force: bool,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    match unsafe { (*ctx).inner.delete(id, force) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_kill(
    ctx: LibcrunContextT,
    id: *const c_char,
    signal: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let signal = unsafe { cstr_opt(signal) }.unwrap_or("SIGTERM");
    match unsafe { (*ctx).inner.kill(id, signal) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_killall(
    ctx: LibcrunContextT,
    id: *const c_char,
    signal: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let signal = unsafe { cstr_opt(signal) }.unwrap_or("SIGTERM");
    match unsafe { (*ctx).inner.killall(id, signal) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_pause(
    ctx: LibcrunContextT,
    id: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    match unsafe { (*ctx).inner.pause(id) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_unpause(
    ctx: LibcrunContextT,
    id: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    match unsafe { (*ctx).inner.resume(id) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_update(
    ctx: LibcrunContextT,
    id: *const c_char,
    content: *const c_char,
    len: usize,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    if content.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null content") };
    }
    // SAFETY: caller passes `len` bytes; may not be NUL-terminated.
    let bytes = unsafe { std::slice::from_raw_parts(content.cast::<u8>(), len) };
    let json = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => {
            return unsafe { set_error(err, 0, &format!("invalid resources utf-8: {e}")) };
        }
    };
    match unsafe { (*ctx).inner.update_from_json(id, json) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_update_from_file(
    ctx: LibcrunContextT,
    id: *const c_char,
    file: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let Some(file) = (unsafe { cstr_opt(file) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null file") };
    };
    match unsafe { (*ctx).inner.update_from_file(id, file) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[repr(C)]
pub struct LibcrunUpdateValue {
    pub section: *const c_char,
    pub name: *const c_char,
    pub numeric: bool,
    pub value: *const c_char,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_update_from_values(
    ctx: LibcrunContextT,
    id: *const c_char,
    values: *mut LibcrunUpdateValue,
    len: usize,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    if values.is_null() && len > 0 {
        return unsafe { set_error(err, libc::EINVAL, "null values") };
    }
    let mut triples = Vec::with_capacity(len);
    for i in 0..len {
        // SAFETY: values is an array of len elements.
        let v = unsafe { &*values.add(i) };
        let section = unsafe { cstr_opt(v.section) }.unwrap_or("").to_string();
        let name = unsafe { cstr_opt(v.name) }.unwrap_or("").to_string();
        let value = unsafe { cstr_opt(v.value) }.unwrap_or("").to_string();
        triples.push((section, name, v.numeric, value));
    }
    match unsafe { (*ctx).inner.update_from_values(id, &triples) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[repr(C)]
pub struct LibcrunIntelRdtUpdate {
    pub l3_cache_schema: *const c_char,
    pub mem_bw_schema: *const c_char,
    pub schemata: *const *mut c_char,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_update_intel_rdt(
    ctx: LibcrunContextT,
    id: *const c_char,
    update: *mut LibcrunIntelRdtUpdate,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    if update.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null update") };
    }
    let u = unsafe { &*update };
    let l3 = unsafe { cstr_opt(u.l3_cache_schema) };
    let mem = unsafe { cstr_opt(u.mem_bw_schema) };
    let mut schemata_owned: Vec<String> = Vec::new();
    if !u.schemata.is_null() {
        let mut i = 0usize;
        loop {
            let p = unsafe { *u.schemata.add(i) };
            if p.is_null() {
                break;
            }
            if let Some(s) = unsafe { cstr_opt(p) } {
                schemata_owned.push(s.to_string());
            }
            i += 1;
        }
    }
    let schemata = if schemata_owned.is_empty() {
        None
    } else {
        Some(schemata_owned.as_slice())
    };
    match unsafe { (*ctx).inner.update_intel_rdt(id, l3, mem, schemata) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_add_mounts_from_file(
    ctx: LibcrunContextT,
    id: *const c_char,
    file: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let Some(file) = (unsafe { cstr_opt(file) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null file") };
    };
    match unsafe { (*ctx).inner.mounts_add(id, file) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_remove_mounts_from_file(
    ctx: LibcrunContextT,
    id: *const c_char,
    file: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let Some(file) = (unsafe { cstr_opt(file) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null file") };
    };
    match unsafe { (*ctx).inner.mounts_remove(id, file) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_read_pids(
    ctx: LibcrunContextT,
    id: *const c_char,
    recurse: bool,
    pids: *mut *mut libc::pid_t,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() || pids.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null ctx/pids") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    match unsafe { (*ctx).inner.read_pids(id, recurse) } {
        Ok(list) => {
            let n = list.len();
            if n == 0 {
                unsafe {
                    *pids = ptr::null_mut();
                }
                return 0;
            }
            let bytes = n.checked_mul(std::mem::size_of::<libc::pid_t>());
            let Some(bytes) = bytes else {
                return unsafe { set_error(err, libc::ENOMEM, "overflow") };
            };
            let mem = unsafe { libc::malloc(bytes) as *mut libc::pid_t };
            if mem.is_null() {
                return unsafe { set_error(err, libc::ENOMEM, "out of memory") };
            }
            for (i, pid) in list.into_iter().enumerate() {
                unsafe {
                    *mem.add(i) = pid as libc::pid_t;
                }
            }
            unsafe {
                *pids = mem;
            }
            n as c_int
        }
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_spec_json(
    root: bool,
    out: *mut *mut c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if out.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null out") };
    }
    // C `libcrun_container_spec_json(root, …)` — `root` means host-root (not rootless).
    let s = default_spec_json(root, true);
    match malloc_cstring(&s) {
        Ok(p) => {
            unsafe {
                *out = p;
            }
            0
        }
        Err(()) => unsafe { set_error(err, libc::ENOMEM, "out of memory") },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_state_json(
    ctx: LibcrunContextT,
    id: *const c_char,
    out: *mut *mut c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() || out.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null ctx/out") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    match unsafe { (*ctx).inner.state_json_string(id) } {
        Ok(s) => match malloc_cstring(&s) {
            Ok(p) => {
                unsafe {
                    *out = p;
                }
                0
            }
            Err(()) => unsafe { set_error(err, libc::ENOMEM, "out of memory") },
        },
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_get_features_json(
    _ctx: LibcrunContextT,
    out: *mut *mut c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if out.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null out") };
    }
    match features_json(&FeaturesConfig::default()) {
        Ok(s) => match malloc_cstring(&s) {
            Ok(p) => {
                unsafe {
                    *out = p;
                }
                0
            }
            Err(()) => unsafe { set_error(err, libc::ENOMEM, "out of memory") },
        },
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_exec_json(
    ctx: LibcrunContextT,
    id: *const c_char,
    process_json: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let Some(pj) = (unsafe { cstr_opt(process_json) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null process_json") };
    };
    let process = match crun_rs::oci_spec::Process::from_json(pj) {
        Ok(p) => p,
        Err(e) => {
            return unsafe {
                set_error(
                    err,
                    0,
                    &format!("cannot parse process file: `{e}`"),
                )
            };
        }
    };
    let opts = ExecOptions {
        process: Some(process),
        ..Default::default()
    };
    match unsafe { (*ctx).inner.exec(id, &opts) } {
        Ok(code) => code,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[repr(C)]
pub struct LibcrunExecOptions {
    pub struct_size: usize,
    pub process_json: *const c_char,
    pub cgroup: *const c_char,
    pub merge_env: bool,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_exec_with_options_json(
    ctx: LibcrunContextT,
    id: *const c_char,
    opts: *const LibcrunExecOptions,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    if opts.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null opts") };
    }
    let o = unsafe { &*opts };
    let Some(pj) = (unsafe { cstr_opt(o.process_json) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null process_json") };
    };
    let process = match crun_rs::oci_spec::Process::from_json(pj) {
        Ok(p) => p,
        Err(e) => {
            return unsafe {
                set_error(
                    err,
                    0,
                    &format!("cannot parse process file: `{e}`"),
                )
            };
        }
    };
    let exec_opts = ExecOptions {
        process: Some(process),
        cgroup: unsafe { cstr_opt(o.cgroup) }.map(str::to_string),
        merge_env: o.merge_env,
        ..Default::default()
    };
    match unsafe { (*ctx).inner.exec(id, &exec_opts) } {
        Ok(code) => code,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

/// Opaque list of container ids.
pub struct LibcrunContainerList {
    ids: Vec<String>,
}

pub struct LibcrunContainerIter {
    ids: Vec<String>,
    index: usize,
    current: Option<std::ffi::CString>,
}

pub type LibcrunContainerListT = *mut LibcrunContainerList;
pub type LibcrunContainerIterT = *mut LibcrunContainerIter;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_list(
    ctx: LibcrunContextT,
    out: *mut LibcrunContainerListT,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() || out.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null ctx/out") };
    }
    match unsafe { (*ctx).inner.list_rows() } {
        Ok(rows) => {
            let ids = rows.into_iter().map(|r| r.id).collect();
            unsafe {
                *out = Box::into_raw(Box::new(LibcrunContainerList { ids }));
            }
            0
        }
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_list_iter(
    list: LibcrunContainerListT,
) -> LibcrunContainerIterT {
    if list.is_null() {
        return ptr::null_mut();
    }
    let ids = unsafe { (*list).ids.clone() };
    Box::into_raw(Box::new(LibcrunContainerIter {
        ids,
        index: 0,
        current: None,
    }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_iter_next(
    it: LibcrunContainerIterT,
    id: *mut *const c_char,
) -> bool {
    if it.is_null() {
        return false;
    }
    let iter = unsafe { &mut *it };
    if iter.index >= iter.ids.len() {
        return false;
    }
    let s = crate::util::owned_cstring(&iter.ids[iter.index]);
    iter.index += 1;
    if !id.is_null() {
        unsafe {
            *id = s.as_ptr();
        }
    }
    iter.current = Some(s);
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_iter_free(it: LibcrunContainerIterT) {
    if it.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(it));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_list_free(list: LibcrunContainerListT) {
    if list.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(list));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_list_json(
    ctx: LibcrunContextT,
    out: *mut *mut c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() || out.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null ctx/out") };
    }
    match unsafe { (*ctx).inner.list_json_string() } {
        Ok(s) => match malloc_cstring(&s) {
            Ok(p) => {
                unsafe {
                    *out = p;
                }
                0
            }
            Err(()) => unsafe { set_error(err, libc::ENOMEM, "out of memory") },
        },
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}
