//! Opaque status handle + state string / state-dir helpers.

use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::ptr;

use crun_rs::status::{
    ContainerState, StatusFile, StatusStore, container_state_directory, resolve_run_directory,
    resolve_state_result,
};

use crate::context::LibcrunContextT;
use crate::error::{LibcrunErrorT, set_error, set_error_from_display};
use crate::util::{cstr_opt, malloc_cstring, owned_cstring};

const STATE_CREATING: c_int = 0;
const STATE_CREATED: c_int = 1;
const STATE_RUNNING: c_int = 2;
const STATE_STOPPED: c_int = 3;
const STATE_PAUSED: c_int = 4;

fn state_to_c(s: ContainerState) -> c_int {
    match s {
        ContainerState::Creating => STATE_CREATING,
        ContainerState::Created => STATE_CREATED,
        ContainerState::Running => STATE_RUNNING,
        ContainerState::Stopped => STATE_STOPPED,
        ContainerState::Paused => STATE_PAUSED,
    }
}

fn state_cstr(s: ContainerState) -> *const c_char {
    match s {
        ContainerState::Creating => c"creating".as_ptr(),
        ContainerState::Created => c"created".as_ptr(),
        ContainerState::Running => c"running".as_ptr(),
        ContainerState::Stopped => c"stopped".as_ptr(),
        ContainerState::Paused => c"paused".as_ptr(),
    }
}

/// Opaque `libcrun_status_t`.
pub struct LibcrunStatus {
    id: String,
    state_root: Option<String>,
    file: StatusFile,
    resolved: Option<(ContainerState, bool)>,
    bundle_c: CString,
    rootfs_c: CString,
    created_c: CString,
    owner_c: CString,
    scope_c: CString,
    ext_desc_c: CString,
}

pub type LibcrunStatusT = *mut LibcrunStatus;

fn wrap_status(id: String, state_root: Option<String>, file: StatusFile) -> LibcrunStatus {
    let owner = file.owner.clone().unwrap_or_default();
    let ext = file.external_descriptors.clone().unwrap_or_default();
    LibcrunStatus {
        id,
        state_root,
        bundle_c: owned_cstring(&file.bundle),
        rootfs_c: owned_cstring(&file.rootfs),
        created_c: owned_cstring(&file.created),
        owner_c: owned_cstring(&owner),
        scope_c: owned_cstring(&file.scope),
        ext_desc_c: owned_cstring(&ext),
        file,
        resolved: None,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_status_load(
    ctx: LibcrunContextT,
    id: *const c_char,
    out: *mut LibcrunStatusT,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() || out.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null ctx/out") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let state_root = unsafe { (*ctx).inner.state_root.clone() };
    let store = StatusStore::new(state_root.as_deref());
    match store.read_status(id) {
        Ok(file) => {
            unsafe {
                *out = Box::into_raw(Box::new(wrap_status(id.to_string(), state_root, file)));
            }
            0
        }
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_status_free(st: LibcrunStatusT) {
    if st.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(st));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_status_get_state(
    st: LibcrunStatusT,
    state: *mut c_int,
    running: *mut c_int,
    err: *mut LibcrunErrorT,
) -> c_int {
    if st.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null status") };
    }
    let st = unsafe { &mut *st };
    if st.resolved.is_none() {
        let store = StatusStore::new(st.state_root.as_deref());
        match resolve_state_result(&store, &st.id, &st.file) {
            Ok(s) => {
                let run = !matches!(s, ContainerState::Stopped);
                st.resolved = Some((s, run));
            }
            Err(e) => return unsafe { set_error_from_display(err, &e) },
        }
    }
    let Some((s, run)) = st.resolved else {
        return unsafe { set_error(err, 0, "status state unresolved") };
    };
    if !state.is_null() {
        unsafe {
            *state = state_to_c(s);
        }
    }
    if !running.is_null() {
        unsafe {
            *running = i32::from(run);
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_state_to_string(state: c_int) -> *const c_char {
    let s = match state {
        STATE_CREATING => ContainerState::Creating,
        STATE_CREATED => ContainerState::Created,
        STATE_RUNNING => ContainerState::Running,
        STATE_STOPPED => ContainerState::Stopped,
        STATE_PAUSED => ContainerState::Paused,
        _ => ContainerState::Stopped,
    };
    state_cstr(s)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_status_get_pid(st: LibcrunStatusT) -> libc::pid_t {
    if st.is_null() {
        return 0;
    }
    unsafe { (*st).file.pid as libc::pid_t }
}

macro_rules! status_str_getter {
    ($name:ident, $field:ident) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(st: LibcrunStatusT) -> *const c_char {
            if st.is_null() {
                return ptr::null();
            }
            unsafe { (*st).$field.as_ptr() }
        }
    };
}

status_str_getter!(libcrun_status_get_bundle, bundle_c);
status_str_getter!(libcrun_status_get_rootfs, rootfs_c);
status_str_getter!(libcrun_status_get_created, created_c);
status_str_getter!(libcrun_status_get_owner, owner_c);
status_str_getter!(libcrun_status_get_scope, scope_c);
status_str_getter!(libcrun_status_get_external_descriptors, ext_desc_c);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_get_state_string(
    ctx: LibcrunContextT,
    id: *const c_char,
    out: *mut *const c_char,
    running: *mut c_int,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() || out.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null ctx/out") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let store = unsafe { (*ctx).inner.store() };
    let status = match store.read_status(id) {
        Ok(s) => s,
        Err(e) => return unsafe { set_error_from_display(err, &e) },
    };
    let state = match resolve_state_result(&store, id, &status) {
        Ok(s) => s,
        Err(e) => return unsafe { set_error_from_display(err, &e) },
    };
    let run = !matches!(state, ContainerState::Stopped);
    unsafe {
        *out = state_cstr(state);
        if !running.is_null() {
            *running = i32::from(run);
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_get_state_dir(
    out: *mut *mut c_char,
    state_root: *const c_char,
    id: *const c_char,
    err: *mut LibcrunErrorT,
) -> c_int {
    if out.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null out") };
    }
    let root = unsafe { cstr_opt(state_root) };
    let run = resolve_run_directory(root);
    let path = match unsafe { cstr_opt(id) } {
        Some(id) => match container_state_directory(&run, id) {
            Ok(p) => p,
            Err(e) => return unsafe { set_error_from_display(err, &e) },
        },
        None => run,
    };
    match malloc_cstring(&path.to_string_lossy()) {
        Ok(p) => {
            unsafe {
                *out = p;
            }
            0
        }
        Err(()) => unsafe { set_error(err, libc::ENOMEM, "out of memory") },
    }
}
