//! Checkpoint / restore C ABI.

use std::os::raw::{c_char, c_int};
use std::path::PathBuf;

use crun_rs::{CgroupsMode, CheckpointRestoreOptions, NetworkLockMethod};

use crate::context::LibcrunContextT;
use crate::error::{LibcrunErrorT, set_error, set_error_from_display};
use crate::util::cstr_opt;

#[repr(C)]
pub struct LibcrunCheckpointRestoreOptions {
    pub struct_size: usize,
    pub image_path: *const c_char,
    pub work_path: *const c_char,
    pub parent_path: *const c_char,
    pub console_socket: *const c_char,
    pub lsm_profile: *const c_char,
    pub lsm_mount_context: *const c_char,
    pub leave_running: bool,
    pub tcp_established: bool,
    pub tcp_close: bool,
    pub ext_unix_sk: bool,
    pub shell_job: bool,
    pub file_locks: bool,
    pub pre_dump: bool,
    pub detach: bool,
    pub manage_cgroups_mode: c_int,
    pub network_lock_method: c_int,
    pub lazy_pages: bool,
    pub page_server_address: *const c_char,
    pub page_server_port: c_int,
    pub status_fd: c_int,
}

fn path_opt(p: *const c_char) -> Option<PathBuf> {
    unsafe { cstr_opt(p) }.map(PathBuf::from)
}

fn string_opt(p: *const c_char) -> Option<String> {
    unsafe { cstr_opt(p) }.map(str::to_string)
}

fn map_cgroups_mode(v: c_int) -> Option<CgroupsMode> {
    match v {
        0 | 1 => Some(CgroupsMode::Soft),
        2 => Some(CgroupsMode::Ignore),
        3 => Some(CgroupsMode::Full),
        4 => Some(CgroupsMode::Strict),
        _ => Some(CgroupsMode::Soft),
    }
}

fn map_network_lock(v: c_int) -> NetworkLockMethod {
    match v {
        0 => NetworkLockMethod::Default,
        1 => NetworkLockMethod::Iptables,
        2 => NetworkLockMethod::Nftables,
        3 => NetworkLockMethod::Skip,
        _ => NetworkLockMethod::Default,
    }
}

unsafe fn opts_from_c(opts: *const LibcrunCheckpointRestoreOptions) -> CheckpointRestoreOptions {
    if opts.is_null() {
        return CheckpointRestoreOptions::default();
    }
    // SAFETY: caller passes a valid options struct (possibly shorter via struct_size).
    let o = unsafe { &*opts };
    let status_fd = if o.status_fd == 0 || o.status_fd == -1 {
        None
    } else {
        Some(o.status_fd)
    };
    let page_server_port = if o.page_server_port <= 0 {
        None
    } else {
        u16::try_from(o.page_server_port).ok()
    };
    CheckpointRestoreOptions {
        image_path: path_opt(o.image_path),
        work_path: path_opt(o.work_path),
        parent_path: path_opt(o.parent_path),
        console_socket: path_opt(o.console_socket),
        lsm_profile: string_opt(o.lsm_profile),
        lsm_mount_context: string_opt(o.lsm_mount_context),
        leave_running: o.leave_running,
        tcp_established: o.tcp_established,
        tcp_close: o.tcp_close,
        ext_unix_sk: o.ext_unix_sk,
        shell_job: o.shell_job,
        file_locks: o.file_locks,
        pre_dump: o.pre_dump,
        detach: o.detach,
        manage_cgroups_mode: map_cgroups_mode(o.manage_cgroups_mode),
        network_lock_method: map_network_lock(o.network_lock_method),
        lazy_pages: o.lazy_pages,
        page_server_address: string_opt(o.page_server_address),
        page_server_port,
        status_fd,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_checkpoint(
    ctx: LibcrunContextT,
    id: *const c_char,
    opts: *mut LibcrunCheckpointRestoreOptions,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let rust_opts = unsafe { opts_from_c(opts) };
    match unsafe { (*ctx).inner.checkpoint(id, rust_opts) } {
        Ok(()) => 0,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn libcrun_container_restore(
    ctx: LibcrunContextT,
    id: *const c_char,
    opts: *mut LibcrunCheckpointRestoreOptions,
    err: *mut LibcrunErrorT,
) -> c_int {
    if ctx.is_null() {
        return unsafe { set_error(err, libc::EINVAL, "null context") };
    }
    let Some(id) = (unsafe { cstr_opt(id) }) else {
        return unsafe { set_error(err, libc::EINVAL, "null id") };
    };
    let rust_opts = unsafe { opts_from_c(opts) };
    match unsafe { (*ctx).inner.restore(id, rust_opts) } {
        Ok(code) => code,
        Err(e) => unsafe { set_error_from_display(err, &e) },
    }
}
