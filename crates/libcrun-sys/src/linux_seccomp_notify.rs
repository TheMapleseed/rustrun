//! Seccomp user-notify plugin loader (C `seccomp_notify.c` + plugin ABI).
//!
//! Shared-object plugins export `run_oci_seccomp_notify_*`. Business crates
//! call the safe APIs here; `dlopen` / callback invocation stay in this facade.

use std::ffi::{CStr, CString};
use std::os::fd::RawFd;
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;

use rustix::io::Errno;

use crate::linux_seccomp::{
    SeccompNotifSizes, seccomp_get_notif_sizes, seccomp_notif_recv, seccomp_notif_send,
};

/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (linux/seccomp.h).
const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1;

/// How a plugin handled one notification (C `RUN_OCI_SECCOMP_NOTIFY_HANDLE_*`).
pub const NOTIFY_HANDLE_NOT_HANDLED: c_int = 0;
pub const NOTIFY_HANDLE_SEND_RESPONSE: c_int = 1;
pub const NOTIFY_HANDLE_DELAYED_RESPONSE: c_int = 2;
pub const NOTIFY_HANDLE_SEND_RESPONSE_AND_CONTINUE: c_int = 3;

/// C `struct libcrun_load_seccomp_notify_conf_s` layout.
#[repr(C)]
struct LoadConfC {
    runtime_root_path: *const c_char,
    name: *const c_char,
    bundle_path: *const c_char,
    oci_config_path: *const c_char,
}

type VersionCb = unsafe extern "C" fn() -> c_int;
type StartCb = unsafe extern "C" fn(*mut *mut c_void, *mut LoadConfC, usize) -> c_int;
type HandleRequestCb = unsafe extern "C" fn(
    *mut c_void,
    *mut libc::seccomp_notif_sizes,
    *mut libc::seccomp_notif,
    *mut libc::seccomp_notif_resp,
    c_int,
    *mut c_int,
) -> c_int;
type StopCb = unsafe extern "C" fn(*mut c_void) -> c_int;

struct Plugin {
    handle: *mut c_void,
    opaque: *mut c_void,
    handle_request: HandleRequestCb,
}

/// Owned plugin chain + ioctl scratch buffers (C `seccomp_notify_context_s`).
pub struct SeccompNotifyContext {
    plugins: Vec<Plugin>,
    sizes: libc::seccomp_notif_sizes,
    sreq: Vec<u8>,
    sresp: Vec<u8>,
}

/// Configuration strings for plugin `start` (C `libcrun_load_seccomp_notify_conf_s`).
#[derive(Debug, Clone, Default)]
pub struct SeccompNotifyLoadConf {
    pub runtime_root_path: Option<String>,
    pub name: Option<String>,
    pub bundle_path: Option<String>,
    pub oci_config_path: Option<String>,
}

impl SeccompNotifyContext {
    /// Load `:`-separated plugin paths (C `libcrun_load_seccomp_notify_plugins`).
    ///
    /// Empty / whitespace-only `plugins` yields an empty context that still
    /// answers notifications with `-ENOTSUP`.
    pub fn load(plugins: &str, conf: &SeccompNotifyLoadConf) -> Result<Self, String> {
        let sizes = seccomp_get_notif_sizes()
            .map(|s| libc::seccomp_notif_sizes {
                seccomp_notif: s.notif,
                seccomp_notif_resp: s.notif_resp,
                seccomp_data: s.data,
            })
            .map_err(|e| {
                // C `seccomp GET_NOTIF_SIZES` + strerror (no `(os error N)`).
                let full = std::io::Error::from_raw_os_error(e.raw_os_error()).to_string();
                let msg = full
                    .split(" (os error")
                    .next()
                    .unwrap_or(full.as_str());
                format!("seccomp GET_NOTIF_SIZES: {msg}")
            })?;
        let sreq = vec![0_u8; sizes.seccomp_notif as usize];
        let sresp = vec![0_u8; sizes.seccomp_notif_resp as usize];

        let mut ctx = Self {
            plugins: Vec::new(),
            sizes,
            sreq,
            sresp,
        };

        if plugins.trim().is_empty() {
            return Ok(ctx);
        }

        for part in plugins.split(':') {
            if part.is_empty() {
                continue;
            }
            if part.contains('/') && !part.starts_with('/') {
                return Err(format!("invalid relative plugin path: `{part}`"));
            }
            ctx.load_one(part, conf)?;
        }
        Ok(ctx)
    }

    fn load_one(&mut self, path: &str, conf: &SeccompNotifyLoadConf) -> Result<(), String> {
        let c_path = CString::new(path).map_err(|_| format!("invalid plugin path `{path}`"))?;
        // Clear any stale dlerror before dlopen.
        let _ = last_dlerror();
        // SAFETY: `c_path` is a NUL-terminated C string; RTLD_NOW matches C.
        #[allow(unsafe_code)]
        let handle = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW) };
        if handle.is_null() {
            let detail = last_dlerror().unwrap_or_else(|| "dlopen failed".into());
            return Err(format!("cannot load `{path}`: {detail}"));
        }

        let load_err = |handle: *mut c_void| {
            // SAFETY: handle from successful dlopen; closing on error path.
            #[allow(unsafe_code)]
            unsafe {
                libc::dlclose(handle);
            }
        };

        // SAFETY: dlsym on a live handle; symbol names match the plugin ABI.
        #[allow(unsafe_code)]
        let version_cb: Option<VersionCb> = unsafe {
            let p = libc::dlsym(
                handle,
                c"run_oci_seccomp_notify_version".as_ptr() as *const _,
            );
            if p.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, VersionCb>(p))
            }
        };
        if let Some(cb) = version_cb {
            // SAFETY: plugin-exported version callback.
            #[allow(unsafe_code)]
            let version = unsafe { cb() };
            if version != 1 {
                load_err(handle);
                return Err(format!("invalid version supported by the plugin `{path}`"));
            }
        }

        // SAFETY: required plugin symbol.
        #[allow(unsafe_code)]
        let handle_request: HandleRequestCb = {
            let p = unsafe {
                libc::dlsym(
                    handle,
                    c"run_oci_seccomp_notify_handle_request".as_ptr() as *const _,
                )
            };
            if p.is_null() {
                load_err(handle);
                return Err(format!(
                    "plugin `{path}` doesn't export `run_oci_seccomp_notify_handle_request`"
                ));
            }
            // SAFETY: ABI matches typedef in seccomp_notify_plugin.h.
            #[allow(unsafe_code)]
            unsafe {
                std::mem::transmute::<*mut c_void, HandleRequestCb>(p)
            }
        };

        let mut opaque: *mut c_void = ptr::null_mut();
        // SAFETY: optional start symbol.
        #[allow(unsafe_code)]
        let start_cb: Option<StartCb> = unsafe {
            let p = libc::dlsym(handle, c"run_oci_seccomp_notify_start".as_ptr() as *const _);
            if p.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, StartCb>(p))
            }
        };
        if let Some(cb) = start_cb {
            let runtime = conf
                .runtime_root_path
                .as_deref()
                .map(CString::new)
                .transpose()
                .map_err(|_| format!("invalid runtime_root_path for `{path}`"))?;
            let name = conf
                .name
                .as_deref()
                .map(CString::new)
                .transpose()
                .map_err(|_| format!("invalid name for `{path}`"))?;
            let bundle = conf
                .bundle_path
                .as_deref()
                .map(CString::new)
                .transpose()
                .map_err(|_| format!("invalid bundle_path for `{path}`"))?;
            let oci = conf
                .oci_config_path
                .as_deref()
                .map(CString::new)
                .transpose()
                .map_err(|_| format!("invalid oci_config_path for `{path}`"))?;
            let mut c_conf = LoadConfC {
                runtime_root_path: runtime.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                name: name.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                bundle_path: bundle.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                oci_config_path: oci.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
            };
            // SAFETY: conf pointers live for the call; opaque out-param owned by plugin.
            #[allow(unsafe_code)]
            let ret = unsafe { cb(&mut opaque, &mut c_conf, std::mem::size_of::<LoadConfC>()) };
            if ret != 0 {
                load_err(handle);
                return Err(format!("error loading `{path}`"));
            }
        }

        self.plugins.push(Plugin {
            handle,
            opaque,
            handle_request,
        });
        Ok(())
    }

    /// One notification: ask plugins, else reply `-ENOTSUP` (C
    /// `libcrun_seccomp_notify_plugins`).
    ///
    /// Returns `Ok(false)` on `ENOENT` (spurious wake / already answered).
    pub fn handle(&mut self, seccomp_fd: RawFd) -> Result<bool, Errno> {
        self.sreq.fill(0);
        self.sresp.fill(0);

        match seccomp_notif_recv(seccomp_fd, &mut self.sreq) {
            Ok(()) => {}
            Err(e) if e == Errno::NOENT => return Ok(false),
            Err(e) => return Err(e),
        }

        enum Action {
            DefaultEnotsup,
            Send,
            SendContinue,
        }
        let mut action = Action::DefaultEnotsup;

        for plugin in &self.plugins {
            let mut handled: c_int = 0;
            // SAFETY: buffers sized from GET_NOTIF_SIZES; plugin ABI matches C.
            #[allow(unsafe_code)]
            let ret = unsafe {
                (plugin.handle_request)(
                    plugin.opaque,
                    &mut self.sizes,
                    self.sreq.as_mut_ptr() as *mut libc::seccomp_notif,
                    self.sresp.as_mut_ptr() as *mut libc::seccomp_notif_resp,
                    seccomp_fd,
                    &mut handled,
                )
            };
            if ret != 0 {
                return Err(Errno::IO);
            }
            match handled {
                NOTIFY_HANDLE_NOT_HANDLED => {}
                NOTIFY_HANDLE_SEND_RESPONSE => {
                    action = Action::Send;
                    break;
                }
                NOTIFY_HANDLE_DELAYED_RESPONSE => {
                    return Ok(true);
                }
                NOTIFY_HANDLE_SEND_RESPONSE_AND_CONTINUE => {
                    action = Action::SendContinue;
                    break;
                }
                _ => return Err(Errno::INVAL),
            }
        }

        match action {
            Action::DefaultEnotsup => {
                if self.sreq.len() >= 8 && self.sresp.len() >= 16 {
                    self.sresp[..8].copy_from_slice(&self.sreq[..8]);
                    let err = (-libc::ENOTSUP).to_ne_bytes();
                    self.sresp[8..12].copy_from_slice(&err);
                }
            }
            Action::Send | Action::SendContinue => {
                if self.sreq.len() >= 8 && self.sresp.len() >= 8 {
                    self.sresp[..8].copy_from_slice(&self.sreq[..8]);
                }
                if matches!(action, Action::SendContinue) && self.sresp.len() >= 20 {
                    // flags at offset 16 (u64 id + s32 error + u32 val).
                    let flags = u32::from_ne_bytes(self.sresp[16..20].try_into().unwrap_or([0; 4]))
                        | SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                    self.sresp[16..20].copy_from_slice(&flags.to_ne_bytes());
                }
            }
        }

        match seccomp_notif_send(seccomp_fd, &self.sresp) {
            Ok(()) => Ok(true),
            Err(e) if e == Errno::NOENT => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Query sizes used for the notify buffers.
    pub fn sizes(&self) -> SeccompNotifSizes {
        SeccompNotifSizes {
            notif: self.sizes.seccomp_notif,
            notif_resp: self.sizes.seccomp_notif_resp,
            data: self.sizes.seccomp_data,
        }
    }

    pub fn plugin_count(&self) -> usize {
        self.plugins.len()
    }
}

impl Drop for SeccompNotifyContext {
    fn drop(&mut self) {
        for plugin in self.plugins.drain(..) {
            // SAFETY: stop is optional; handle from our dlopen.
            #[allow(unsafe_code)]
            unsafe {
                let p = libc::dlsym(
                    plugin.handle,
                    c"run_oci_seccomp_notify_stop".as_ptr() as *const _,
                );
                if !p.is_null() {
                    let cb: StopCb = std::mem::transmute(p);
                    let _ = cb(plugin.opaque);
                }
                libc::dlclose(plugin.handle);
            }
        }
    }
}

/// Prefer `dlerror` text when available (best-effort; not Sync).
pub fn last_dlerror() -> Option<String> {
    // SAFETY: dlerror returns a thread-local message pointer.
    #[allow(unsafe_code)]
    let p = unsafe { libc::dlerror() };
    if p.is_null() {
        return None;
    }
    // SAFETY: C string from dlerror.
    #[allow(unsafe_code)]
    Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}
