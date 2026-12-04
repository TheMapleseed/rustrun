//! Seccomp user-notify plugin chain (crun `seccomp_notify.c`, in pure Rust).
//!
//! crun loads `run_oci_seccomp_notify_*` shared objects with `dlopen`. rustrun
//! never loads native code, so plugins are in-process Rust values that
//! implement [`SeccompNotifyPlugin`] and are registered by name with
//! [`register_seccomp_notify_plugin`]. Requests naming a shared object are
//! refused rather than loaded. Out-of-process handling stays available through
//! the OCI `seccomp.listenerPath` mechanism.

use std::collections::HashMap;
use std::os::fd::RawFd;
use std::sync::{Mutex, OnceLock};

use rustix::io::Errno;

use crate::linux_seccomp::{
    SeccompNotifBuffers, SeccompNotifResponse, SeccompNotifSizes, seccomp_get_notif_sizes,
};

/// How a plugin handled one notification (crun `RUN_OCI_SECCOMP_NOTIFY_HANDLE_*`).
pub const NOTIFY_HANDLE_NOT_HANDLED: i32 = 0;
pub const NOTIFY_HANDLE_SEND_RESPONSE: i32 = 1;
pub const NOTIFY_HANDLE_DELAYED_RESPONSE: i32 = 2;
pub const NOTIFY_HANDLE_SEND_RESPONSE_AND_CONTINUE: i32 = 3;

/// A plugin's verdict for one notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyDisposition {
    /// Leave the notification to the next plugin (default reply is `-ENOTSUP`).
    NotHandled,
    /// Send the response the plugin filled in.
    SendResponse,
    /// The plugin keeps the notification and answers it later itself.
    DelayedResponse,
    /// Let the syscall continue in the target.
    SendResponseAndContinue,
}

/// An in-process seccomp user-notify handler.
pub trait SeccompNotifyPlugin: Send {
    /// Inspect `request`; fill `response` when returning
    /// [`NotifyDisposition::SendResponse`]. `seccomp_fd` is the listener fd.
    fn handle_request(
        &mut self,
        request: &libc::seccomp_notif,
        response: &mut libc::seccomp_notif_resp,
        seccomp_fd: RawFd,
    ) -> Result<NotifyDisposition, Errno>;
}

/// Configuration handed to a plugin factory (crun `libcrun_load_seccomp_notify_conf_s`).
#[derive(Debug, Clone, Default)]
pub struct SeccompNotifyLoadConf {
    pub runtime_root_path: Option<String>,
    pub name: Option<String>,
    pub bundle_path: Option<String>,
    pub oci_config_path: Option<String>,
}

/// Builds a plugin instance for one container.
pub type SeccompNotifyPluginFactory =
    fn(&SeccompNotifyLoadConf) -> Result<Box<dyn SeccompNotifyPlugin>, String>;

fn registry() -> &'static Mutex<HashMap<String, SeccompNotifyPluginFactory>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, SeccompNotifyPluginFactory>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Register a plugin under `name` (replaces an earlier registration).
///
/// Names are plain identifiers; anything containing `/` is reserved for
/// (unsupported) shared-object paths.
pub fn register_seccomp_notify_plugin(
    name: &str,
    factory: SeccompNotifyPluginFactory,
) -> Result<(), String> {
    if name.is_empty() || name.contains('/') || name.contains(':') {
        return Err(format!("invalid seccomp notify plugin name `{name}`"));
    }
    registry()
        .lock()
        .map_err(|_| "seccomp notify plugin registry poisoned".to_string())?
        .insert(name.to_string(), factory);
    Ok(())
}

/// Owned plugin chain + ioctl scratch buffers (crun `seccomp_notify_context_s`).
pub struct SeccompNotifyContext {
    plugins: Vec<Box<dyn SeccompNotifyPlugin>>,
    bufs: SeccompNotifBuffers,
}

impl SeccompNotifyContext {
    /// Build the chain from a `:`-separated plugin list (crun
    /// `libcrun_load_seccomp_notify_plugins`).
    ///
    /// Empty / whitespace-only `plugins` yields an empty context that still
    /// answers notifications with `-ENOTSUP`.
    pub fn load(plugins: &str, conf: &SeccompNotifyLoadConf) -> Result<Self, String> {
        let sizes = seccomp_get_notif_sizes().map_err(|e| {
            // crun `seccomp GET_NOTIF_SIZES` + strerror (no `(os error N)`).
            let full = std::io::Error::from_raw_os_error(e.raw_os_error()).to_string();
            let msg = full.split(" (os error").next().unwrap_or(full.as_str());
            format!("seccomp GET_NOTIF_SIZES: {msg}")
        })?;
        let mut ctx = Self {
            plugins: Vec::new(),
            bufs: SeccompNotifBuffers::with_sizes(sizes),
        };

        if plugins.trim().is_empty() {
            return Ok(ctx);
        }

        for part in plugins.split(':').filter(|p| !p.is_empty()) {
            if part.contains('/') && !part.starts_with('/') {
                return Err(format!("invalid relative plugin path: `{part}`"));
            }
            ctx.plugins.push(instantiate(part, conf)?);
        }
        Ok(ctx)
    }

    /// One notification: ask plugins, else reply `-ENOTSUP` (crun
    /// `libcrun_seccomp_notify_plugins`).
    ///
    /// Returns `Ok(false)` on `ENOENT` (spurious wake / already answered).
    pub fn handle(&mut self, seccomp_fd: RawFd) -> Result<bool, Errno> {
        match self.bufs.recv(seccomp_fd) {
            Ok(()) => {}
            Err(e) if e == Errno::NOENT => return Ok(false),
            Err(e) => return Err(e),
        }

        let mut response = SeccompNotifResponse::Enotsup;
        for plugin in &mut self.plugins {
            let (request, resp) = self.bufs.request_and_response_mut();
            match plugin.handle_request(request, resp, seccomp_fd)? {
                NotifyDisposition::NotHandled => {}
                NotifyDisposition::SendResponse => {
                    response = SeccompNotifResponse::AsPrepared;
                    break;
                }
                NotifyDisposition::DelayedResponse => return Ok(true),
                NotifyDisposition::SendResponseAndContinue => {
                    response = SeccompNotifResponse::Continue;
                    break;
                }
            }
        }

        match self.bufs.send(seccomp_fd, response) {
            Ok(()) => Ok(true),
            Err(e) if e == Errno::NOENT => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Query sizes used for the notify buffers.
    pub fn sizes(&self) -> SeccompNotifSizes {
        self.bufs.sizes()
    }

    pub fn plugin_count(&self) -> usize {
        self.plugins.len()
    }
}

fn instantiate(
    entry: &str,
    conf: &SeccompNotifyLoadConf,
) -> Result<Box<dyn SeccompNotifyPlugin>, String> {
    if entry.contains('/') || entry.ends_with(".so") {
        return Err(format!(
            "cannot load `{entry}`: shared-object plugins are not supported \
             (rustrun loads no native code); register an in-process plugin or \
             use `seccomp.listenerPath`"
        ));
    }
    let factory = registry()
        .lock()
        .map_err(|_| "seccomp notify plugin registry poisoned".to_string())?
        .get(entry)
        .copied()
        .ok_or_else(|| format!("cannot load `{entry}`: no such seccomp notify plugin"))?;
    factory(conf).map_err(|e| format!("error loading `{entry}`: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Noop;

    impl SeccompNotifyPlugin for Noop {
        fn handle_request(
            &mut self,
            _: &libc::seccomp_notif,
            _: &mut libc::seccomp_notif_resp,
            _: RawFd,
        ) -> Result<NotifyDisposition, Errno> {
            Ok(NotifyDisposition::NotHandled)
        }
    }

    fn noop_factory(_: &SeccompNotifyLoadConf) -> Result<Box<dyn SeccompNotifyPlugin>, String> {
        Ok(Box::new(Noop))
    }

    fn failing_factory(_: &SeccompNotifyLoadConf) -> Result<Box<dyn SeccompNotifyPlugin>, String> {
        Err("boom".into())
    }

    #[test]
    fn registered_plugin_is_instantiated_by_name() {
        register_seccomp_notify_plugin("test-noop", noop_factory).unwrap();
        let ctx = SeccompNotifyContext::load("test-noop", &SeccompNotifyLoadConf::default());
        // Skip silently where the kernel has no seccomp user notification.
        if let Ok(ctx) = ctx {
            assert_eq!(ctx.plugin_count(), 1);
        }
    }

    #[test]
    fn unknown_plugin_is_refused() {
        let err = instantiate("does-not-exist", &SeccompNotifyLoadConf::default())
            .err()
            .unwrap();
        assert!(err.contains("cannot load"), "{err}");
    }

    #[test]
    fn shared_objects_are_never_loaded() {
        for entry in ["/usr/lib/plugin.so", "plugin.so"] {
            let err = instantiate(entry, &SeccompNotifyLoadConf::default())
                .err()
                .unwrap();
            assert!(err.contains("not supported"), "{err}");
        }
    }

    #[test]
    fn factory_failure_is_reported() {
        register_seccomp_notify_plugin("test-failing", failing_factory).unwrap();
        let err = instantiate("test-failing", &SeccompNotifyLoadConf::default())
            .err()
            .unwrap();
        assert!(err.contains("error loading"), "{err}");
    }

    #[test]
    fn invalid_plugin_names_are_rejected() {
        for name in ["", "a/b", "a:b"] {
            assert!(register_seccomp_notify_plugin(name, noop_factory).is_err());
        }
    }
}
