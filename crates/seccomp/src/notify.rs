//! Seccomp user-notify plugin chain (crun `seccomp_notify.c`).
//!
//! Plugins are in-process Rust values (see `SeccompNotifyPlugin`); shared
//! objects are never loaded. Dispatch and ioctl handling live in `libcrun-sys`;
//! this module owns option parsing and crun-compatible error messages.

use std::fmt;
use std::os::fd::RawFd;

use crate::SeccompError;

/// How a plugin handled one notification (C `RUN_OCI_SECCOMP_NOTIFY_HANDLE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum NotifyHandleResult {
    NotHandled = 0,
    SendResponse = 1,
    DelayedResponse = 2,
    SendResponseAndContinue = 3,
}

/// Configuration passed to plugin `start` (C `libcrun_load_seccomp_notify_conf_s`).
#[derive(Debug, Clone, Default)]
pub struct NotifyLoadConf {
    pub runtime_root_path: Option<String>,
    pub name: Option<String>,
    pub bundle_path: Option<String>,
    pub oci_config_path: Option<String>,
}

/// Loaded plugin chain (C `seccomp_notify_context_s`).
pub struct NotifyContext {
    pub plugin_paths: Vec<String>,
    #[cfg(all(feature = "native", target_os = "linux"))]
    inner: libcrun_sys::SeccompNotifyContext,
}

impl fmt::Debug for NotifyContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotifyContext")
            .field("plugin_paths", &self.plugin_paths)
            .field("plugin_count", &self.plugin_count())
            .finish()
    }
}

impl NotifyContext {
    pub fn is_empty(&self) -> bool {
        self.plugin_paths.is_empty()
    }

    #[cfg(all(feature = "native", target_os = "linux"))]
    pub fn plugin_count(&self) -> usize {
        self.inner.plugin_count()
    }

    #[cfg(not(all(feature = "native", target_os = "linux")))]
    pub fn plugin_count(&self) -> usize {
        self.plugin_paths.len()
    }
}

/// Parse a `:`-separated plugin list (C `libcrun_load_seccomp_notify_plugins`).
///
/// Relative paths containing `/` are rejected. Empty / whitespace-only is OK.
pub fn parse_plugin_list(plugins: &str) -> Result<Vec<String>, SeccompError> {
    if plugins.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in plugins.split(':') {
        if part.is_empty() {
            continue;
        }
        if part.contains('/') && !part.starts_with('/') {
            return Err(SeccompError::Message(format!(
                "invalid relative plugin path: `{part}`"
            )));
        }
        out.push(part.to_string());
    }
    Ok(out)
}

/// Resolve plugin list from annotation / env (C order).
///
/// 1. `run.oci.seccomp.plugins` annotation
/// 2. `RUN_OCI_SECCOMP_PLUGINS` environment variable
pub fn resolve_plugins_spec(annotation: Option<&str>, env_plugins: Option<&str>) -> Option<String> {
    if let Some(a) = annotation.filter(|s| !s.is_empty()) {
        return Some(a.to_string());
    }
    env_plugins.filter(|s| !s.is_empty()).map(str::to_string)
}

/// Validate the list and build the registered plugin chain (crun
/// `libcrun_load_seccomp_notify_plugins`).
pub fn load_notify_plugins(
    plugins: &str,
    conf: &NotifyLoadConf,
) -> Result<NotifyContext, SeccompError> {
    let paths = parse_plugin_list(plugins)?;
    #[cfg(all(feature = "native", target_os = "linux"))]
    {
        let sys_conf = libcrun_sys::SeccompNotifyLoadConf {
            runtime_root_path: conf.runtime_root_path.clone(),
            name: conf.name.clone(),
            bundle_path: conf.bundle_path.clone(),
            oci_config_path: conf.oci_config_path.clone(),
        };
        let inner = libcrun_sys::SeccompNotifyContext::load(plugins, &sys_conf)
            .map_err(SeccompError::Message)?;
        Ok(NotifyContext {
            plugin_paths: paths,
            inner,
        })
    }
    #[cfg(not(all(feature = "native", target_os = "linux")))]
    {
        // Without the native loader there is nothing to configure with.
        let _ = conf;
        if !paths.is_empty() {
            return Err(SeccompError::Message(
                "seccomp notify support not available".into(),
            ));
        }
        Ok(NotifyContext {
            plugin_paths: paths,
        })
    }
}

/// Handle one pending notification (C `libcrun_seccomp_notify_plugins`).
///
/// When `ctx` is `None`, replies `-ENOTSUP` (no plugins).
#[cfg(all(feature = "native", target_os = "linux"))]
pub fn handle_notify(
    ctx: Option<&mut NotifyContext>,
    notify_fd: RawFd,
) -> Result<bool, SeccompError> {
    match ctx {
        Some(ctx) => ctx.inner.handle(notify_fd).map_err(|e| {
            // C `ioctl` on NOTIF_RECV / NOTIF_SEND.
            SeccompError::Message(format!(
                "ioctl: {}",
                crun_utils::errno_message(e.raw_os_error())
            ))
        }),
        None => handle_notify_default(notify_fd),
    }
}

#[cfg(not(all(feature = "native", target_os = "linux")))]
pub fn handle_notify(
    _ctx: Option<&mut NotifyContext>,
    _notify_fd: RawFd,
) -> Result<bool, SeccompError> {
    Err(SeccompError::Message(
        "seccomp notify support not available".into(),
    ))
}

/// Handle one pending notification on `notify_fd`, responding `-ENOTSUP` when
/// no plugin claims it (C fallback with an empty plugin list).
#[cfg(all(feature = "native", target_os = "linux"))]
pub fn handle_notify_default(notify_fd: RawFd) -> Result<bool, SeccompError> {
    libcrun_sys::seccomp_notif_reply_enotsup(notify_fd).map_err(|e| {
        SeccompError::Message(format!(
            "ioctl: {}",
            crun_utils::errno_message(e.raw_os_error())
        ))
    })
}

#[cfg(not(all(feature = "native", target_os = "linux")))]
pub fn handle_notify_default(_notify_fd: RawFd) -> Result<bool, SeccompError> {
    Err(SeccompError::Message(
        "seccomp notify support not available".into(),
    ))
}

impl fmt::Display for NotifyHandleResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_plugins_rejects_relative_with_slash() {
        assert!(parse_plugin_list("dir/plugin.so").is_err());
        assert!(parse_plugin_list("/abs/plugin.so").is_ok());
        assert!(parse_plugin_list("plugin.so").is_ok());
    }

    #[test]
    fn parse_colon_separated() {
        let v = parse_plugin_list("a.so:b.so").unwrap();
        assert_eq!(v, vec!["a.so", "b.so"]);
    }

    #[test]
    fn resolve_prefers_annotation() {
        assert_eq!(
            resolve_plugins_spec(Some("ann.so"), Some("env.so")).as_deref(),
            Some("ann.so")
        );
        assert_eq!(
            resolve_plugins_spec(None, Some("env.so")).as_deref(),
            Some("env.so")
        );
    }

    #[test]
    fn load_empty_ok() {
        let conf = NotifyLoadConf::default();
        assert!(load_notify_plugins("", &conf).unwrap().is_empty());
    }

    #[cfg(all(feature = "native", target_os = "linux"))]
    #[test]
    fn load_missing_plugin_errors() {
        let conf = NotifyLoadConf::default();
        let err = load_notify_plugins("/nonexistent/plugin.so", &conf).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("cannot load"),
            "unexpected error message: {msg}"
        );
    }

    /// Mirrors `tests/tests_libcrun_seccomp_notify.c` relative-path rejection.
    #[test]
    fn load_rejects_relative_plugin_path() {
        let conf = NotifyLoadConf::default();
        let err = load_notify_plugins("./invalid/path.so", &conf).unwrap_err();
        assert!(
            err.to_string().contains("invalid relative plugin path"),
            "unexpected: {err}"
        );
    }

    #[cfg(not(all(feature = "native", target_os = "linux")))]
    #[test]
    fn load_refuses_plugins_without_native_support() {
        // On non-Linux / without native, non-empty lists are refused.
        let conf = NotifyLoadConf::default();
        assert!(load_notify_plugins("x.so:y.so", &conf).is_err());
    }
}
