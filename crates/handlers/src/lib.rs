//! Custom container handlers (Milestone 4).
//!
//! Pure-Rust manager matching C `custom-handler.c` / `custom-handler.h`.
//! Individual runtimes (Wasm*, krun, mono, spin) register statically behind
//! Cargo features; shared-object loading is optional and gated separately.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use libcrun_sys as _;

/// Phases where a handler may configure the container (C `handler_configure_phase`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigurePhase {
    BeforeMounts,
    AfterMounts,
    Mounts,
    BeforeUserns,
}

/// Errors from the handler manager / vtable.
#[derive(Debug)]
pub enum HandlerError {
    Message(String),
    Access(String),
}

impl fmt::Display for HandlerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandlerError::Message(m) | HandlerError::Access(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for HandlerError {}

pub type Result<T> = std::result::Result<T, HandlerError>;

/// Opaque cookie produced by [`Handler::load`].
pub type Cookie = Box<dyn std::any::Any + Send>;

/// Minimal OCI view needed to select / configure a handler.
#[derive(Debug, Clone)]
pub struct HandlerContainerView<'a> {
    pub annotations: Option<&'a HashMap<String, Option<String>>>,
    pub process_args: Option<&'a [String]>,
}

/// Vtable for one custom handler (C `struct custom_handler_s`).
pub trait Handler: Send + Sync {
    fn name(&self) -> &str;
    fn feature_string(&self) -> Option<&str> {
        None
    }
    fn alias(&self) -> Option<&str> {
        None
    }
    fn supports_open_tree_namespace(&self) -> bool {
        true
    }

    fn load(&self) -> Result<Option<Cookie>> {
        Ok(None)
    }
    fn unload(&self, _cookie: Option<Cookie>) -> Result<()> {
        Ok(())
    }

    /// Return `true` when this handler should claim the container.
    fn can_handle_container(&self, _container: &HandlerContainerView<'_>) -> Result<bool> {
        Ok(false)
    }

    fn configure_container(
        &self,
        _cookie: Option<&Cookie>,
        _phase: ConfigurePhase,
        _rootfs: &str,
    ) -> Result<()> {
        Ok(())
    }

    fn modify_oci_configuration(&self, _cookie: Option<&Cookie>) -> Result<()> {
        Ok(())
    }
}

/// Loaded handler instance (C `custom_handler_instance_s`).
pub struct HandlerInstance {
    pub handler: Arc<dyn Handler>,
    pub cookie: Option<Cookie>,
}

impl HandlerInstance {
    pub fn name(&self) -> &str {
        self.handler.name()
    }

    pub fn supports_open_tree_namespace(&self) -> bool {
        self.handler.supports_open_tree_namespace()
    }

    pub fn configure(&self, phase: ConfigurePhase, rootfs: &str) -> Result<()> {
        self.handler
            .configure_container(self.cookie.as_ref(), phase, rootfs)
    }
}

impl Drop for HandlerInstance {
    fn drop(&mut self) {
        let cookie = self.cookie.take();
        let _ = self.handler.unload(cookie);
    }
}

/// Registry of available handlers (C `custom_handler_manager_s`).
#[derive(Default)]
pub struct HandlerManager {
    handlers: Vec<Arc<dyn Handler>>,
}

impl HandlerManager {
    pub fn new() -> Self {
        let mut m = Self {
            handlers: Vec::new(),
        };
        m.register_builtin();
        m
    }

    /// Empty manager with no builtins (tests / explicit registration).
    pub fn empty() -> Self {
        Self {
            handlers: Vec::new(),
        }
    }

    fn register_builtin(&mut self) {
        // Individual handlers land behind Cargo features (M4.4.*).
    }

    pub fn register(&mut self, handler: Arc<dyn Handler>) {
        self.handlers.push(handler);
    }

    pub fn len(&self) -> usize {
        self.handlers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }

    /// Lookup by name or alias (C `handler_by_name`).
    pub fn by_name(&self, name: &str) -> Option<Arc<dyn Handler>> {
        self.handlers
            .iter()
            .find(|h| h.name() == name || h.alias() == Some(name))
            .cloned()
    }

    /// Feature tags for `crun --version` / features JSON (leading `+` omitted).
    pub fn feature_tags(&self) -> Vec<String> {
        self.handlers
            .iter()
            .filter_map(|h| h.feature_string().map(str::to_string))
            .collect()
    }

    /// Select and load a handler (C `libcrun_configure_handler`).
    ///
    /// Returns `Ok(None)` when no handler applies.
    pub fn configure(
        &self,
        global_handler: Option<&str>,
        container: &HandlerContainerView<'_>,
    ) -> Result<Option<HandlerInstance>> {
        // Kubernetes sandbox containers must run as a regular process.
        if annotation(container.annotations, "io.kubernetes.cri.container-type") == Some("sandbox")
        {
            return Ok(None);
        }

        let annotation_handler = annotation(container.annotations, "run.oci.handler");
        if let (Some(global), Some(_)) = (global_handler, annotation_handler) {
            return Err(HandlerError::Access(format!(
                "invalid attempt to override already configured global handler: `{global}`"
            )));
        }

        let explicit = global_handler.or(annotation_handler);
        if let Some(name) = explicit {
            if let Some(h) = self.by_name(name) {
                return Ok(Some(load_instance(h)?));
            }
            // Unknown explicit name: fall through to auto-detect (C parity).
        }

        for h in &self.handlers {
            if h.can_handle_container(container)? {
                return Ok(Some(load_instance(Arc::clone(h))?));
            }
        }
        Ok(None)
    }
}

fn load_instance(handler: Arc<dyn Handler>) -> Result<HandlerInstance> {
    let cookie = handler.load()?;
    Ok(HandlerInstance { handler, cookie })
}

fn annotation<'a>(
    annotations: Option<&'a HashMap<String, Option<String>>>,
    key: &str,
) -> Option<&'a str> {
    annotations?
        .get(key)
        .and_then(|v| v.as_deref())
        .filter(|s| !s.is_empty())
}

/// Shared Wasm selection logic (C `wasm_can_handle_container`).
pub fn wasm_can_handle_container(container: &HandlerContainerView<'_>) -> bool {
    let Some(args) = container.process_args else {
        return false;
    };
    let Some(entrypoint) = args.first() else {
        return false;
    };

    if let Some(ann) = annotation(container.annotations, "run.oci.handler") {
        if ann == "wasm-smart" {
            return has_wasm_suffix(entrypoint);
        }
        return ann == "wasm";
    }

    if let Some(ann) = annotation(container.annotations, "module.wasm.image/variant") {
        if ann == "compat-smart" {
            return has_wasm_suffix(entrypoint);
        }
        return ann == "compat";
    }

    false
}

fn has_wasm_suffix(path: &str) -> bool {
    path.ends_with(".wat") || path.ends_with(".wasm")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyWasm;

    impl Handler for DummyWasm {
        fn name(&self) -> &str {
            "wasm"
        }
        fn feature_string(&self) -> Option<&str> {
            Some("wasm")
        }
        fn alias(&self) -> Option<&str> {
            Some("wasmtime")
        }
        fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
            Ok(wasm_can_handle_container(container))
        }
    }

    #[test]
    fn by_name_and_alias() {
        let mut m = HandlerManager::empty();
        m.register(Arc::new(DummyWasm));
        assert!(m.by_name("wasm").is_some());
        assert!(m.by_name("wasmtime").is_some());
        assert!(m.by_name("nope").is_none());
        assert_eq!(m.feature_tags(), vec!["wasm".to_string()]);
    }

    #[test]
    fn configure_explicit_and_sandbox() {
        let mut m = HandlerManager::empty();
        m.register(Arc::new(DummyWasm));

        let mut ann = HashMap::new();
        ann.insert(
            "io.kubernetes.cri.container-type".into(),
            Some("sandbox".into()),
        );
        let view = HandlerContainerView {
            annotations: Some(&ann),
            process_args: Some(&["/pause".into()]),
        };
        assert!(m.configure(None, &view).unwrap().is_none());

        ann.clear();
        ann.insert("run.oci.handler".into(), Some("wasm".into()));
        let view = HandlerContainerView {
            annotations: Some(&ann),
            process_args: Some(&["app.wasm".into()]),
        };
        let inst = m.configure(None, &view).expect("ok").expect("handler");
        assert_eq!(inst.name(), "wasm");

        match m.configure(Some("wasm"), &view) {
            Err(HandlerError::Access(_)) => {}
            Err(e) => panic!("expected Access, got {e}"),
            Ok(_) => panic!("expected Access error"),
        }
    }

    #[test]
    fn wasm_smart_suffix() {
        let mut ann = HashMap::new();
        ann.insert("run.oci.handler".into(), Some("wasm-smart".into()));
        let wasm = HandlerContainerView {
            annotations: Some(&ann),
            process_args: Some(&["/bin/app.wasm".into()]),
        };
        let native = HandlerContainerView {
            annotations: Some(&ann),
            process_args: Some(&["/bin/sh".into()]),
        };
        assert!(wasm_can_handle_container(&wasm));
        assert!(!wasm_can_handle_container(&native));
    }
}
