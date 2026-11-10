//! WAMR handler (C `handlers/wamr.c`).
//!
//! Behind feature `wamr`. Selection / feature-tag scaffolding; WAMR's C API is
//! dlopened in C and has no first-party safe Rust binding wired yet.

use crate::{
    Cookie, Handler, HandlerContainerView, HandlerError, Result, wasm_can_handle_container,
};

/// Handler matching C `handler_wamr`.
pub struct WamrHandler;

impl Handler for WamrHandler {
    fn name(&self) -> &str {
        "wamr"
    }

    fn alias(&self) -> Option<&str> {
        Some("wasm")
    }

    fn feature_string(&self) -> Option<&str> {
        Some("WASM:wamr")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        Ok(wasm_can_handle_container(container))
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, _args: &[String]) -> Result<()> {
        Err(HandlerError::Message(format!(
            "handler `wamr` cannot exec `{pathname}`: WAMR runtime not linked in this build \
             (safe Rust bindings pending; C used dlopen)"
        )))
    }
}
