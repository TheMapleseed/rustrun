//! WAMR handler (C `handlers/wamr.c`).
//!
//! Behind feature `wamr`. C `dlopen`s `libiwasm.so` and embeds the runtime.
//! There is no pure-Rust WAMR, so the Rust path runs the host `iwasm` CLI
//! (spin-style bind-mount + exec) — no FFI, no `unsafe`.

use std::path::PathBuf;

use crate::host_engine::{bind_host_file_into_rootfs, exec_program, find_host_binary};
use crate::{
    ConfigureCtx, ConfigurePhase, Cookie, Handler, HandlerContainerView, HandlerError, Result,
    wasm_can_handle_container,
};

const HOST_CANDIDATES: &[&str] = &["/usr/local/bin/iwasm", "/usr/bin/iwasm"];
const CONTAINER_BIN: &str = "/usr/local/bin/iwasm";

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
        let host = find_host_binary(HOST_CANDIDATES)?;
        Ok(Some(Box::new(host)))
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        Ok(wasm_can_handle_container(container))
    }

    fn configure_container(
        &self,
        cookie: Option<&Cookie>,
        phase: ConfigurePhase,
        ctx: &ConfigureCtx<'_>,
    ) -> Result<()> {
        if phase != ConfigurePhase::Mounts {
            return Ok(());
        }
        let host = cookie_host(cookie)?;
        bind_host_file_into_rootfs(host, ctx.rootfs, "usr/local/bin/iwasm")
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, args: &[String]) -> Result<()> {
        // C WASI dirs are `{"/", "."}` (first only). iwasm: `--dir=/ <wasm> [arg…]`.
        let mut cli_args: Vec<&str> = vec!["--dir=/", pathname];
        let rest = match args.first().map(String::as_str) {
            Some(a0) if a0 == pathname || a0.ends_with(pathname) => &args[1..],
            _ => args,
        };
        for a in rest {
            cli_args.push(a.as_str());
        }
        exec_program(CONTAINER_BIN, &cli_args)
    }
}

fn cookie_host(cookie: Option<&Cookie>) -> Result<&PathBuf> {
    cookie
        .and_then(|c| c.downcast_ref::<PathBuf>())
        .ok_or_else(|| {
            HandlerError::Message(
                "handler `wamr`: missing host binary cookie (load failed?)".into(),
            )
        })
}
