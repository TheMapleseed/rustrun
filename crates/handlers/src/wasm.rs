//! Wasmtime handler (C `handlers/wasmtime.c`).
//!
//! Behind feature `wasm`. Uses the crates.io `wasmtime` / `wasmtime-wasi`
//! crates (pure Rust) instead of `dlopen("libwasmtime.so")`.

use crate::{
    Cookie, Handler, HandlerContainerView, HandlerError, Result, wasm_can_handle_container,
};

/// Handler matching C `handler_wasmtime` name/alias/feature_string.
pub struct WasmtimeHandler;

impl Handler for WasmtimeHandler {
    fn name(&self) -> &str {
        "wasmtime"
    }

    fn alias(&self) -> Option<&str> {
        Some("wasm")
    }

    fn feature_string(&self) -> Option<&str> {
        Some("WASM:wasmtime")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        // C dlopens `libwasmtime.so` here. The Rust path links wasmtime
        // statically via Cargo, so there is nothing to load at runtime.
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        Ok(wasm_can_handle_container(container))
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, args: &[String]) -> Result<()> {
        run_wasmtime(pathname, args)
    }
}

fn run_wasmtime(pathname: &str, args: &[String]) -> Result<()> {
    use wasmtime::{Engine, Linker, Module, Store};
    use wasmtime_wasi::p2::WasiCtxBuilder;
    use wasmtime_wasi::preview1::{self, WasiP1Ctx};
    use wasmtime_wasi::{DirPerms, FilePerms, I32Exit};

    let engine = Engine::default();
    let mut linker: Linker<WasiP1Ctx> = Linker::new(&engine);
    preview1::add_to_linker_sync(&mut linker, |t| t).map_err(|e| {
        HandlerError::Message(format!("failed to link wasi: {e}"))
    })?;

    let mut builder = WasiCtxBuilder::new();
    builder.inherit_stdio();
    builder.inherit_env();
    // C `wasi_config_set_argv` with the container argv (includes argv0).
    if args.is_empty() {
        builder.arg(pathname);
    } else {
        for a in args {
            builder.arg(a);
        }
    }
    builder
        .preopened_dir(".", ".", DirPerms::all(), FilePerms::all())
        .map_err(|e| HandlerError::Message(format!("failed to preopen `.`: {e}")))?;
    let wasi = builder.build_p1();
    let mut store = Store::new(&engine, wasi);

    let module = Module::from_file(&engine, pathname).map_err(|e| {
        HandlerError::Message(format!("failed to compile module `{pathname}`: {e}"))
    })?;

    linker
        .module(&mut store, "", &module)
        .map_err(|e| HandlerError::Message(format!("failed to instantiate module: {e}")))?;

    let func = linker
        .get_default(&mut store, "")
        .map_err(|e| {
            HandlerError::Message(format!(
                "failed to locate default export for module: {e}"
            ))
        })?
        .typed::<(), ()>(&store)
        .map_err(|e| HandlerError::Message(format!("default export has wrong type: {e}")))?;

    match func.call(&mut store, ()) {
        Ok(()) => {
            // C `libwasmtime_exec` exits on success and never returns.
            std::process::exit(0);
        }
        Err(e) => {
            if let Some(exit) = e.downcast_ref::<I32Exit>() {
                std::process::exit(exit.0);
            }
            Err(HandlerError::Message(format!(
                "error calling default export: {e}"
            )))
        }
    }
}
