//! Wasmer handler (C `handlers/wasmer.c`).
//!
//! Behind feature `wasmer`. Uses crates.io `wasmer` 6 + `wasmer-wasix`
//! instead of `dlopen("libwasmer.so")`.

use std::sync::Arc;

use crate::{
    Cookie, Handler, HandlerContainerView, HandlerError, Result, wasm_can_handle_container,
};

/// Handler matching C `handler_wasmer` name/alias/feature_string.
pub struct WasmerHandler;

impl Handler for WasmerHandler {
    fn name(&self) -> &str {
        "wasmer"
    }

    fn alias(&self) -> Option<&str> {
        Some("wasm")
    }

    fn feature_string(&self) -> Option<&str> {
        Some("WASM:wasmer")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        // C dlopens `libwasmer.so`. The Rust path links wasmer statically.
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        Ok(wasm_can_handle_container(container))
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, args: &[String]) -> Result<()> {
        run_wasmer(pathname, args)
    }
}

fn run_wasmer(pathname: &str, args: &[String]) -> Result<()> {
    use wasmer::{Module, Store};
    use wasmer_wasix::{PluggableRuntime, WasiEnv, runtime::task_manager::tokio::TokioTaskManager};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| HandlerError::Message(format!("tokio runtime: {e}")))?;
    let _enter = runtime.enter();

    let mut store = Store::default();
    let module = Module::from_file(&store, pathname).map_err(|e| {
        HandlerError::Message(format!("failed to compile module `{pathname}`: {e}"))
    })?;

    let argv: Vec<String> = if args.is_empty() {
        vec![pathname.to_string()]
    } else {
        args.to_vec()
    };

    let tasks = Arc::new(TokioTaskManager::new(runtime.handle().clone()));
    let mut pluggable = PluggableRuntime::new(tasks);
    pluggable.set_engine(store.engine().clone());
    let wasix_rt = Arc::new(pluggable);

    let (instance, _env) = WasiEnv::builder("crun-wasmer")
        .args(argv.iter().map(String::as_str))
        .envs(std::env::vars())
        .runtime(wasix_rt)
        .instantiate(module, &mut store)
        .map_err(|e| HandlerError::Message(format!("failed to instantiate wasmer module: {e}")))?;

    let start = instance
        .exports
        .get_function("_start")
        .map_err(|e| HandlerError::Message(format!("failed to locate `_start`: {e}")))?;

    match start.call(&mut store, &[]) {
        Ok(_) => {
            // C `libwasmer_exec` exits on success and never returns.
            std::process::exit(0);
        }
        Err(e) => {
            let msg = e.to_string();
            if let Some(code) = exit_code_from_err(&msg) {
                std::process::exit(code);
            }
            Err(HandlerError::Message(format!(
                "error calling wasmer `_start`: {e}"
            )))
        }
    }
}

fn exit_code_from_err(msg: &str) -> Option<i32> {
    let digits: String = msg
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<i32>().ok().filter(|n| (0..256).contains(n))
}
