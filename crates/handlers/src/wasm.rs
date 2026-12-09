//! Wasm handler (C `handlers/wasmtime.c`).
//!
//! Behind feature `wasm`. Runs the module on the pure-Rust `wasmi`
//! interpreter with WASI preview1 (`wasmi_wasi`). Wasmtime and Wasmer are
//! deliberately not used: both compile C helpers, and rustrun ships no C.

use crate::{
    Cookie, Handler, HandlerContainerView, HandlerError, Result, wasm_can_handle_container,
};

/// Wasm handler. Selected by `run.oci.handler=wasm` (or `wasmi`) and by the
/// `module.wasm.image/variant` annotation, like the C `wasm` handlers.
pub struct WasmiHandler;

impl Handler for WasmiHandler {
    fn name(&self) -> &str {
        "wasmi"
    }

    fn alias(&self) -> Option<&str> {
        Some("wasm")
    }

    fn feature_string(&self) -> Option<&str> {
        Some("WASM:wasmi")
    }

    fn supports_open_tree_namespace(&self) -> bool {
        false
    }

    fn load(&self) -> Result<Option<Cookie>> {
        // The interpreter is linked via Cargo; there is nothing to load.
        Ok(None)
    }

    fn can_handle_container(&self, container: &HandlerContainerView<'_>) -> Result<bool> {
        Ok(wasm_can_handle_container(container))
    }

    fn run(&self, _cookie: Option<&Cookie>, pathname: &str, args: &[String]) -> Result<()> {
        run_wasm(pathname, args)
    }
}

fn message(context: &str, err: impl std::fmt::Display) -> HandlerError {
    HandlerError::Message(format!("{context}: {err}"))
}

/// Host state for the Wasm store: WASI plus engine resource caps.
///
/// The handler replaces the container process after `pivot_root`, matching the
/// C `wasmtime` handler: the module sees the container environment and the
/// container rootfs as `.`. Linear-memory growth is capped to the process
/// cgroup memory limit when one is set (see [`wasm_linear_memory_cap`]); CPU
/// stays under the container's cpu cgroup, the same as a native process and
/// the C handler — a finite wasmi fuel budget would kill legitimate
/// long-running or CPU-bound modules.
struct WasmHost {
    wasi: wasmi_wasi::WasiCtx,
    limits: wasmi::StoreLimits,
}

/// Absolute Wasm32 linear-memory ceiling (65536 pages × 64 KiB).
const WASM_MEMORY_BYTES: usize = 4 * 1024 * 1024 * 1024;
/// Max table elements a single table may grow to.
const WASM_TABLE_ELEMENTS: usize = 1_000_000;
/// cgroup v1 writes this (or similar) for "unlimited".
const CGROUP_V1_UNLIMITED: u128 = 1u128 << 62;

/// Parse a cgroup memory limit file (`memory.max` / `memory.limit_in_bytes`).
///
/// `max` and the v1 unlimited sentinel mean "no finite limit". Values above
/// the Wasm32 ceiling are clamped to [`WASM_MEMORY_BYTES`].
fn parse_memory_limit(raw: &str) -> Option<usize> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("max") {
        return None;
    }
    let n: u128 = s.parse().ok()?;
    if n == 0 || n >= CGROUP_V1_UNLIMITED {
        return None;
    }
    if n >= WASM_MEMORY_BYTES as u128 {
        return Some(WASM_MEMORY_BYTES);
    }
    Some(n as usize)
}

fn read_trimmed(path: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Finite memory.max / memory.limit_in_bytes for this process, if any.
///
/// Tried in order: cgroupns unified root, `/proc/self/cgroup` (v2 then v1),
/// then the common v1 memory controller mount.
fn process_cgroup_memory_max() -> Option<usize> {
    let unified_root = std::path::Path::new("/sys/fs/cgroup/memory.max");
    if let Some(limit) = read_trimmed(unified_root).and_then(|s| parse_memory_limit(&s)) {
        return Some(limit);
    }

    let Ok(cgroup) = std::fs::read_to_string("/proc/self/cgroup") else {
        return read_trimmed(std::path::Path::new(
            "/sys/fs/cgroup/memory/memory.limit_in_bytes",
        ))
        .and_then(|s| parse_memory_limit(&s));
    };

    for line in cgroup.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let dir = std::path::Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
            if let Some(limit) =
                read_trimmed(&dir.join("memory.max")).and_then(|s| parse_memory_limit(&s))
            {
                return Some(limit);
            }
        }
        // v1: `…:memory:/path`
        let mut parts = line.splitn(3, ':');
        let (ctrl, path) = match (parts.next(), parts.next(), parts.next()) {
            (Some(_), Some(ctrl), Some(path)) => (ctrl, path),
            _ => continue,
        };
        if ctrl.split(',').any(|c| c == "memory") {
            let dir =
                std::path::Path::new("/sys/fs/cgroup/memory").join(path.trim_start_matches('/'));
            if let Some(limit) = read_trimmed(&dir.join("memory.limit_in_bytes"))
                .and_then(|s| parse_memory_limit(&s))
            {
                return Some(limit);
            }
        }
    }

    read_trimmed(std::path::Path::new(
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ))
    .and_then(|s| parse_memory_limit(&s))
}

/// Linear-memory byte cap for this invocation.
///
/// When the process already has a finite cgroup memory limit, that limit is
/// the cap (clamped to the Wasm32 max). Otherwise the Wasm32 max is used —
/// the same ceiling a native process with no memory.max would face from the
/// Wasm address space alone. Never tighter than the OCI/cgroup policy, so
/// modules that fit their container memory limit keep working.
fn wasm_linear_memory_cap() -> usize {
    match process_cgroup_memory_max() {
        Some(limit) => limit.min(WASM_MEMORY_BYTES),
        None => WASM_MEMORY_BYTES,
    }
}

fn run_wasm(pathname: &str, args: &[String]) -> Result<()> {
    use wasmi::{Engine, Linker, Module, Store, StoreLimitsBuilder};
    use wasmi_wasi::{WasiCtxBuilder, ambient_authority};

    let engine = Engine::default();
    let wasm = std::fs::read(pathname)
        .map_err(|e| message(&format!("failed to read module `{pathname}`"), e))?;
    let module = Module::new(&engine, wasm)
        .map_err(|e| message(&format!("failed to compile module `{pathname}`"), e))?;

    let mut builder = WasiCtxBuilder::new();
    builder.inherit_stdio();
    // Same as C `wasi_config_inherit_env`: the process env is already the
    // container env by the time the handler runs.
    builder
        .inherit_env()
        .map_err(|e| message("failed to pass the environment", e))?;
    // The container argv includes argv0; fall back to the module path.
    if args.is_empty() {
        builder
            .arg(pathname)
            .map_err(|e| message("invalid module path", e))?;
    } else {
        builder
            .args(args)
            .map_err(|e| message("invalid argument", e))?;
    }
    // Same as C `wasi_config_preopen_dir(".", ".")` after pivot: the module's
    // filesystem is the container rootfs, not the host.
    let cwd = wasmi_wasi::Dir::open_ambient_dir(".", ambient_authority())
        .map_err(|e| message("failed to open `.`", e))?;
    builder
        .preopened_dir(cwd, ".")
        .map_err(|e| message("failed to preopen `.`", e))?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(wasm_linear_memory_cap())
        .table_elements(WASM_TABLE_ELEMENTS)
        .instances(1)
        .memories(1)
        .tables(4)
        .trap_on_grow_failure(true)
        .build();

    let mut linker: Linker<WasmHost> = Linker::new(&engine);
    wasmi_wasi::add_to_linker(&mut linker, |host| &mut host.wasi)
        .map_err(|e| message("failed to link wasi", e))?;

    let mut store = Store::new(
        &engine,
        WasmHost {
            wasi: builder.build(),
            limits,
        },
    );
    store.limiter(|host| &mut host.limits);

    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(|e| message("failed to instantiate module", e))?;
    let start = instance
        .get_typed_func::<(), ()>(&store, "_start")
        .map_err(|e| message("failed to locate `_start`", e))?;

    match start.call(&mut store, ()) {
        // The handler replaces the container process, so it never returns.
        Ok(()) => std::process::exit(0),
        Err(e) => match e.i32_exit_status() {
            Some(code) => std::process::exit(code),
            None => Err(message("error calling `_start`", e)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// Writes "hi\n" to stdout through WASI `fd_write`, then `proc_exit(7)`.
    const HELLO_WAT: &str = r#"
(module
  (import "wasi_snapshot_preview1" "fd_write"
    (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 8) "hi\n")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 8))
    (i32.store (i32.const 4) (i32.const 3))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 20)))
    (call $proc_exit (i32.const 7))))
"#;

    const CHILD_ENV: &str = "RUSTRUN_WASM_TEST_MODULE";

    /// Child half: replaces this test process with the module, as the
    /// handler does for a container.
    #[test]
    fn child_runs_module() {
        if let Ok(path) = std::env::var(CHILD_ENV) {
            let result = run_wasm(&path, &[]);
            panic!("run_wasm returned instead of exiting: {result:?}");
        }
    }

    #[test]
    fn module_output_and_exit_status_propagate() {
        let dir = std::env::temp_dir().join(format!("rustrun-wasm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let module = dir.join("hello.wat");
        std::fs::write(&module, HELLO_WAT).unwrap();

        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "wasm::tests::child_runs_module", "--nocapture"])
            .env(CHILD_ENV, &module)
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            out.status.code(),
            Some(7),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("hi\n"));
    }

    #[test]
    fn missing_module_is_an_error() {
        let err = run_wasm("/nonexistent/module.wasm", &[]).unwrap_err();
        assert!(err.to_string().contains("failed to read module"));
    }

    #[test]
    fn invalid_module_is_an_error() {
        let path = std::env::temp_dir().join(format!("rustrun-bad-{}.wasm", std::process::id()));
        std::fs::write(&path, b"not wasm").unwrap();
        let err = run_wasm(path.to_str().unwrap(), &[]).unwrap_err();
        std::fs::remove_file(&path).ok();
        assert!(err.to_string().contains("failed to compile module"));
    }

    #[test]
    fn parse_memory_limit_accepts_finite_values() {
        assert_eq!(parse_memory_limit("1048576"), Some(1_048_576));
        assert_eq!(parse_memory_limit(" 4096\n"), Some(4096));
        assert_eq!(
            parse_memory_limit(&(WASM_MEMORY_BYTES as u128 + 1).to_string()),
            Some(WASM_MEMORY_BYTES)
        );
    }

    #[test]
    fn parse_memory_limit_treats_unlimited_as_none() {
        assert_eq!(parse_memory_limit("max"), None);
        assert_eq!(parse_memory_limit("MAX"), None);
        assert_eq!(parse_memory_limit("0"), None);
        assert_eq!(parse_memory_limit(""), None);
        assert_eq!(parse_memory_limit(&CGROUP_V1_UNLIMITED.to_string()), None);
        assert_eq!(parse_memory_limit("not-a-number"), None);
    }

    #[test]
    fn linear_memory_cap_never_exceeds_wasm32_max() {
        assert!(wasm_linear_memory_cap() <= WASM_MEMORY_BYTES);
        assert!(wasm_linear_memory_cap() > 0);
    }
}
