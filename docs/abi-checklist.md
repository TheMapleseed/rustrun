# libcrun C ABI checklist

Inventory of every public symbol in [`tests/libcrun/libcrun.h`](../tests/libcrun/libcrun.h).
Update `status` as ownership moves: `C` → `hybrid` → `Rust`.

**2026-11-12:** all `libcrun.h` function symbols are exported by
`crates/libcrun-capi` (`cdylib`/`staticlib` `libcrun`). Variadic
`libcrun_make_error` / log printers live in `crates/libcrun-capi/src/vararg.rs`
(pure Rust `c_variadic`, Rust ≥ 1.99).
Drift gate: `tests/abi/check-libcrun-capi-symbols.sh` (67/67).

Scaffold-only (not in the historic header, conversion marker):

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `crun_rs_scaffold_version` | `libcrun-capi::scaffold` | Rust (≥3) | smoke + symbol check |

## Opaque types

| type | rust_mod | status | notes |
|------|----------|--------|-------|
| `libcrun_error_t` | `libcrun-capi::error` | Rust | |
| `libcrun_context_t` | `libcrun-capi::context` | Rust | wraps `RuntimeContext` |
| `libcrun_container_t` | `libcrun-capi::container` | Rust | |
| `libcrun_status_t` | `libcrun-capi::status` | Rust | |
| `libcrun_container_list_t` | `libcrun-capi::lifecycle` | Rust | |
| `libcrun_container_iter_t` | `libcrun-capi::lifecycle` | Rust | |

## Constants / enums / structs

Header-only / mirrored in `libcrun-capi` `#[repr(C)]` structs — status **Rust**.

| name | rust_mod | status |
|------|----------|--------|
| `LIBCRUN_RUN_OPTIONS_*` / `CREATE_OPTIONS_*` / `VERBOSITY_*` | `libcrun-capi` | Rust |
| `libcrun_container_state_t` | `libcrun-capi::status` | Rust |
| `libcrun_output_handler` | `libcrun-capi::context` | Rust |
| `libcrun_exec_options_s` | `libcrun-capi::lifecycle` | Rust |
| `libcrun_update_value_s` | `libcrun-capi::lifecycle` | Rust |
| `libcrun_intel_rdt_update` | `libcrun-capi::lifecycle` | Rust |
| `libcrun_cr_cgroups_mode` / `network_lock_method` | `libcrun-capi::checkpoint` | Rust |
| `libcrun_checkpoint_restore_options_s` | `libcrun-capi::checkpoint` | Rust |

## Functions

All symbols below: status **Rust** (`libcrun-capi`), verified by
`tests/abi/check-libcrun-capi-symbols.sh`.

### Error / logging

`libcrun_error_get_status`, `libcrun_error_get_message`, `libcrun_error_release`,
`libcrun_make_error` (`vararg.rs`), `libcrun_error_report_and_release`,
`libcrun_fail_with_error`, `libcrun_set_verbosity`, `libcrun_get_verbosity`,
`libcrun_set_log_format`, `libcrun_debug`, `libcrun_warning`, `libcrun_error`.

### Context

`libcrun_context_new` / `_free` / setters / getters,
`libcrun_close_inherited_fds`, `libcrun_context_init_logging`,
`libcrun_context_set_output_handler`,
`libcrun_context_get_handler_feature_tags`.

### Container load / lifecycle / JSON / exec

`libcrun_container_load_from_{file,memory}`, `_free`, annotation/uid/gid getters,
`run` / `create` / `start` / `delete` / `kill` / `killall` / `pause` / `unpause` /
`update`, `spec_json` / `state_json` / `get_features_json`,
`exec_json` / `exec_with_options_json`.

### Status / list / update / mounts / pids / CRIU

`status_load` / `_free` / `status_get_*` / `state_to_string` /
`get_state_string` / `get_state_dir`, list + iter + `list_json`,
`update_from_file` / `update_from_values` / `update_intel_rdt`,
`add_mounts_from_file` / `remove_mounts_from_file`, `read_pids`,
`checkpoint` / `restore`.
