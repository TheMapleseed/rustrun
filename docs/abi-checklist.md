# libcrun C ABI checklist

Inventory of every public symbol in [`src/libcrun/libcrun.h`](../src/libcrun/libcrun.h).
Update `status` as ownership moves: `C` → `hybrid` → `Rust`.

Scaffold-only (not in the historic header, conversion marker):

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `crun_rs_scaffold_version` | `libcrun` | Rust | smoke: ≥1 error, ≥2 context+spec, ≥3 load |

## Opaque types

| type | rust_mod | status | notes |
|------|----------|--------|-------|
| `libcrun_error_t` | `libcrun::error` | C | |
| `libcrun_context_t` | `libcrun::context` | C | |
| `libcrun_container_t` | `libcrun::container` | C | |
| `libcrun_status_t` | `status` | C | |
| `libcrun_container_list_t` | `status` | C | |
| `libcrun_container_iter_t` | `status` | C | |

## Constants / enums / structs

| name | rust_mod | status |
|------|----------|--------|
| `LIBCRUN_RUN_OPTIONS_PREFORK` | `libcrun` | C |
| `LIBCRUN_RUN_OPTIONS_KEEP` | `libcrun` | C |
| `LIBCRUN_CREATE_OPTIONS_PREFORK` | `libcrun` | C |
| `LIBCRUN_VERBOSITY_ERROR` | `libcrun` | C |
| `LIBCRUN_VERBOSITY_WARNING` | `libcrun` | C |
| `LIBCRUN_VERBOSITY_DEBUG` | `libcrun` | C |
| `libcrun_container_state_t` | `status` | C |
| `libcrun_output_handler` | `libcrun` | C |
| `libcrun_exec_options_s` | `libcrun` | C |
| `libcrun_update_value_s` | `cgroup` | C |
| `libcrun_intel_rdt_update` | `linux` | C |
| `libcrun_cr_cgroups_mode` | `criu` | C |
| `libcrun_cr_network_lock_method` | `criu` | C |
| `libcrun_checkpoint_restore_options_s` | `criu` | C |

## Functions

### Error handling

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_error_get_status` | `libcrun::error` | Rust (`--enable-rust`) | `tests_libcrun_errors` / `cargo test -p libcrun` |
| `libcrun_error_get_message` | `libcrun::error` | Rust (`--enable-rust`) | |
| `libcrun_error_release` | `libcrun::error` | Rust (`--enable-rust`) | |
| `libcrun_make_error` | `libcrun::error` + `error_vararg.c` | Rust (`--enable-rust`) | |
| `libcrun_error_report_and_release` | `libcrun::error` | Rust (`--enable-rust`) | |
| `libcrun_fail_with_error` | `libcrun::error` + `error_vararg.c` | Rust (`--enable-rust`) | |

### Logging

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_set_verbosity` | `libcrun::error` | Rust (`--enable-rust`) | |
| `libcrun_get_verbosity` | `libcrun::error` | Rust (`--enable-rust`) | |
| `libcrun_set_log_format` | `libcrun::error` | Rust (`--enable-rust`) | |
| `libcrun_debug` | `libcrun::error` + `error_vararg.c` | Rust (`--enable-rust`) | |
| `libcrun_warning` | `libcrun::error` + `error_vararg.c` | Rust (`--enable-rust`) | |
| `libcrun_error` | `libcrun::error` + `error_vararg.c` | Rust (`--enable-rust`) | |

### Context

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_context_new` | `libcrun::context` | C | |
| `libcrun_context_free` | `libcrun::context` | C | |
| `libcrun_context_set_id` | `libcrun::context` | C | |
| `libcrun_context_set_state_root` | `libcrun::context` | C | |
| `libcrun_context_get_state_root` | `libcrun::context` | C | |
| `libcrun_context_set_bundle` | `libcrun::context` | C | |
| `libcrun_context_set_console_socket` | `libcrun::context` | C | |
| `libcrun_context_set_pid_file` | `libcrun::context` | C | |
| `libcrun_context_get_pid_file` | `libcrun::context` | C | |
| `libcrun_context_set_notify_socket` | `libcrun::context` | C | |
| `libcrun_context_set_handler` | `libcrun::context` | C | |
| `libcrun_context_set_preserve_fds` | `libcrun::context` | C | |
| `libcrun_context_get_preserve_fds` | `libcrun::context` | C | |
| `libcrun_context_set_listen_fds` | `libcrun::context` | C | |
| `libcrun_context_set_args` | `libcrun::context` | C | |
| `libcrun_context_set_systemd_cgroup` | `libcrun::context` | C | |
| `libcrun_context_set_detach` | `libcrun::context` | C | |
| `libcrun_context_set_no_new_keyring` | `libcrun::context` | C | |
| `libcrun_context_set_no_pivot` | `libcrun::context` | C | |
| `libcrun_context_set_force_no_cgroup` | `libcrun::context` | C | |
| `libcrun_context_set_output_handler` | `libcrun::context` | C | |
| `libcrun_context_init_logging` | `libcrun::context` | C | |
| `libcrun_close_inherited_fds` | `libcrun::context` | Rust (`--enable-rust`) | |
| `libcrun_context_get_handler_feature_tags` | `handlers` | C | |

### Container load / introspect

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_container_load_from_file` | `libcrun::container` + `container_oci_bridge.c` | Rust (`--enable-rust`) | |
| `libcrun_container_load_from_memory` | `libcrun::container` + `container_oci_bridge.c` | Rust (`--enable-rust`) | |
| `libcrun_container_free` | `libcrun::container` | Rust (`--enable-rust`) | |
| `libcrun_container_get_config_json` | `libcrun::container` | Rust (`--enable-rust`) | |
| `libcrun_container_get_annotation` | `libcrun::container` | Rust (`--enable-rust`) | `test_annotations.py` |
| `libcrun_container_get_annotations_len` | `libcrun::container` | Rust (`--enable-rust`) | |
| `libcrun_container_get_annotation_at` | `libcrun::container` | Rust (`--enable-rust`) | |
| `libcrun_container_get_uid` | `libcrun::container` | Rust (`--enable-rust`) | |
| `libcrun_container_get_gid` | `libcrun::container` | Rust (`--enable-rust`) | |

### Lifecycle

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_container_run` | `libcrun::lifecycle` | C | `test_commands.py` |
| `libcrun_container_create` | `libcrun::lifecycle` | C | `test_create.py` |
| `libcrun_container_start` | `libcrun::lifecycle` | C | `test_start.py` |
| `libcrun_container_delete` | `libcrun::lifecycle` | C | `test_delete.py` |
| `libcrun_container_kill` | `libcrun` | C | |
| `libcrun_container_killall` | `libcrun` | C | |
| `libcrun_container_pause` | `libcrun` | C | |
| `libcrun_container_unpause` | `libcrun` | C | |
| `libcrun_container_update` | `cgroup` | C | `test_update.py` |

### JSON helpers

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_container_spec_json` | `libcrun::spec` | Rust (`--enable-rust`) | |
| `libcrun_container_state_json` | `status` | C | |
| `libcrun_container_get_features_json` | `libcrun` | C | `test_oci_features.py` |

### Exec

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_container_exec_json` | `libcrun` | C | `test_exec.py` |
| `libcrun_container_exec_with_options_json` | `libcrun` | C | |

### Status / list

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_container_status_load` | `status` | C | |
| `libcrun_container_status_free` | `status` | C | |
| `libcrun_status_get_state` | `status` | C | |
| `libcrun_container_state_to_string` | `status` | C | |
| `libcrun_status_get_pid` | `status` | C | |
| `libcrun_status_get_bundle` | `status` | C | |
| `libcrun_status_get_rootfs` | `status` | C | |
| `libcrun_status_get_created` | `status` | C | |
| `libcrun_status_get_owner` | `status` | C | |
| `libcrun_status_get_scope` | `status` | C | |
| `libcrun_status_get_external_descriptors` | `status` | C | |
| `libcrun_container_get_state_string` | `status` | C | |
| `libcrun_get_state_dir` | `status` | C | |
| `libcrun_container_list` | `status` | C | |
| `libcrun_container_list_iter` | `status` | C | |
| `libcrun_container_iter_next` | `status` | C | |
| `libcrun_container_iter_free` | `status` | C | |
| `libcrun_container_list_free` | `status` | C | |
| `libcrun_container_list_json` | `status` | C | |

### Update / mounts / pids

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_container_update_from_file` | `cgroup` | C | `test_update.py` |
| `libcrun_container_update_from_values` | `cgroup` | C | |
| `libcrun_container_update_intel_rdt` | `linux` | C | |
| `libcrun_container_add_mounts_from_file` | `linux` | C | |
| `libcrun_container_remove_mounts_from_file` | `linux` | C | |
| `libcrun_container_read_pids` | `cgroup` | C | `test_pid.py` |

### Checkpoint / restore

| symbol | rust_mod | status | tests |
|--------|----------|--------|-------|
| `libcrun_container_checkpoint` | `criu` | C | `test_checkpoint_restore.py` |
| `libcrun_container_restore` | `criu` | C | |
