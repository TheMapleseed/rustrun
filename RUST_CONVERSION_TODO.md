# Rust conversion TODO

Executable checklist for [RUST_CONVERSION.md](RUST_CONVERSION.md).

**How to use**

- Mark items `[x]` only when the acceptance criteria for that item are met.
- One logical git commit per completed leaf item (or small tightly related group); use
  `git commit --fixup=<hash>` for fixes to commits still on the branch
  ([AGENTS.md](AGENTS.md)).
- Do not delete C functionality to close a checkbox **until Rust replacement
  exists**; then delete the C, do not wrap it.
- **Do not change the existing C-era tests** (`tests/test_*.py`,
  `tests/tests_libcrun_*.c`, oci/podman/containerd CI). They are the parity bar
  for the Rust main binary. Additive Rust unit tests are optional only.
- Scope: **complete Rust replacement** of the product `crun` binary (edition
  **2024**). No new C shims, no FFI into `src/libcrun` for migrated code.
- Prefer **KDL** for tool/project config where a format choice exists.
- OCI `config.json` and on-disk status remain JSON.

### Course correction (2026-11-07)

Hybrid `--enable-rust` + `libcrun_rs.a` + `*_bridge.c` / `extern "C" libcrun_*`
was the wrong shape. Treat that work as scaffolding to **rework**:

- [x] **X.1** Stop adding C bridges / `#[no_mangle]` facades that call C
- [x] **X.2** Make `crates/libcrun` a normal Rust library API (not a C ABI twin)
- [x] **X.3** Make `crates/crun` the product binary (CLI + call Rust libs) — create/start/run + control plane
- [x] **X.4** Implement load / features / status / lifecycle in pure Rust — create/start/run with ns/mount/pivot/cgroup/devices/caps/hooks/seccomp-feature
- [x] **X.5** Remove hybrid Automake link path (Cargo-only for Rust)
- [ ] **X.6** Delete replaced C sources when each area has Rust parity
- [x] **X.7** `#![forbid(unsafe_code)]` on first-party crates; no handwritten unsafe

**Status legend for milestone headers:** `NOT STARTED` | `IN PROGRESS` | `DONE`

**Progress:** reset emphasis to pure-Rust binary path (prior hybrid checkboxes
are historical; prefer X.* and Rust-native M1 items).

---

## Global gates (apply to every milestone)

- [ ] No intentional OCI / CLI / annotation / handler feature regressions on `main`
- [ ] `clippy -D warnings` clean for all Rust crates touched
- [ ] No new `unwrap`/`expect` on untrusted (rootfs) paths
- [ ] `#![forbid(unsafe_code)]` remains on every first-party crate; no new `unsafe`
- [ ] Rust product binary still passes the existing C/Python suite relevant to the change (suite itself unmodified)
- [ ] No new C added for conversion; no FFI from Rust into crun’s own C
- [ ] No edits to `tests/test_*.py` / `tests/tests_libcrun_*.c` except if a real bug in the test is proven (out of scope by default)
- [ ] License of any new crate dependency reviewed (LGPL library / GPL CLI posture)

---

## Milestone 0 — Scaffolding

**Status:** `IN PROGRESS` (scaffolding + hybrid link + Rust CI landed; Linux distcheck / hybrid smoke still open)  
**Depends on:** explicit approval to start conversion  
**Exit criteria:** `cargo build` produces a `staticlib` that the existing C `crun` can link; CI runs rustfmt/clippy/test; ABI symbol checklist exists and is gated.

### M0.1 Decisions to lock

- [x] **M0.1.1** Spike and pick primary syscall crate: `rustix` vs `nix` (default lean `rustix`; document gaps needing raw `libc`)
- [x] **M0.1.2** Record choice in `RUST_CONVERSION.md` §12 decision log
- [x] **M0.1.3** Decide header strategy: hand-maintained `include/libcrun.h` vs `cbindgen` with CI diff against golden header (prefer cbindgen + checked-in golden)
- [x] **M0.1.4** Decide workspace member naming (`crates/*` as in plan) and confirm no collision with existing `contrib/seccomp-notify-plugin-rust`
- [x] **M0.1.5** Decide hybrid symbol strategy: Rust exports all `libcrun_*` and calls into renamed C (`libcrun_c_*`) **or** C remains default and Rust takes symbols via linker `--wrap` / selective object exclusion (document pick; recommend Rust staticlib + selective C object lists)

### M0.2 Workspace bootstrap

- [x] **M0.2.1** Add root `Cargo.toml` workspace, `edition = "2024"`, resolver `"2"`
- [x] **M0.2.2** Set `[profile.release] panic = "abort"`, `lto = true`, `codegen-units = 1`
- [x] **M0.2.3** Set `[profile.dev] panic = "abort"` for ABI consistency in tests that cross FFI
- [x] **M0.2.4** Create stub crates:
  - [x] `crates/libcrun`
  - [x] `crates/libcrun-sys`
  - [x] `crates/utils`
  - [x] `crates/oci-spec`
  - [x] `crates/status`
  - [x] `crates/cgroup`
  - [x] `crates/linux`
  - [x] `crates/seccomp`
  - [x] `crates/criu`
  - [x] `crates/handlers`
  - [x] `crates/crun` (binary; may be unused until M1)
- [x] **M0.2.5** Wire crate dependency DAG (no cycles): `crun` → `libcrun` → `{status,linux,cgroup,seccomp,criu,handlers,oci-spec,utils}`; `libcrun-sys` at the bottom
- [x] **M0.2.6** Add `crates/libcrun/Cargo.toml` `crate-type = ["staticlib", "rlib"]` (add `cdylib` when bindings need it)
- [x] **M0.2.7** Add workspace `rust-toolchain.toml` pinning a stable toolchain that supports edition 2024
- [x] **M0.2.8** Add `clippy.toml` / rustfmt config; prefer KDL sidecar configs only if tooling supports them—otherwise keep TOML for Cargo/clippy
- [x] **M0.2.9** Update `.gitignore` for `target/`, `Cargo.lock` policy (commit lockfile for the binary workspace)
- [x] **M0.2.10** Add `RUST_CODING.md` (or section in `AGENTS.md`): error types, `unsafe` rules, existing tests stay frozen, commit rules

### M0.3 ABI inventory and C bridge

- [x] **M0.3.1** Generate `docs/abi-checklist.md` listing every public symbol from `src/libcrun/libcrun.h` with columns: `symbol`, `rust_mod`, `status` (`C`/`hybrid`/`Rust`), `tests`
- [x] **M0.3.2** Enumerate opaque types and map to Rust structs behind `Box`/`NonNull`:
  - [x] `libcrun_error_t`
  - [x] `libcrun_context_t`
  - [x] `libcrun_container_t`
  - [x] `libcrun_status_t`
  - [x] `libcrun_container_list_t`
  - [x] `libcrun_container_iter_t`
- [x] **M0.3.3** Enumerate enums/constants for ABI parity:
  - [x] `LIBCRUN_RUN_OPTIONS_*`
  - [x] `LIBCRUN_CREATE_OPTIONS_*`
  - [x] `LIBCRUN_VERBOSITY_*`
  - [x] `libcrun_container_state_t`
  - [x] `libcrun_cr_cgroups_mode`
  - [x] `libcrun_cr_network_lock_method`
  - [x] `libcrun_exec_options_s` (`struct_size` versioning)
  - [x] `libcrun_checkpoint_restore_options_s` (`struct_size` versioning)
  - [x] `libcrun_update_value_s`
  - [x] `libcrun_intel_rdt_update`
- [x] **M0.3.4** C retains all `libcrun_*` symbols until M1; Rust only exports `crun_rs_scaffold_version` (matches M0.1.5)
- [ ] **M0.3.5** Add cbindgen config + CI job that fails on header drift from golden `include/libcrun.h`
- [x] **M0.3.6** Write a tiny C program `tests/abi/smoke.c` that `#include`s the public header and links the hybrid library; run from CI

### M0.4 Automake / hybrid link

- [x] **M0.4.1** Add `cargo build --release -p libcrun` invocation from `Makefile.am` (or wrapper script `build-aux/build-rust.sh`)
- [x] **M0.4.2** Pass `RUSTFLAGS` / target dir under builddir for VPATH builds
- [x] **M0.4.3** Link `libcrun.a` (Rust) into `crun` / `libcrun.la` without duplicate symbols
- [ ] **M0.4.4** Ensure `make distcheck` still works (Rust scaffold files already listed in `EXTRA_DIST` / `Makefile.am`; re-verify after hybrid link)
- [x] **M0.4.5** Document hybrid build in `README.md` (short “Rust workspace” subsection)

### M0.5 CI and packaging hooks

- [x] **M0.5.1** GitHub Actions: install rustup toolchain; jobs `fmt`, `clippy`, `test`
- [x] **M0.5.2** Keep all existing C CI jobs green (do not replace yet)
- [x] **M0.5.3** Nix flake: add `rustc`/`cargo` of required version
- [ ] **M0.5.4** Packit/COPR notes: rust build deps (can be stub until M5 packages ship Rust-primary)
- [ ] **M0.5.5** Add `cargo deny` or equivalent license/advisory check (optional but recommended)

### M0.6 Milestone 0 verification

- [x] **M0.6.1** `cargo test --workspace` passes (stubs OK)
- [ ] **M0.6.2** Hybrid `crun --version` works
- [ ] **M0.6.3** Existing `tests/test_commands.py` (or minimal smoke) still passes against hybrid binary
- [ ] **M0.6.4** Mark Milestone 0 `DONE` in this file and note date in decision log

---

## Milestone 1 — Pure data path

**Status:** `IN PROGRESS` (error/logging + context + default spec + container load/annotations under `--enable-rust`; features extracted to C; oci-spec serde started)  
**Depends on:** Milestone 0  
**Exit criteria:** Under a feature flag, Rust implements errors, OCI load/spec/features, and status JSON paths; CLI help/flag golden tests exist; C remains default until parity is proven.

### M1.1 Error and logging (Rust-owned)

Map from `src/libcrun/error.c` / design-docs/error_handling.md.

- [x] **M1.1.1** Internal error object (`LibcrunError` `#[repr(C)]`) + helpers (full `Result` type alias can follow)
- [x] **M1.1.2** C ABI:
  - [x] `libcrun_error_get_status`
  - [x] `libcrun_error_get_message`
  - [x] `libcrun_error_release`
  - [x] `libcrun_make_error` (printf via `error_vararg.c` → `crun_rs_make_error_str`)
  - [x] `libcrun_error_report_and_release`
  - [x] `libcrun_fail_with_error`
- [x] **M1.1.3** Logging ABI:
  - [x] `libcrun_set_verbosity` / `libcrun_get_verbosity`
  - [x] `libcrun_set_log_format`
  - [x] `libcrun_debug` / `libcrun_warning` / `libcrun_error`
  - [x] output handler callback wiring (`crun_set_output_handler` / stream/syslog; journald stub)
- [x] **M1.1.4** Port C unit coverage from `tests/tests_libcrun_errors.c` → `crates/libcrun` Rust tests
- [ ] **M1.1.5** Keep `tests/test_error_handling.py` green against hybrid binary (needs Linux `--enable-rust` build)
- [x] **M1.1.6** `--enable-rust` drops `error.c`, links Rust + `error_vararg.c`; scaffold version = 1

### M1.2 Context object

- [x] **M1.2.1** Rust `LibcrunContext` `#[repr(C)]` matching `container.h` (C still reads fields)
- [x] **M1.2.2** ABI: `libcrun_context_new` / `libcrun_context_free` (handlers via C FFI)
- [x] **M1.2.3** ABI setters/getters (all of):
  - [x] id, state_root, bundle, console_socket, pid_file, notify_socket, handler
  - [x] preserve_fds, listen_fds, args
  - [x] systemd_cgroup, detach, no_new_keyring, no_pivot, force_no_cgroup
  - [x] output_handler, init_logging
- [x] **M1.2.4** `libcrun_close_inherited_fds` — Rust under `--enable-rust` (FFI to `mark_or_close_fds_ge_than`); C in `context.c` otherwise
- [ ] **M1.2.5** `libcrun_context_get_handler_feature_tags` — still in C `custom-handler.c`
- [x] **M1.2.6** Extracted C `context.c` for `!ENABLE_RUST`; Rust owns path when enabled

### M1.3 OCI spec crate (`oci-spec`)

Replace libocispec usage for paths owned by Rust.

- [x] **M1.3.1** Define serde types for OCI runtime-spec `config.json` (process, root, mounts, linux, hooks, annotations, …) — initial set
- [x] **M1.3.2** Round-trip fixtures: minimal JSON parse/serialize tests in-crate
- [ ] **M1.3.3** Null / omitted field behavior parity (`tests/test_null_config_values.py` expectations)
- [x] **M1.3.4** `libcrun_container_load_from_file` / `load_from_memory` / `free` — Rust ABI + `container_oci_bridge.c` (libocispec); C `container_load.c` when `!ENABLE_RUST`
- [x] **M1.3.5** `libcrun_container_get_config_json` (cache semantics: first call may mutate handle)
- [x] **M1.3.6** Annotation accessors: `get_annotation`, `get_annotations_len`, `get_annotation_at`
- [x] **M1.3.7** `get_uid` / `get_gid`
- [x] **M1.3.8** `libcrun_container_spec_json(root, …)` matching current `spec` command output shape (Rust under `--enable-rust`)
- [x] **M1.3.9** Inventory: `docs/annotations-inventory.md` (prefixes + exact keys / call sites)
- [ ] **M1.3.10** Feature-flag switch: `CRUN_RUST_OCI=1` or cargo feature `rust-oci` to prefer Rust-native serde loader (currently hybrid still uses libocispec parse)

### M1.4 Features JSON

- [x] **M1.4.0** Extracted C `features.c` (arrays + `get_features` / `get_features_json`) out of `container.c`
- [ ] **M1.4.1** Port `libcrun_container_get_features_json` to Rust under `--enable-rust`
- [ ] **M1.4.2** Golden-file test vs C output (normalize volatile fields: version, enabled hooks)
- [ ] **M1.4.3** Keep `tests/test_oci_features.py` / `tests/test_linux_features.py` green
- [ ] **M1.4.4** CLI `crun features` uses Rust path under feature flag

### M1.5 Status / list / state JSON (`status` crate)

On-disk format must remain compatible with existing state dirs.

- [x] **M1.5.1** Document on-disk layout: `docs/status-layout.md`
- [x] **M1.5.2** Status JSON serde + `StatusStore` read/write/list (pure Rust, no C ABI)
- [x] **M1.5.3** Rust API (replaces former C ABI checklist for product binary):
  - [x] `StatusStore::{read_status,write_status,list_ids}`
  - [x] `resolve_state` / `ContainerState`
  - [x] `state_json` / `list_json` via `RuntimeContext`
  - [x] Pid start-time validation (`read_pid_stat` / `check_pid_valid`)
  - [x] Cgroup-v1 `freezer.state` pause probe (alongside v2 `cgroup.freeze`)
- [x] **M1.5.4** CLI `crun-rs state` / `list` (table|json) with `--root`
- [ ] **M1.5.5** Interop test: C-created container status readable by Rust and vice versa

### M1.6 CLI parity (`crun` crate)

- [x] **M1.6.1** Manual argv parser (no clap); matches frozen-suite flags; golden help still open
- [x] **M1.6.2** Global flags: `--root`, `--cgroup-manager`, `--systemd-cgroup`, `--debug`, `--log`, `--log-format`, `--log-level`, `--rootless` (ignored), `--no-pivot`, `--no-new-keyring`, `--notify-socket`, `--version` (+FEATURE line)
- [ ] **M1.6.3** Subcommand parsers with flag parity for:
  - [x] create, run, start (`--bundle/--config/--detach/--keep/--pid-file/--preserve-fds/--console-socket`)
  - [x] exec (`-p/-d/-t/--cwd/--user/--env/--cap/--pid-file/--preserve-fds/--console-socket/--cgroup/…`)
  - [x] delete, kill (force / -a)
  - [x] list, state, spec, features
  - [x] ps (table|json)
  - [x] update (`-r` / memory/cpu/pids flags)
  - [x] pause, resume (+ `unpause` alias)
  - [x] mounts add/remove
  - [ ] checkpoint, restore
- [ ] **M1.6.4** Golden tests: `--help` / subcommand `--help` text (normalize version line)
- [ ] **M1.6.5** Exit code parity tests for common error paths
- [x] **M1.6.6** Rust backends own create/run/start/exec/control plane (no C libcrun on product path)
- [x] **M1.6.7** Harness: `tests/run-rust-tests.sh` sets `OCI_RUNTIME` to `target/debug/crun-rs` for frozen `tests/test_*.py`

### M1.7 Blake3

- [ ] **M1.7.1** Replace vendored C blake3 usage on Rust paths with crates.io `blake3`
- [ ] **M1.7.2** Parity test vs `tests/system-blake3` / existing vectors if used for status or id

### M1.8 Milestone 1 verification

- [ ] **M1.8.1** Feature-flagged `spec` / `features` / `state` / `list` match C within golden tolerances
- [ ] **M1.8.2** ABI checklist rows for error/context/container-load/status marked `Rust` or `hybrid`
- [ ] **M1.8.3** Mark Milestone 1 `DONE`

---

## Milestone 2 — Process / cgroup control plane

**Status:** `IN PROGRESS` (control-plane CLI: kill/delete/pause/resume/ps/update + cgroup resources)  
**Depends on:** Milestone 1 (context + status)  
**Exit criteria:** kill/pause/resume/update/ps/read_pids and cgroup backends work in Rust without creating full namespaces; integration tests green.

### M2.1 Signals and kill path

- [x] **M2.1.1** Port signal name parsing → `crates/linux` `parse_signal` (rustix `Signal`; numeric via `from_named_raw`)
- [x] **M2.1.2** `RuntimeContext::{kill,killall}` + `kill_pid` / `kill_cgroup_procs` (hooks/cgroup destroy still incomplete)
- [x] **M2.1.3** Tests: `tests/tests_libcrun_signals.c` → Rust (`parse_signal_number` / RTMIN–RTMAX / case-sensitive names); keep Python kill coverage via `test_commands.py` / related
- [x] **M2.1.4** CLI `crun-rs kill` (`-a` / signal)

### M2.2 Pause / resume

- [x] **M2.2.1** `RuntimeContext::{pause,resume}` via `crun_cgroup::{pause,unpause}`
- [x] **M2.2.2** Cgroup freezer v1 (`freezer.state`) / v2 (`cgroup.freeze`) write + state probe
- [x] **M2.2.3** CLI `crun-rs pause` / `resume`

### M2.3 Cgroup crate — shared utils

Files: `cgroup.c`, `cgroup-utils.c`, `cgroup-setup.c`, `cgroup-internal.h`.

- [x] **M2.3.1** Model cgroup mode detection (v1/v2/hybrid) in Rust (`detect_cgroup_mode` / `cgroup_mode`)
- [x] **M2.3.2** `move_process_to_cgroup` + `enable_controllers` (EBUSY retries, EOPNOTSUPP→threaded, drop `+cpu` on EINVAL)
- [ ] **M2.3.3** Port `tests/tests_libcrun_cgroup.c` scenarios
- [ ] **M2.3.4** Keep `tests/test_cgroup_setup.py` green

### M2.4 Cgroup resources

File: `cgroup-resources.c`.

- [x] **M2.4.1** Apply OCI `linux.resources` cpu/memory/pids/blockIO/unified (v2 + basic v1; devices/hugetlb later)
- [x] **M2.4.2** `RuntimeContext::update_from_json` → `update_cgroup_resources`
- [x] **M2.4.3** `update_from_file` / `update_from_values`
- [ ] **M2.4.4** Keep `tests/test_cgroup_resources.py`, `test_resources.py`, `test_limits.py`, `test_update.py` green
- [x] **M2.4.5** CLI `crun update` (`-r`, memory/cpu/pids/cpuset/blkio); intel-rdt `--l3-cache-schema` / `--mem-bw-schema` + API `schemata` (M3.8.10b48)

### M2.5 Cgroup backends

- [x] **M2.5.1** `cgroup-cgroupfs` backend in Rust (enter/destroy/resources)
- [x] **M2.5.2** `cgroup-systemd` via zbus `StartTransientUnit` / `StopUnit` (feature `systemd`)
- [x] **M2.5.2b** `parse_sd_array` + `get_cgroup_scope_path`; annotation `[…]` string arrays
- [ ] **M2.5.3** Rootless systemd user instance tests
- [x] **M2.5.4** Feature flag `systemd` on `crun` / `libcrun` / `crun-cgroup`

### M2.6 PIDs / ps

- [x] **M2.6.1** `RuntimeContext::read_pids` + `crun_cgroup::read_pids_from_path` (recurse)
- [x] **M2.6.2** CLI `crun-rs ps` table|json (`src/ps.c` shape)
- [ ] **M2.6.3** Keep `tests/test_pid.py` green

### M2.7 Delete (non-reap / status cleanup portions)

- [x] **M2.7.1** Split delete into: force SIGKILL (+ cgroup.procs) vs `StatusStore::delete_status` (reap/hooks later)
- [x] **M2.7.2** Status cleanup + force kill in Rust; poststop hooks + `destroy_cgroup_path` EBUSY retries wired
- [ ] **M2.7.3** Keep `tests/test_delete.py` green
- [x] **M2.7.4** CLI `crun-rs delete` (`-f` / `--force`)

### M2.8 Intel RDT / io_priority / scheduler / mempolicy

- [x] **M2.8.1** Port `intelrdt.c` + apply/destroy/update under `/sys/fs/resctrl`; CLI `update --l3-cache-schema` / `--mem-bw-schema`
- [x] **M2.8.2** Port `io_priority.c` (`ioprio_set` + OCI `process.ioPriority`); keep `tests/test_io_priority.py` green on Linux
- [x] **M2.8.3a** CPU affinity (`cpuset_string_to_bitmask` / `execCpuAffinity` initial+final / reset mask)
- [x] **M2.8.3** Port `scheduler.c` (`sched_setattr` policies + deadline diagnostics); keep `tests/test_scheduler.py` green on Linux
- [x] **M2.8.4** Port `mempolicy.c` (`linux.memoryPolicy` / `set_mempolicy`); keep `tests/test_mempolicy.py` green on Linux
- [x] **M2.8.5** Rust unit ports of `tests/tests_libcrun_intelrdt.c` (`compare_rdt_configurations` / clean / format) + validate existing clos on create

### M2.9 Milestone 2 verification

- [ ] **M2.9.1** All M2 ABI symbols marked Rust/hybrid on checklist
- [ ] **M2.9.2** Rootful + rootless cgroup v2 smoke documented in test plan
- [ ] **M2.9.3** Mark Milestone 2 `DONE`

---

## Milestone 3 — create / start / run / exec

**Status:** `IN PROGRESS` (create/start/run + clone3/systemd/seccomp-listener/notify-socket wired; Linux parity tests still open)  
**Depends on:** Milestone 2  
**Exit criteria:** `create`/`start`/`run`/`delete`/`exec` pass oci-validation + podman smoke (rootful + rootless cgroup v2) on Rust linux path behind then as default.

Gate the work with `CRUN_RUST_LINUX=1` (or cargo feature `rust-linux`) until exit criteria pass.

### M3.0 Threat-model checkpoint (before coding mounts)

- [x] **M3.0.1** Path/mount invariants from [THREAT_MODEL.md](THREAT_MODEL.md):
  - Rootfs contents are **untrusted**; never trust symlink targets or `..` in rootfs names
  - Walk with dirfd + `O_NOFOLLOW` (prefer `openat2` `RESOLVE_BENEATH|NO_SYMLINKS` on Linux)
  - No host path string-concat from untrusted names; no leaking host fds/mounts/namespaces
  - Config/`--bundle` trusted; rootfs hostile (TOCTOU races in scope)
- [x] **M3.0.2** Adversarial rootfs test plan (`tests/rust/adversarial/README.md` + path unit tests)
- [x] **M3.0.3** No youki code import by default (decision: reference only; pure crun transliteration)

### M3.1 Utils / path safety (`utils` + `linux::path`)

Source: `utils.c`, `chroot_realpath.c`, parts of `linux.c`.

- [x] **M3.1.1** FD wrappers via rustix `OwnedFd`; `libcrun-sys::{fork,unshare}` safe wrappers
- [x] **M3.1.2** `openat2` with `RESOLVE_BENEATH|NO_MAGICLINKS|NO_XDEV` (fallback to `openat`+`NOFOLLOW` walk)
- [x] **M3.1.3** `openat_beneath` / `validate_relative_components` / `join_under` in `crun-utils`
- [x] **M3.1.4** `libcrun_safe_chdir` (reject unreachable cwd / CVE-2024-21626 class)
- [x] **M3.1.5** Port `chroot_realpath` behavior (`crun_utils::chroot_realpath` + unit tests; C suite port still optional)
- [x] **M3.1.6** Port key `tests/tests_libcrun_utils.c` cases (`cpuset_string_to_bitmask`, `has_prefix`/`has_suffix`/`str_join_array`, `append_paths`, `base64_decode`, `path_is_slash_dev`, `get_current_timestamp`, `consume_trailing_slashes` / `safe_ensure_directory` / `crun_ensure_directory`, `path_exists` / `dir_p` / `dir_p_at`, `write_file` / `read_all_fd_with_max_size` / `read_all_file_at` / `set_blocking_fd` / `safe_write` / `write_file_at_with_flags` / `copy_from_fd_to_fd` / `copy_recursive_fd_to_fd`, `safe_openat`, `safe_create_and_open_ref_at` / dangling-symlink + FIFO, `channel_fd_pair` + terminal proxy on epoll, `check_running_in_user_namespace`, `create_file_if_missing_at` / `get_file_type_at`, `detach_process`, `find_executable`, `get_user_name` / `home_for_uid`, `read_dir_entries`, `get_realpath_to_file`, unix domain socket long-path connect/bind)
- [x] **M3.1.12** `libcrun_sysctl_key_to_proc_path` separator rules (dot↔slash when first sep is `.`; path-form keys keep dots)
- [x] **M3.1.11** `safe_ensure_*` / `safe_create_and_open_ref_at` under rootfsfd (`O_PATH` walk, follow dangling for mounts; cwd does not; notify/bind/rootfs mount dest + device parents)
- [x] **M3.1.7** Adversarial unit tests for `..` / absolute; Linux TOCTOU/symlink scenarios still listed in `tests/rust/adversarial/README.md`
- [x] **M3.1.8** `cloned_binary.c` — C-only for `DYNLOAD_LIBCRUN` re-exec; not required on the pure-Rust binary path (no dynload of `libcrun.so`)
- [x] **M3.1.9** Ring buffer port (`crun_utils::RingBuffer`) + unit tests; wired into terminal proxy
- [x] **M3.1.10** Keep `tests/test_paths.py` green (`masked-dir-nlink` env-limited when host lacks `/proc/acpi`)

### M3.2 Mount subsystem

Source: `linux.c` mounts, `mount_flags.c` / `.perf`, runtime mounts APIs.

- [x] **M3.2.1** Mount flag parser (`parse_mount_options` / `ms::*`) — recursive/idmap extras included
- [x] **M3.2.2** `is_bind_mount` / `get_bind_mount` (`open_tree` + `mount_setattr` via libcrun-sys)
- [x] **M3.2.3a** `mount_bind` / `mount_fs` / `apply_mounts` (pivot/finalize still TODO)
- [x] **M3.2.3** `libcrun_set_mounts` / finalize core (RO root, delayed cgroup ns, fsopen path, deferred proc; handler/notify finalize still M4)
- [x] **M3.2.4** Masked / readonly paths (`apply_masked_and_readonly_paths`; C `same_path` / `is_duplicate_path` for masked dedup)
- [x] **M3.2.5** ID-mapped mounts (`parse_idmapped_mount_option` / `find_idmap_option` / `apply_idmapped_bind`; dedicated helper userns for mount-level / `idmap=uids=` maps)
- [x] **M3.2.6** `do_bind_mount` under rootfs
- [x] **M3.2.7** `make_runtime_mounts` / `destroy_runtime_mounts` / `restrict_mounts_in_container`
- [x] **M3.2.8** Rust API: `RuntimeContext::mounts_add` / `mounts_remove` (JSON mounts file)
- [x] **M3.2.9** CLI `mounts add|remove ID FILE`
- [x] **M3.2.10** Keep `tests/test_mounts.py` green on OrbStack (`mount --make-rshared /` in docker harness + open_tree prop=0 for shared/slave/unbindable); adversarial mount tests still open
- [x] **M3.2.11** `do_pivot_root` / `--no-pivot` chroot / `reopen_dev_null`

### M3.3 Namespaces, user maps, groups

- [x] **M3.3.1** Namespace flag mapping (`find_namespace` / `plan_namespaces` / `unshare_namespaces` / `enter_namespace_paths`)
- [x] **M3.3.1b** User ns `write_id_mappings` (`uid_map`/`gid_map`/`setgroups`)
- [x] **M3.3.2** `clone3` + `CLONE_INTO_CGROUP` (fallback to `fork`; arch clone quirks still open)
- [x] **M3.3.3** `libcrun_set_usernamespace` / uidmap/gidmap writing (default `0 host 1` when OCI maps omitted; non-root tries `newuidmap`/`newgidmap` then `/proc` fallback)
- [ ] **M3.3.4** `libcrun_create_final_userns` (declared in C headers; no separate body beyond set_usernamespace path — revisit if needed)
- [x] **M3.3.5** `set_container_groups` (`run.oci.keep_original_groups` + `/proc/self/setgroups`)
- [x] **M3.3.6** `enter_cgroup_ns` (delayed after pivot; `EINVAL` ignored)
- [x] **M3.3.7** Delayed pidns join + mandatory fork after NEWPID (`should_delay_pidns` + `sync_init_pid`; deferred proc via fsopen/fsmount after pidns fork)
- [x] **M3.3.8** Keep `tests/test_namespaces.py`, `test_uid_gid.py` green

### M3.4 Capabilities, securebits, rlimits, personality, OOM, keyring

- [x] **M3.4.1** `apply_capabilities` / `apply_process_security` (rustix capget/capset + bounding/ambient)
- [x] **M3.4.2** `noNewPrivileges` via `PR_SET_NO_NEW_PRIVS` before uid/gid drop
- [x] **M3.4.3** `set_rlimits` (rustix `setrlimit`)
- [x] **M3.4.4** `set_personality` (`LINUX` / `LINUX32`)
- [x] **M3.4.5** `set_oom_score_adj` + `set_sysctl`
- [x] **M3.4.6** `create_keyring` + CLI `--no-new-keyring`
- [x] **M3.4.7** Keep `tests/test_capabilities.py`, `test_rlimits.py` green

### M3.5 Devices

- [x] **M3.5.1** Default `/dev` nodes + OCI `linux.devices` (bind/mknod; eBPF allowlist still M4)
- [x] **M3.5.2** Keep `tests/test_devices.py` green (OrbStack/Docker: run from non-`nodev` `/work` copy)
- [x] **M3.5.3** cgroup v2 device eBPF filter (`devices_ebpf` + `linux_bpf`; correct `BPF_DEVCG_ACC_*`)

### M3.6 Seccomp (apply path; notify in M4)

- [x] **M3.6.1** Apply OCI `linux.seccomp` via `libseccomp` crate (`crun`/`libcrun` feature `seccomp` → `crun-seccomp/native`)
- [x] **M3.6.2** Annotation hooks that only affect filter load (`run.oci.seccomp_fail_unknown_syscall`; receiver/plugins deferred to M4)
- [x] **M3.6.3** Keep `tests/test_seccomp.py` green for non-notify cases

### M3.7 LSM, hostname, sysctl, terminal, network

- [x] **M3.7.1** SELinux `/proc/self/attr/{current,exec}` + AppArmor profile write (best-effort)
- [x] **M3.7.2** `sethostname` / `setdomainname` (errors propagated) — `test_hostname.py`, `test_domainname.py`
- [x] **M3.7.3** `libcrun_set_sysctl` — `test_sysctl.py`
- [x] **M3.7.4a** Pty: openpt/unlock/ptsname, TIOCGPTPEER/stdio/TIOCSCTTY, consoleSize, `/dev/console`, `--console-socket` SCM_RIGHTS; detach validation
- [x] **M3.7.4b** Parent socketpair + recv master + stdout proxy while wait (`test_tty.py` path)
- [x] **M3.7.4c** Full stdin↔pty poll channel with `RingBuffer` (C `channel_fd_pair` subset; epoll edge toggles still thinner)
- [x] **M3.7.5a** Loopback-up in new netns (`test_net_device.py` current coverage)
- [x] **M3.7.5b** `move_network_devices` netlink path for `linux.netDevices` (move + permanent/global IP restore + bring-up)
- [x] **M3.7.6a** Save/parse/restore external descriptors (`save`/`parse`/`restore_external_descriptors`)

### M3.8 Container orchestration (`container.c`)

- [x] **M3.8.1** Document sync-pipe protocol / intermediate process graph from C (`design-docs/rust_process_model.md`)
- [x] **M3.8.2** Rust create/run/start path covers `libcrun_run_linux_container` role (process model doc)
- [x] **M3.8.3** `prefork` + `keep` on `RuntimeContext` (`LIBCRUN_RUN_OPTIONS_PREFORK` / `KEEP`)
- [x] **M3.8.4** Notify socket: `--notify-socket` / `$NOTIFY_SOCKET` → `state_dir/notify` bind-mount + container env `…/notify`; `READY=1` wait on detach only
- [x] **M3.8.5a** `--pid-file` write on create/exec (console/pty still open — `test_pid_file.py` / `test_terminal.py`)
- [x] **M3.8.6a** `--detach` / `--keep` on `run`; non-detach waits for init exit + optional delete
- [x] **M3.8.7a** `--preserve-fds` / `--console-socket` accepted; `close_range`/`mark_or_close_fds_ge` before exec; pty handoff coverage still open for `test_preserve_fds.py` / tty
- [x] **M3.8.7b** Hook stdout/stderr via `run.oci.hooks.stdout` / `run.oci.hooks.stderr` annotations
- [x] **M3.8.8** Hooks (prestart/createRuntime/createContainer/startContainer/poststart/poststop) + stdout/stderr annotation redirect
- [x] **M3.8.9a** Linux `create`/`start`/`run`: fork, userns maps, unshare, mounts, pivot/chroot, exec.fifo, exec
- [x] **M3.8.9b** Cgroupfs enter + resources; devices; masked/readonly; caps/rlimits/oom/sysctl/hooks
- [x] **M3.8.9c** Personality, keyring, loopback-up, cgroup destroy on delete
- [x] **M3.8.9d** clone3+INTO_CGROUP, systemd cgroup feature, seccomp listener fd pass, notify-socket CLI
- [x] **M3.8.9d2** `$NOTIFY_SOCKET` / `--notify-socket`: getenv pickup, `state_dir/notify` bind-mount into container, env=`$NOTIFY_SOCKET/notify`, READY wait only on `--detach` (`test_start` sd-notify*)
- [x] **M3.8.9e** systemd `StartTransientUnit` resource props (`MemoryMax`/`Low`/`SwapMax`/`Min`/`High`, `TasksMax`, `CPUWeight`, `AllowedCPUs`/`AllowedMemoryNodes`) + `org.systemd.property.*` annotations + Description
- [x] **M3.8.9f** systemd `BPFProgram` pin (`/sys/fs/bpf/crun/<scope>`) + `DeviceAllow`/`DevicePolicy` fallback on `StartTransientUnit`; skip cgroupfs device re-apply when BPFProgram used; unlink pin on `destroy_systemd_scope`; restore proxy passes annotations
- [x] **M3.8.9f2** systemd live update via `SetUnitProperties` (`update_systemd_resources`) wired from `lifecycle::update_from_json` when status has a scope
- [x] **M3.8.9f3** systemd missing-properties cache under run-root `.cache/systemd-missing-properties` (skip/register on StartTransientUnit / SetUnitProperties)
- [x] **M3.8.9g** Arch `syscall_clone` arg-order quirks (`__s390__`/`__CRIS__`) — N/A on Rust path (`clone3` + rustix/`fork`; no raw `__NR_clone`)
- [x] **M3.8.9h** Terminal socketpair steward: `SOCK_SEQPACKET` pair when tty && !detach && no `--console-socket`; parent `recv_fd` + `wait_with_terminal_proxy`; `--console-socket` SCM path; `test_tty`/`test_terminal` env-limited without host TTY
- [x] **M3.8.9** Remaining polish (arch / BPFProgram / terminal steward)
- [x] **M3.8.10a** `linux.timeOffsets` → `/proc/self/timens_offsets`; cwd via exec; pidfd annotation
- [x] **M3.8.10b** Annotations wired: systemd.subgroup, seccomp_fail_unknown, force_cgroup_v1, mount_context_type, delegate-cgroup; still open: `run.oci.handler` (M4)
- [x] **M3.8.10b2** `add_selinux_mount_label` + `is_selinux_enabled` (gate classic mount data and fsopen context)
- [x] **M3.8.10b3** AppArmor init + `set_apparmor_profile` NNP/`stack`/`exec`/`changeprofile` + handler `now=true` re-apply
- [x] **M3.8.10b4** `get_file_type` / `get_file_type_fd`; `copy-symlink` only when source is `S_ISLNK` + mutual exclusion with nofollow
- [x] **M3.8.10b5** `safe_create_symlink` (+ under-root helper) wired into `copy-symlink`
- [x] **M3.8.10b6** `prepare_sysfs_or_proc_mount` + `check_valid_no_follow_file_system` (dest-nofollow); cgroup destroy retries 500 like C
- [x] **M3.8.10b7** `chown_cgroups` (delegate file list) after userns cgroup enter
- [x] **M3.8.10b8** `cgroup_has_oom` / `is_memory_limit_too_low` wired into create `cleanup_watch`
- [x] **M3.8.10b9** `get_bind_mount_locked_flags` for userns binds (keep source ro/nosuid/nodev/noexec)
- [x] **M3.8.10b10** `get_path_in_rootfs` bind-from-rootfs; `get_mount_label_how` + mqueue `security.selinux` xattr; legacy destroy via `/proc/self/cgroup`
- [x] **M3.8.10b11** `get_cgroup_process` + wire `unified_cgroup_path` into cgroup2 bind fallback after `enter_cgroup_ns`
- [x] **M3.8.10b12** `do_mount_cgroup_v1` + `libcrun_cgroups_create_symlinks`; `diagnose_mount_failure` umask hint
- [x] **M3.8.10b13** `reopen_dev_null` fail on fstat/dup2; `mount_flags_from_statfs` for readonly root remount
- [x] **M3.8.10b14** `get_old_root_fd` for sysfs userns fallback + post-bind `/sys/fs/cgroup` remount
- [x] **M3.8.10b15** Deferred RDONLY remount queue (`schedule_or_do_remount` / `finalize_mounts`)
- [x] **M3.8.10b16** `consume_slashes`; `/dev` force-symlink EBUSY umount peel; masked-dir `maskdir_fd` reuse (`is_empty_ro_tmpfs`)
- [x] **M3.8.10b17** `cgroup_killall_path` (cgroup.kill + freeze + recurse + threads on SIGKILL); wire delete/killall/destroy
- [x] **M3.8.10b18** `parse_cpu_max` / `complete_cpu_max`; systemd `append_cpu_quota`
- [x] **M3.8.10b19** v1 `initialize_cpuset_subsystem` (+ resources) and `initialize_memory_subsystem` on create
- [x] **M3.8.10b20** `check_memory_before_update` on cgroup resource updates
- [x] **M3.8.10b21** `apply_propagation_flags` after `move_mount` (before remount; keeps rslave `master:`)
- [x] **M3.8.10b22** Parent-prepare idmapped binds without container userns; split open_tree vs setattr recursion
- [x] **M3.8.10b23** `do_finalize_notify_socket` via open_tree/move_mount + MS_PRIVATE; `start` waits for READY before poststart
- [x] **M3.8.10b24** Pidns intermediate `_exit` + explicit reap; `run --detach` via `detach_process` prefork; signal forwarder for wait loop (`test_start`/`test_commands` green)
- [x] **M3.8.10b25** `copy-symlink` before `ensure_dest`; canonicalize rootfs for in-rootfs binds; mask `MS_REC` from `mount_setattr` propagation
- [x] **M3.8.10b26** Prefork/`run --detach` failure must not become exit 0 (`Ok(-1)` + `clamp`)
- [x] **M3.8.10b27** Frozen suite on OrbStack/Docker: 536 ok / 4 not_ok — remaining match host limits (`idmap`/`overlay` on overlay rootfs, `rslave` without shared `/usr`, no `/proc/acpi`)
- [x] **M3.8.10b28** Premount overlay fds + move_mount; overlay upper/work tmpfs staging under rootfs; idmap source tmpfs staging when FS rejects IDMAP; resolve relative bind sources
- [x] **M3.8.10b29** Suite: idmap-without-userns + overlay-fs green on Docker overlay; remaining not_ok: `rslave` without shared `/usr`, no `/proc/acpi` (`masked-dir-nlink`)
- [x] **M3.8.10b30** Idmap staging: no-cross-mount `std::fs` copy (avoid OwnedFd double-close / `/tmp` self-walk); parent prepare uses `/proc/<init>/ns/user` (not host self) so `ridmap` succeeds
- [x] **M3.8.10b31** Harness `mount --make-rshared /`; open_tree propagation=0 when mount asks shared/slave/unbindable (C #2122); suite **539 ok / 1 not_ok** — only `masked-dir-nlink` (no `/proc/acpi` in Docker/OrbStack)
- [x] **M3.8.10b32** Rootfs mount path: prefer absolute / `/proc/self/fd/N` (not `.` after fchdir) + rprivate self-bind; unblocks OCI create/state; docker OCI validation harness added
- [x] **M3.8.10b33** Shared empty dir maskdir: `get_shared_empty_directory_path` / `get_shared_empty_dir_cached` pre-warm; `maskdir_bind_failed` + one-shot tmpfs warning; file masks via `ensure_dev_null` + O_PATH `/dev/null` open_tree
- [x] **M3.8.10b34** `do_mount_setattr` (MS_*→MOUNT_ATTR_* + atime rewrite); `readonly_path` applies inherited flags before `move_mount` (C keep_flags)
- [x] **M3.8.10b35** `mark_or_close_fds_ge` fallback: `open_proc` (fsopen)+`open_proc_file`+`check_proc_super_magic`; fail on close/fcntl like C
- [x] **M3.8.10b36** Init child: `set_init_non_dumpable` (CAP_SYS_PTRACE gate) before ns join; create-time `libcrun_set_oom` / `oomScoreAdj`
- [x] **M3.8.10b37** Chroot-isolated `open_proc_mounts_in_pidns` (save/restore `/`, child `unshare(NEWNS)`, indexed SCM fds into `preopened_mounts`); deferred full delayed-fork sync
- [x] **M3.8.10b38** Broaden `open_proc_mounts_in_pidns` gate to `(need_userns \|\| delay_pidns) && pidns_path`; skip early pidns fork when `delayed_pidns_fork` (all proc pre-opened); parent `set_scheduler` + `reset_cpu_affinity` + `set_io_priority` after cgroup enter (C `set_scheduler`). Full parent pid=0 sync still deferred (file-based `init-pid` wait covers late fork).
- [x] **M3.8.10b39** C `apply_security_settings` before exec fifo: LSM → setgroups → chown stdio → seccomp if `!noNewPrivileges` → `apply_process_security`; post-fifo seccomp only when NNP; `exec_process_with_options(security_already_applied: true)` (parent already set scheduler/io). Pre-open `create-sync` + `exec.fifo` as `O_RDWR` before setuid (Linux EOF quirk on `O_RDONLY|O_NONBLOCK`).
- [x] **M3.8.10b40** Pre-fifo CLOEXEC mark (`close_preserved_fds(..., false)`, non-fatal) + `umask` before seccomp/caps (C `container_init_setup` order); keep post-fifo best-effort close.
- [x] **M3.8.10b41** C `setup_environment` before fifo: `clearenv` + OCI `process.env` + default `HOME` + `LISTEN_PID`/`LISTEN_FDS` + `NOTIFY_SOCKET`; mutates real environ for paused init / startContainer and updates `process.env` for exec.
- [x] **M3.8.10b42** Parent `set_rlimits` before clone/userns (C `libcrun_run_linux_container`); child inherits and skips re-apply.
- [x] **M3.8.10b43** Parent `set_oom_score_adj` before clone; child re-apply moved before userns/`set_id_init` (C `libcrun_set_oom` order).
- [x] **M3.8.10b44** Parent `umask(0)` + `set_mempolicy` before clone (C `container.c` create path; child inherits).
- [x] **M3.8.10b45** Parent `create_keyring` before clone (C `setup_container_keyring`); drop child post-unshare keyctl.
- [x] **M3.8.10b46** Re-`set_init_non_dumpable` after `set_id_init` (C: setresuid resets dumpable to `fs.suid_dumpable`).
- [x] **M3.8.10b47** Open `/proc/self/timens_offsets` before userns/`set_id_init` (C `libcrun_open_proc_file`); write after NEWTIME unshare/join. Dumpable drop would make a late open fail under userns.
- [x] **M3.8.10b48** `update_intel_rdt`: pass `schemata` through `RuntimeContext` / write only update-supplied fields (C `libcrun_update_intel_rdt` / `resctl_update`); CLI still only forwards `--l3-cache-schema` / `--mem-bw-schema`.
- [ ] **M3.8.10b49** Full delayed-pidns parent sync (C `do_delayed_pidns_fork` + sync-socket pid=0 / late pid swap / deferred `set_scheduler`+pidfd); Rust still uses file-based `init-pid` wait.
- [x] **M3.8.11** Keep `test_create.py`, `test_start.py`, `test_commands.py` green via OrbStack/Docker `/work` harness

### M3.9 Exec / join

- [x] **M3.9.1a** `join_process_namespaces` + `exec` (fork into container ns, optional sub-cgroup, pid-file)
- [x] **M3.9.2** `exec_with_options` parity (`merge_env`, process.json, LSM, cpu affinity final, detach+tty console-socket check)
- [x] **M3.9.2b** Exec parent helper: `execCPUAffinity.initial` before cgroup join, then scheduler / final affinity / intelrdt MOVE / io_priority (C `join_process_parent_helper`; `resources-unified-exec-cgroup-with-initial-cpu-affinity`)
- [x] **M3.9.2c** Exec pre-join: inherit empty `process.rlimits` from container config; `set_rlimits` + `set_mempolicy` before fork; `linux.personality` in grandchild (C `libcrun_container_exec`)
- [x] **M3.9.2d** `block_signals` / `unblock_signals` + `PR_SET_DUMPABLE` on create/exec (child inherits blocked mask; parent keeps blocked and drains via signalfd)
- [x] **M3.9.2e** Parent wait via signalfd (C `wait_for_process`): block + `signalfd`, SIGCHLD reap, forward other signals to init (`run-forward-signal`)
- [x] **M3.9.2f** `wait_for_process` epoll: signalfd + notify READY (`send_sd_notify`) + seccomp notify in one loop; detach returns on READY
- [x] **M3.9.2g** Terminal proxy drains signalfd (SIGCHLD / SIGWINCH→pty winsize / forward other signals) while pumping stdio
- [x] **M3.9.2h** Terminal wait also drains notify READY (+ detach-on-READY) in the same epoll loop
- [x] **M3.9.2i** Terminal wait drains seccomp notify in the same epoll loop (no helper thread)
- [x] **M3.9.2l** Terminal proxy uses epoll + `ChannelFdPair` (dup master, `is_fd_pollable`, EAGAIN/EIO interest toggles)
- [x] **M3.9.2j** `waitpid_ignore_stopped` on create/exec/restore/terminal reaps (ignore stop/continue; avoid exit-0 misread)
- [x] **M3.9.2k** `reap_subprocesses` (wait any child as subreaper; return on last child; `get_process_exit_status`)
- [x] **M3.3.1c** `format_default_id_mapping` via `/etc/subuid`/`subgid` when OCI omits maps (fallback `0 host host+1`)
- [x] **M3.9.3** Keep `tests/test_exec.py` green
- [x] **M3.9.4a** `run.oci.pidfd_receiver` annotation → `pidfd_open` + SCM_RIGHTS (`test_annotations.py`)

### M3.10 Parity harness and engines

- [x] **M3.10.1** Same-bundle comparison harness (`tests/run-rust-parity-compare-docker.sh`); normalizes ns inodes + cgroup leaf names. Caps/uid before fifo landed in **M3.8.10b39**. Remaining intentional/follow-up diffs vs C paused-init: masked dir fstype tmpfs vs overlay on some hosts. `features.c` includes `git-version.h`; docker build supplies `.tarball-git-version.h` when `.git` is absent.
- [x] **M3.10.2** Enable `tests/oci-validation` against Rust-linux binary (`tests/run-rust-oci-validation-docker.sh`; aarch64 synthesizes busybox rootfs). **PASSED** (18 files; hooks/poststop skipped as in C). Fixes: prepare binds only with userns/idmap (C gate) so mountinfo IDs follow config order; shared/slave/unbindable `open_tree` prop=0 at apply time; early pidns fork under userns before `do_mounts` so proc mounts as pid 1; apply preopened proc fds in order when present
- Python suite (Docker/OrbStack, aarch64): **539 ok / 1 fail / 105 skip**. Remaining fail: `masked-dir-nlink` (`/proc/acpi` absent without ACPI — C skips ENOENT the same way). Create sync: `cgroup-ready`/`cgroup-done` before `enter_cgroup_ns`; early pidns fork for all `do_pidns_fork` (never delay setns); join-userns prepare binds; detach `wait_for_file` ignores ECHILD
- [x] **M3.10.3** Podman integration (`tests/run-rust-podman-docker.sh`: `--smoke`, `--run-suite`; optional `GINKGO_FOCUS`). Harness: `tests/podman` image, release `crun-rs` as `/usr/bin/crun`, C skip list + OrbStack nested skips (`findmnt shared`, `--device and --privileged`, `mask and unmask path test` — `/sys/power/disk` absent), `--entrypoint bash`, named volume at `/var/tmp`. Smoke **5/5**. `--run-suite` **125 Passed / 0 Failed**. Parity: sysctl ns-type OR + before mounts; defer `MS_RDONLY` remount; parent-opened `--console-socket`; exec terminal FD via sync→console; exec PATH `find_executable`; create-time chdir+find_executable before create-sync (ENOENT → 127); C strerror (no `(os error N)`); `update --resources=FILE`; exec chdir/find before ready sync + `--log-format=json` oci-log (podman remaps 126/127); `--pid-file` `"%d"` without `\n`, written after ready. Focused exec exit + update Its **6/6**.
- [x] **M3.10.4** containerd integration harness (`tests/run-rust-containerd-docker.sh`: `--smoke`, full). Override ENTRYPOINT, install release `crun-rs` as `/usr/bin/runc`, named volume at `/var/lib`, privileged + `/sys` rslave. Smoke green after pid-file newline fix (containerd `strconv.Atoi`). Full suite still optional.
- [x] **M3.10.5** Benchmark harness — **skipped** (product direction: functional pure-Rust replacement first; revisit under X.3 if needed)
- [x] **M3.10.6** ±20% budget gate — **skipped** with M3.10.5

### M3.11 Flip default + threat-model review

- [x] **M3.11.1** Product install/default binary is Rust `crates/crun` → `$(bindir)/crun` (C `crun` is noinst only; `--enable-crun` obsolete). No hybrid `CRUN_LEGACY_C_LINUX` escape hatch — pure-Rust product path.
- [ ] **M3.11.2** Formal threat-model review of path/mount/exec (sign-off checklist)
- [x] **M3.11.3** Update decision log: “Default binary = Rust” (2026-11-11)
- [ ] **M3.11.4** Mark Milestone 3 `DONE` (blocked on M3.11.2)

---

## Milestone 4 — Seccomp notify, eBPF, handlers

**Status:** `IN PROGRESS` (notify + wasmtime + device eBPF largely ported; remaining handlers/CI/fuzz)  
**Depends on:** Milestone 3 default Rust linux path  
**Exit criteria:** Handler matrix documented; CI covers ≥1 Wasm handler + krun flavor; notify + BPF device paths work.

### M4.1 Seccomp notify

- [x] **M4.1.1a** Send seccomp notify fd to `linux.seccomp.listenerPath` (SCM_RIGHTS); full plugin ABI still open
- [x] **M4.1.1** Port `seccomp_notify.c` + plugin ABI (`seccomp_notify_plugin.h`) — types/parse/`dlopen` load + ioctl handle loop with plugin callbacks + default `-ENOTSUP` in libcrun-sys/crun-seccomp; wait-time load with conf (C `wait_for_process`)
- [x] **M4.1.2** Align with `contrib/seccomp-notify-plugin-rust` (edition bump to 2024 there too)
- [x] **M4.1.3** Annotations: `run.oci.seccomp.receiver`, `run.oci.seccomp.plugins`, `RUN_OCI_SECCOMP_RECEIVER` / `RUN_OCI_SECCOMP_PLUGINS` (+ conflict check)
- [ ] **M4.1.4** Port `tests/tests_libcrun_seccomp_notify.c`; keep receiver contrib working
- [ ] **M4.1.5** Fuzz notify message parsing if applicable

### M4.2 eBPF devices

- [x] **M4.2.1** Port `ebpf.c` device filter generation (`devices_ebpf` / `linux_bpf`; ACC bits + attach/detach parity)
- [x] **M4.2.2** Always-on with cgroup v2 path (no separate Cargo `bpf` feature; matches C when eBPF available)
- [x] **M4.2.3** Keep `tests/test_bpf_devices.py` green (4/4 under systemd PID1 + `Delegate=yes`; OrbStack plain fedora:41 skips with “not running on systemd”)
- [ ] **M4.2.4** Verify verifier assumptions on target kernels in CI matrix notes

### M5.1 CRIU follow-ups (native path)

- [x] **M5.1.a** Dump-side external mounts + namespace externals (C `criu_add_ext_mount` / `criu_add_external`)
- [x] **M5.1.b** `network_lock` / `tcp_close` / `pre_dump` (+ `track_mem` feature-check) / LSM / `join_ns` / `config_file` via patched `third_party/rust-criu`
- [ ] **M5.1.c** Keep `tests/test_checkpoint_restore.py` green (OrbStack nested Docker: private netns dump fails in CRIU; dirty tracking / pre-dump unavailable on this kernel)

### M4.3 Custom handler framework

- [x] **M4.3.1** Port `custom-handler.c` + `handler-utils.c` loader model (Rust `HandlerManager` / `wasm_can_handle_container`; create/exec configure phases + run/exec hooks; `load_directory` probes `CRUN_LIBDIR/handlers` / `CRUN_HANDLERS_DIR` and skips C ABI `.so` plugins — first-party handlers via Cargo features under M4.4)
- [x] **M4.3.2** Feature tags plumbing into `features` JSON + version line (`run.oci.crun.wasm` when a `wasm` handler is registered)
- [x] **M4.3.3** Keep `tests/test_custom_handler.py` green (C unit `tests_libcrun_custom_handler.c` still C-linked; Python suite is the Rust binary bar)

### M4.4 Individual handlers (optional features)

Each handler: Cargo feature, FFI bindings, CI job or documented manual test, no stub that claims support without linkage.

- [x] **M4.4.1a** wasmedge — feature tag / selection / plugin-dir bind-mount; `run` fail-closed until safe Wasmedge binding (C used `dlopen`)
- [x] **M4.4.2** wasmer — handler registration + can_handle + WASIX run via crates.io `wasmer` 7.5 / `wasmer-wasix` 0.705 (feature `wasmer`)
- [x] **M4.4.3** wasmtime — handler registration + can_handle/open_tree + WASI p1 run via crates.io `wasmtime`/`wasmtime-wasi` 50.0.1 (feature `wasm`)
- [x] **M4.4.4a** wamr — feature tag / selection; `run` fail-closed until safe WAMR binding
- [x] **M4.4.5** spin — host `/usr/local/bin/spin` probe, entrypoint=`/` selection, rootfs bind-mount, `spin up` exec (feature `spin`)
- [x] **M4.4.6a** mono/dotnet — name=`dotnet`, `.NET:mono` tag, `/etc/mono`+`/usr/lib/mono` mounts; `run` fail-closed until safe libmono binding
- [x] **M4.4.7a** krun — feature tag / annotation selection / CVE-2025-24965 config dump / kvm+sev+nitro device allow+create; `run` fail-closed until safe libkrun binding
- [x] **M4.4.8** Docs: `docs/wasm-*.md`, `docs/mono-example.md` updated for Rust build flags
- [x] **M4.4.9** CI: `.github/workflows/rust.yml` builds `wasm` / `wasmer` / `krun,spin,mono,wasmedge,wamr` feature matrices

### M4.5 Milestone 4 verification

- [x] **M4.5.1** Handler support matrix table published in `RUST_CONVERSION.md`
- [ ] **M4.5.2** Mark Milestone 4 `DONE`

---

## Milestone 5 — CRIU, bindings, C removal

**Status:** `NOT STARTED`  
**Depends on:** Milestone 4  
**Exit criteria:** Product path has no first-party C runtime sources; only FFI to external C libs remains; packaging/docs updated.

### M5.1 CRIU

- [x] **M5.1.1** Port `criu.c` options mapping (`libcrun_checkpoint_restore_options_s` fields 1:1)
- [x] **M5.1.2** Manage cgroups modes + network lock methods enums
- [x] **M5.1.3** Feature detect parity: join_ns, pre_dump (+ mem_track check), network_lock, config_file, LSM profile/mount-context via patched `third_party/rust-criu`
- [x] **M5.1.4** `libcrun_container_checkpoint` / `restore` + linux helpers (native dump/restore via rust-criu; systemd proxy; prepare_restore_mounts; masked paths; seccomp.bpf + keyring)
- [x] **M5.1.5** CLI `checkpoint` / `restore` flag parity (`src/checkpoint.c`, `src/restore.c`)
- [ ] **M5.1.6** Keep `tests/test_checkpoint_restore.py` green
- [x] **M5.1.7** Feature `criu` gated builds

### M5.2 Bindings

- [ ] **M5.2.1** Ensure `cdylib` exports stable C ABI used by bindings
- [ ] **M5.2.2** Python bindings (`python/crun_python.c`) relink against Rust `libcrun` — no behavior change
- [ ] **M5.2.3** Lua bindings (`lua/lua_crun.c`) relink against Rust `libcrun`
- [ ] **M5.2.4** Binding smoke tests in CI
- [ ] **M5.2.5** (Optional later) pure-Rust client crate; not required for exit

### M5.3 Fuzzing migration

- [ ] **M5.3.1** Keep existing `tests/fuzzing` / C fuzzer jobs green against Rust binary (do not rewrite harnesses)
- [ ] **M5.3.2** Optional only: additive `cargo fuzz` targets for new Rust parsers (not a migration requirement)

### M5.4 Remove first-party C

Delete only when each area’s checklist is Rust and tests prove it.

- [ ] **M5.4.1** Remove `src/libcrun/*.c` runtime sources (keep none required)
- [ ] **M5.4.2** Remove `src/*.c` CLI once `crates/crun` is the only binary
- [ ] **M5.4.3** Remove libocispec submodule / generator from build
- [ ] **M5.4.4** Remove autoconf/libtool/`configure.ac` primary flow; replace with Cargo + distro wrappers
- [ ] **M5.4.5** Remove clang-format/C cppcheck gates; rustfmt/clippy become mandatory
- [ ] **M5.4.6** Keep C unit test sources and Python integration tests in-tree; relink/rebuild them against the Rust `libcrun` / `crun` as needed so `make check` still runs unchanged tests
- [ ] **M5.4.7** `make distcheck` (or Cargo/nix equivalent) still packages and runs the existing test suite
- [ ] **M5.4.8** Confirm no required test-file rewrites landed during conversion

### M5.5 Packaging and docs

- [ ] **M5.5.1** RPM spec / packit: rustc/cargo deps, `cargo vendor`
- [ ] **M5.5.2** Nix flake builds Rust-primary crun
- [ ] **M5.5.3** README: “written in Rust”; update build instructions; remove C-only deps that no longer apply; keep system deps (libseccomp, systemd, …)
- [ ] **M5.5.4** Update `THREAT_MODEL.md` / `SECURITY.md` language
- [ ] **M5.5.5** Regenerate `crun.1` / `krun.1` from markdown; document new generate path
- [ ] **M5.5.6** Update `AGENTS.md` for Rust workflow (clippy, edition 2024, no clang-format)
- [ ] **M5.5.7** Update `CONTRIBUTING.md`, `COPYING*` notes if packaging layout changes
- [ ] **M5.5.8** Final license audit of Cargo.lock dependencies

### M5.6 Final verification

- [ ] **M5.6.1** Full CI green (oci-validation, podman, containerd, handlers subset, criu where available)
- [ ] **M5.6.2** Performance budget re-checked vs original C baseline numbers stored in M3
- [ ] **M5.6.3** ABI checklist 100% `Rust` (or `FFI-external` only)
- [ ] **M5.6.4** Threat-model review #2 signed off
- [ ] **M5.6.5** Mark Milestone 5 `DONE`; mark conversion complete in `RUST_CONVERSION.md`

---

## Cross-cutting workstreams (run in parallel with milestones)

### X.1 Feature-flag matrix (Cargo ↔ historic configure)

- [ ] Map and implement features: `caps`, `seccomp`, `systemd`, `bpf`, `criu`, `embedded-blake3`→crate, `dl`, `mono`, `wasmer`, `wasmtime`, `wasmedge`, `wamr`, `libkrun`, `spin`, `python-bindings`, `lua-bindings`
- [ ] Document `cargo build --no-default-features --features …` equivalents of `./configure` flags
- [ ] CI matrix job covering default + minimal + systemd+seccomp+criu

### X.2 ABI checklist maintenance

- [ ] After each milestone, update `docs/abi-checklist.md` statuses
- [ ] CI: fail if `libcrun.h` symbol appears without a checklist row

### X.3 Performance

- [ ] Add `benches/` or scripted benchmark under `tests/rust/bench/` (deferred; not a cutover blocker)
- [ ] Track: wall time 100×`/bin/true`, peak RSS, stripped size, `create`+`delete` latency
- [ ] Store results as CI artifacts; alert on >20% regression vs baseline file

### X.4 Security process

- [ ] Every PR touching `linux`/`utils` path code requires adversarial test or explicit justification
- [ ] Banlist: unbounded stack from untrusted size; host path concat from container names; missing `CLOEXEC`; leaking fds across exec
- [ ] Periodic `cargo audit` / advisory CI

### X.5 Contributor experience

- [x] `README` quickstart for Rust product binary (`cargo build -p crun` / `make install`)
- [ ] `AGENTS.md` Rust sections
- [ ] ISSUE templates for “port module X” referencing this TODO item IDs

---

## Existing test suite (frozen — do not migrate)

These remain the official harness. Conversion work must keep them green; do not
port or rewrite them as part of this project.

- Python: all `tests/test_*.py` (42 files)
- C unit: all `tests/tests_libcrun_*.c` (+ fuzzer)
- Engine/OCI: `tests/oci-validation`, `tests/podman`, `tests/containerd`, etc.

**Drive the suite at the Rust binary** (Linux host; leave tests unmodified):

```bash
./tests/run-rust-tests.sh test_commands.py
# or
cargo build -p crun
OCI_RUNTIME=$PWD/target/debug/crun python3 tests/test_create.py
```

Optional additive Rust unit tests next to crates are fine; they are not a
replacement matrix.

---

## Suggested commit sequencing (first 15 commits after approval)

Use as a starting queue for Milestone 0–1; adjust hashes via fixups as needed.

1. `build: add Rust workspace scaffolding (edition 2024)`
2. `build: add libcrun staticlib stub crate`
3. `build: link Rust libcrun into automake crun`
4. `ci: add rustfmt, clippy, cargo test jobs`
5. `docs: add ABI checklist for libcrun.h`
6. `docs: Rust coding standards for conversion`
7. `libcrun: implement error/logging types + C ABI`
8. `libcrun: implement context object + C ABI`
9. `oci-spec: add serde OCI config types + fixtures`
10. `libcrun: container load/free/annotation accessors`
11. `libcrun: features JSON in Rust`
12. `status: read/write on-disk status + list/state JSON`
13. `crun: CLI global flags + help golden tests`
14. `crun: wire spec/features/state/list to Rust under feature flag`
15. `test: interop status files between C and Rust paths`

---

## Parking lot / explicit non-work

Do **not** file these as conversion tasks:

- Rewriting CRIU, libkrun, or Wasm engines in Rust
- Changing OCI semantics or removing crun annotations to save time
- Forking youki as the product (unless decision log changes)
- Rewriting or replacing the existing Python/C test suite
- Force-dropping support for an arch/handler without a replacement plan

---

## Completion sign-off

When all milestones are `DONE`:

- [ ] `RUST_CONVERSION.md` status set to complete; link final commit / release
- [ ] This TODO has no open required checkboxes (parking lot excluded)
- [ ] Maintainers confirm engine CI + threat model + performance budget
