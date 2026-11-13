# Rust coding notes (conversion)

Companion to [RUST_CONVERSION.md](RUST_CONVERSION.md) and
[RUST_CONVERSION_TODO.md](RUST_CONVERSION_TODO.md).

## Edition and toolchain

- Edition **2024**; workspace `rust-version` (MSRV) is **1.97** (Wasmtime 50 / Wasmer 7).
- `panic = "abort"` in dev and release.

## Architecture (product binary)

- **`crates/rustrun`** is the OCI runtime binary. It depends on Rust library
  crates (`crun-oci-spec`, `crun-status`, `libcrun` as a *Rust* API, etc.).
- **Do not write new C** for the conversion. Do not add bridges or call into
  historic C under `tests/libcrun/` from Rust.
- Replace behavior in Rust; when an area is done, **delete** the corresponding
  C rather than wrapping it.

## No `unsafe` in business crates

- Every first-party crate under `crates/` uses `#![forbid(unsafe_code)]`
  **except**:
  - `libcrun-sys` — syscall / Linux facade (`#![deny(unsafe_code)]` +
    per-item `#[allow(unsafe_code)]` for thin wrappers).
  - `libcrun-capi` — **sole** `extern "C"` / `cdylib` edge for
    `libcrun.h` consumers (Python/Lua bindings). No product logic here.
- Do not add `unsafe` in `libcrun`, `crun`, `linux`, `cgroup`, etc. for
  “performance” or FFI into crun C.
- Structure the stack so OS work goes through **safe** APIs (`rustix`,
  `std::fs`, `libcrun-sys` facades). Dependencies may contain `unsafe`
  internally; we do not write it in business crates.
- Third-party native libs (libseccomp, systemd, CRIU, …): only via crates that
  expose a **safe** Rust API.

## Crate layout

Dependency DAG flows downward. No cycles.

`libcrun` (`crun_rs`) is an `rlib` with a normal Rust API for `crates/rustrun`.
`libcrun-capi` ships `cdylib`/`staticlib` named `libcrun` matching
`tests/libcrun/libcrun.h` for bindings (M5.2).

## Errors

- Structured `Result` types (`thiserror` when useful).
- Match CLI exit codes / messages where existing tests assert them.

## Tests

- Existing `tests/test_*.py` and `tests/tests_libcrun_*.c` stay **unchanged**
  and are the parity bar for the product binary (run against the Rust `crun`
  once it replaces the C binary).
- Additive `cargo test` is fine.

## Style

- `cargo fmt` / `cargo clippy` (`-D warnings`).
- Do not add comments that only narrate the diff.
