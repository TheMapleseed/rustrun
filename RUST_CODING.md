# Rust coding notes (conversion)

Companion to [RUST_CONVERSION.md](RUST_CONVERSION.md) and
[RUST_CONVERSION_TODO.md](RUST_CONVERSION_TODO.md).

## Edition and toolchain

- Edition **2024**; workspace `rust-version` (MSRV) is **1.97** (Wasmtime 50 / Wasmer 7).
- `panic = "abort"` in dev and release.

## Architecture (product binary)

- **`crates/crun`** is the OCI runtime binary. It depends on Rust library
  crates (`crun-oci-spec`, `crun-status`, `libcrun` as a *Rust* API, etc.).
- **Do not write new C** for the conversion. Do not add bridges or call into
  `src/libcrun` from Rust.
- Replace behavior in Rust; when an area is done, **delete** the corresponding
  C rather than wrapping it.

## No `unsafe` in our crates

- Every first-party crate under `crates/` uses `#![forbid(unsafe_code)]`.
- Do not add `unsafe` blocks, `unsafe fn`, `extern "C"`, or raw pointers for
  “performance” or FFI into crun C.
- Structure the stack so OS work goes through **safe** APIs (`rustix`,
  `std::fs`, etc.). Dependencies may contain `unsafe` internally; we do not
  write it.
- If a needed operation has no safe facade yet, add a small **safe wrapper
  crate** (or extend `libcrun-sys` with a safe API) — still no `unsafe` in
  call sites. Prefer upstream/`rustix` over hand-rolled syscalls.
- Third-party native libs (libseccomp, systemd, CRIU, …): only via crates that
  expose a **safe** Rust API. If none exists, treat that as a blocker to
  design a safe layer — do not sprinkle `unsafe` in business logic.

## Crate layout

Dependency DAG flows downward. No cycles.

`libcrun` is an `rlib` with a normal Rust API for `crun`. No `staticlib` /
C ABI twin for the product path.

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
