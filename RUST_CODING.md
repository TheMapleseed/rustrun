# Rust coding notes (conversion)

Companion to [RUST_CONVERSION.md](RUST_CONVERSION.md) and
[RUST_CONVERSION_TODO.md](RUST_CONVERSION_TODO.md).

## Edition and toolchain

- Edition **2024**; workspace `rust-version` (MSRV) is **1.99** (`Cargo.toml`,
  mirrored in `clippy.toml`).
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

## Readability

The code is read by people reviewing a Rust runtime, most of whom will never
open the historic C. Write for them.

- **Functions read top-down as named steps.** A function that needs scrolling
  to follow (roughly 100 lines and up) is split into helpers named for what
  they do, called in order from a short driver. Splits move code without
  changing behaviour, in their own commits.
- **Comments say why**, or what a reader cannot see from the code: an
  ordering constraint, a kernel quirk, a security reason. They do not say
  where the code came from. Inline breadcrumbs such as "(C)", "C parity" or
  "C `foo` →" are rewritten into the reason they stand for.
- **Parity references are kept once, where they help.** When a function must
  match a C counterpart for the frozen tests, its doc comment may end with
  `/// C counterpart: \`name\` (\`tests/libcrun/file.c\`).`
- **Messages the frozen tests match on stay byte-identical**, even where they
  read oddly; such strings are not reworded in a readability change.
- **Discarded results are deliberate.** `let _ =` only for best-effort work
  (cleanup on an error path, an optional probe), with a short reason when it is
  not obvious. Anything that changes the outcome is propagated or reported.
- **`unwrap`/`expect` only where failure is impossible**, using `expect` with
  the invariant as its message. Tests are exempt.
- **No `#[allow(...)]` to hide a lint.** Unused items are wired up or
  `cfg`-gated to where they are used; functionality is not deleted to silence a
  warning. Long parameter lists become a struct.
- **Names are words**: `config`, `state_dir`, `cgroup_path`, not `c`, `st`,
  `p`, except for short-lived loop variables and conventional `fd`, `pid`.
- **Imports go at the top of the module**, except `cfg`-specific ones.
