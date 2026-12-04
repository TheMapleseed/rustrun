# AGENTS.md

## Product

- The project / product name is **rustrun**. The shipped OCI runtime is the
  pure Rust binary in `crates/rustrun` (edition **2024**). Build with
  `cargo build -p rustrun` at the repository root. The Automake test rig
  lives in `testing/` (`make rust-rustrun` / `make install` run there); the
  `crun` name exists only as a test-only symlink that the frozen suite uses.
  There is **no product `src/` C tree** — historic runtime C lives only under
  `testing/tests/libcrun/` for the frozen suite.
- First-party business crates use `#![forbid(unsafe_code)]`. The only
  first-party `unsafe` edges are `crates/libcrun-sys` (syscalls) and
  `crates/libcrun-capi` (C ABI for Python/Lua / public `libcrun.h`).
  Do **not** FFI into historic crun C. See [RUST_CODING.md](RUST_CODING.md)
  and [RUST_CONVERSION.md](RUST_CONVERSION.md).
- **Full-stack (engine)** (images/net/UX in one binary):
  [docs/FULL_STACK_FUTURE.md](docs/FULL_STACK_FUTURE.md) + detailed
  checkboxes in [RUST_CONVERSION_TODO.md](RUST_CONVERSION_TODO.md) § M7+.
  **Order:** image pull/store/build → networking/`-p`/DNS → volumes/compose →
  daemonless Docker-script CLI. Do not regress OCI runtime compatibility or
  delete frozen tests while building it.
- Engine path is **default** (`--features engine`): single binary with
  Podman-shaped `pull`/`build`/`run`/`ps`/`logs`/`stop`/`rm`/`volume`/
  `compose` plus OCI `create`/`start`/`run -b`. Lean OCI-only:
  `--no-default-features`. Store: `$RUSTRUN_STORE` or `/var/lib/rustrun`
  / `$XDG_DATA_HOME/rustrun`. Smoke: `./testing/tests/run-rust-engine-smoke-docker.sh`.

## Code Style

- Rust: `cargo fmt`, `cargo clippy` (`-D warnings` in CI). Match
  surrounding indentation; do not add noise comments for the change itself.
- Remaining C under `testing/tests/libcrun/` (frozen unit tests / fuzzer only):
  preserve existing indentation and validate with `make clang-format`.

## Git Commit Rules

- Each logical change must be in its own separate commit.
- Fixes for existing commits in the current branch must use fixup commits:
  ```bash
  git commit --fixup=<original-commit-hash>
  ```

## Commit Authorship

- Keep the original author (do not change git config)
- Add agent signature at the end of commit messages.

## Adding New Files

- New Rust sources live under `crates/` (Cargo workspace). New Automake-
  packaged files still need an `EXTRA_DIST` / `Makefile.am` entry when the
  tarball must include them.
- After adding Automake-tracked files, verify with `make distcheck` when
  touching the C/Automake packaging path.

## Adding New Tests

- Prefer additive Rust unit/integration tests in the relevant crate.
- Frozen suite (do not rewrite as part of conversion):
  - Python: `testing/tests/test_*.py`, register in `all_tests`, add to
    `PYTHON_TESTS` in `testing/Makefile.am`
  - C unit: `testing/tests/tests_libcrun_*.c`, add to `UNIT_TESTS` with build rules
  - Test functions return `0` (pass), `-1` (fail), or `77` (skip)
- Drive the Python suite at the Rust binary
  (`./testing/tests/run-rust-tests-docker.sh` or `OCI_RUNTIME=…`).

## Bindings / C ABI

- Public C API header is `testing/tests/libcrun/libcrun.h` (frozen test/library tree),
  implemented by `crates/libcrun-capi` (`libcrun.a` / `libcrun.so`).
- Python/Lua Automake modules link `$(CRUN_RUST_LIBCRUN)` (`make rust-libcrun`).
- Symbol drift gate: `testing/tests/abi/check-libcrun-capi-symbols.sh`.
- Historic C runtime sources live under `testing/tests/libcrun/` for frozen C unit
  tests / fuzzer only — not the product binary. **Do not delete** that tree
  as “replaced C”; it is the parity / ABI bar. Product C under `src/` is
  already gone.

## Man pages

- `rustrun.1` and `krun.1` are generated from `testing/rustrun.1.md` and `testing/krun.1.md` and
  kept in git. After changing a `.md` file, run `make generate-man` (in `testing/`) and
  commit the regenerated man page in the same commit.

## Error handling

- C code error handling convention is described in
  [design-docs/error_handling.md](design-docs/error_handling.md).
- Rust paths use `crates/libcrun` / `crun-utils` error types; C ABI errors
  go through `libcrun-capi` `libcrun_error_t`.

## Pull Requests

Before helping to prepare a pull request, make sure the bug is real (shown
by a reproducer, not just found by reading code) and the change is minimal
and fixes the root cause. The user must test the change, understand it, and
submit it and answer review questions themselves; if that is not the case,
say so and stop.
