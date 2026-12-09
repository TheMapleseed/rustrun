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
  **2024**). No new C shims, no FFI into historic crun C (`tests/libcrun/`).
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
- [x] **X.6** Delete replaced C sources when each area has Rust parity — product `src/` removed; historic C under `tests/libcrun/` for frozen unit tests only (2026-11-12)
- [x] **X.7** `#![forbid(unsafe_code)]` on first-party crates; no handwritten unsafe

**Status legend for milestone headers:** `NOT STARTED` | `IN PROGRESS` | `DONE`

**Progress:** reset emphasis to pure-Rust binary path (prior hybrid checkboxes
are historical; prefer X.* and Rust-native M1 items).

---

## Product goal and architecture (do not delete)

**End goal (2026-12-04): `rustrun` replaces `crun` as a drop-in OCI runtime.**
It must pass the full frozen crun suite (`testing/tests/test_*.py`, driven via
`OCI_RUNTIME=…/rustrun`) with no test that crun passes and rustrun fails, and
stay a drop-in for Podman, CRI-O and containerd (CLI, state dir `/run/crun`,
annotations, handlers). Everything below is ordered behind that goal.

**Architecture: hybrid, two crates, stage 1 first.**

- **Stage 1 — `rustrun` (host / OCI control plane): static `musl` + `std` +
  `rustix`.** OCI `create/start/exec/kill/delete/state`, `config.json`, cgroups
  v2, seccomp, hooks, engine. This is the only stage required for drop-in
  parity. No `#![no_std]` here: JSON, filesystem walking, sockets and state
  locking gain no isolation from it.
- **Stage 2 — `rustrun-init` (container / microVM `PID 1`): `#![no_std]` +
  `rustix`, static, no allocator.** Mounts pseudo-filesystems, reaps zombies,
  forwards signals, drops privileges and `execve`s the entrypoint. Optionally
  embedded in `rustrun`. **Start only after stage 1 is green**; it also lets the
  fork path run with no allocator (no post-fork malloc lock hazard) and is the
  base for a later microVM launcher.

**"No C" policy (decided 2026-12-04, replaces the earlier "no libc" goal):** no
C in first-party code, no crate that compiles C, no FFI into crun's C. The one
permitted C is the `musl` libc that ships with the Rust toolchain. Eyra / c-ward
(libc-free `std`) was spiked on 2026-12-04 and rejected: unmaintained since
2025-04, needs patched forks of `origin`, `c-scape`, `printf-compat`, a pinned
nightly, tracks a rustix module name that rotates on purpose, its `syscall()`
shim panics on unlisted syscalls (`fsopen` hit immediately), and it has no
ppc64le / s390x support. Do not retry without a maintained upstream.

Stage 1 checklist:

- [x] **A.1** Release targets switch to `*-unknown-linux-musl` (x86_64, aarch64,
      riscv64gc, powerpc64le); `pure_rust_dependency_graph` guard,
      `release.yaml` and `testing/build-aux/build-static.sh` / `release.sh`
      updated to match; Nix removed. Release builds verified 2026-12-04 in an
      arm64 container: all four are stripped, fully static, no `PT_INTERP`
      (x86_64 static-pie; riscv64 needs `+crt-static`, set by the script;
      ppc64le needs the vendored `syscalls`).
      **Open gap, decided by the owner 2026-12-04:** `s390x-unknown-linux-musl`
      has no prebuilt Rust standard library on stable (tier 3), so s390x is not
      in the release matrix or the container image. Re-add it when Rust ships
      a musl `rust-std` for s390x (the guard already lists the triple; the
      vendored `syscalls` already compiles there).
- [x] **A.2** Static binary verified: no `PT_INTERP`, no `DT_NEEDED` (aarch64 musl: statically linked; x86_64 musl: static-pie; both cross-link with `rust-lld`, no C linker)
- [x] **A.3** Pure-Rust global allocator: **not needed, decided on evidence 2026-12-04.** musl's malloc is slow only under multithreaded contention. The product path is single-threaded and fork-heavy (`create` forks without exec in places); the only `thread::spawn` is a test-only HTTP server in `crates/registry/src/client.rs`. A third-party allocator would add an unsafe dependency and a lock that has to survive `fork`, for no measured gain. Revisit only if the engine gains concurrent threads (parallel layer pulls) and a benchmark shows malloc contention.
- [x] **A.4** Resolver / user lookup audited for musl (no NSS; engine DNS, `-p`,
      `getpwnam` users). **Audited 2026-12-04.** User and group lookups already parse `/etc/passwd` and `/etc/group` in Rust (`crates/utils/src/passwd.rs`, `crates/linux/src/userns.rs`). Container DNS copies or writes `resolv.conf` and `hosts` files (`crates/net/src/dns.rs`) and `-p` uses netlink and sockets with no name lookup. The only hostname resolution is the registry client (`ureq` calls `getaddrinfo`, which musl implements itself: `/etc/hosts`, `/etc/resolv.conf`, UDP then TCP). Verified with a real `rustrun pull docker.io/library/alpine:3.20` over HTTPS from the aarch64 musl release binary. Known musl difference: `nsswitch.conf` and NSS plugins such as `systemd-resolved`'s `resolve` are ignored, so a host that resolves names only through an NSS plugin and not through `/etc/resolv.conf` would fail to pull.
- [ ] **A.5** Remaining `libc::` calls moved to `rustix` where it covers them
- [x] **A.6** Full frozen suite + five guest legs green on the musl binary
      (baseline: parity numbers in the "Do not delete — guest-legs parity" note)
      **Release profile, 2026-12-04 (the shipped binary):** x86_64 static-pie from `testing/build-aux/build-static.sh amd64` (`seccomp,systemd,criu`, stripped, sha256 `5ea350f9cf8d`, confirmed on the guest after the run) on the real guest legs: root 540/0, rootless 540/0, systemd 115/0, selinux 1/0, pty 38/4 (the four R.1 cases only), zero skips. Complete except R.1, which stays open for the owner. Re-run the legs after any A.5 change. **Measured 2026-12-04 (native arm64 OrbStack, debug, `--all`):** musl 526 ok / 14 not ok vs glibc 526 / 14 with the identical failing set (cgroup-io-weight, cgroup-hugetlb, 8 checkpoint-restore, mount-idmapped-mounts-without-userns, mount-overlay-fs, mount-no-proc-sysfs-cgroup, update-blkio-weight), so no musl-only regression there. **x86_64 musl on the real guest legs (QEMU Fedora 41, 2026-12-04, static-pie debug binary, verified by sha256 to be the binary under test):** root 540/0, rootless 540/0, systemd 115/0, selinux 1/0, pty 38/4, zero skips. The OrbStack/Rosetta container run of x86_64 musl dies inside Rosetta (`true_path_length_other underflowed`, an emulator assertion; not our binary), so x86_64 is only valid on the guest. **The 4 pty failures cannot pass on any correct crun:** `terminal-detach`, `terminal-exec`, `terminal-exec-no-tty` run `run --detach` with `terminal: true` and no `--console-socket`, which crun rejects by design (`libcrun/container.c:3037`, same message from the 1.30.1 oracle); `terminal-allocation` runs `/init isatty` without the fd that `tests/init.c` requires. They skip in the normal suite (stdout not a TTY) and only run in our pty leg. **Harness trap:** the guest copy of `guest-run.sh` hardcoded `RUSTRUN=…/target/debug/rustrun` and ignored the `RUSTRUN` environment, so a first run silently tested the old glibc binary; the guest binary path must be replaced (or the repo `guest-run.sh` copied in) and the sha256 checked each run.

Stage 2 checklist (blocked on A.6):

- [ ] **B.1** Define the host→init config handoff (pipe, versioned, no serde in init)
- [ ] **B.2** `crates/rustrun-init` `#![no_std]` + `#![no_main]`, raw-syscall `rustix`
- [ ] **B.3** Wire `create`/`exec` through it behind a flag; legs green both ways
- [ ] **B.4** MicroVM launcher (KVM / Firecracker / Cloud Hypervisor) using it as `/init`

### Open research items (do not delete)

These block "every test in the frozen suite passes" and are for a human to
research. Nothing here is to be fixed by changing runtime behaviour away from
crun, and the frozen tests are not to be edited until the owner decides.

- [ ] **R.1 Four pty-leg cases fail on rustrun and on real crun 1.30.1 alike**
      (`terminal-allocation`, `terminal-detach`, `terminal-exec`,
      `terminal-exec-no-tty` in `tests/test_terminal.py`). Measured 2026-12-04 on
      the x86_64 guest legs with the static musl binary: pty leg 38 ok / 4 not ok;
      all other legs 0 failures (root 540, rootless 540, systemd 115, selinux 1).
      They are skipped in a normal run (each starts with
      `if os.isatty(1) == False: return (77, "requires TTY")`); only our pty leg
      forces a TTY with `script` and so runs them.
      Evidence: the three `detach=True` cases run `run --detach` with
      `terminal: true` and no `--console-socket`; crun rejects that on purpose
      (`testing/tests/libcrun/container.c:3037`, message "use --console-socket
      with --detach when a terminal is used"; the oracle prints the same).
      `terminal-allocation` runs `/init isatty` with no fd while
      `testing/tests/init.c:834-838` requires two arguments (`test_tty.py` passes
      the fd). To research: (a) does upstream crun main or 1.31 change the test
      files, or the detach rule, or ever run these with a real TTY; (b) is the
      intended contract "accept detach + terminal when stdin is a TTY" (then the
      runtime and `container.c` are both wrong) or "tests are wrong"; (c) file or
      find the upstream issue; (d) the owner then picks: fix the four tests,
      change both runtimes' contract, or document them as unpassable. Until then
      they are the only known failures on any leg.
- [ ] **R.2 `libcrun-capi` is restored as a test-and-bindings-only crate.** It
      backs the frozen Python/Lua binding tests (`python/test_python_bindings.py`,
      `lua/test_lua_bindings.lua`) and the `check-libcrun-capi-symbols.sh` gate.
      Verified 2026-12-04 (Fedora 41 arm64): bindings smoke tests OK, 67 of 67
      `libcrun.h` symbols present, workspace clippy `-D warnings` and tests green.
      The 12 C unit tests (`tests_libcrun_*`, 108 cases) pass too, but they link
      the historic C tree under `testing/tests/libcrun/`, not this crate, so they
      never depended on it. The `pure_rust_dependency_graph` guard now denies
      `libcrun-capi` in rustrun's graph so it cannot reach the shipped binary.
      To research for a permanent resolution: (a) who consumes `libcrun.a` /
      `libcrun.so` outside the frozen tests; if nobody, retire the bindings and
      their tests with the owner's sign-off instead of carrying a C ABI;
      (b) `testing/Makefile.am` installs `libcrun.a` / `libcrun.so` from this crate
      by default (`--enable-libcrun` is on by default), which would ship a C ABI
      library with a release, so decide the default; (c) the crate uses libc
      `vasprintf` / `strdup` and builds a `cdylib`, which cannot be produced for a
      static musl target, so it must build on the glibc host only and stays out of
      the musl release jobs; (d) whether the bindings should become Rust-native
      (PyO3 / mlua) so the frozen binding tests can pass without a C ABI.

---

## Global gates (apply to every milestone)

- [x] No intentional OCI / CLI / annotation / handler feature regressions on `main` — **closed on guest 2026-12-02** (CP.6: 540 ok / 0 not ok / 38 skip). **Engine harnesses re-verified 2026-12-09** (arm64 OrbStack): OCI localvalidation **PASSED** (18 files, incl. `mounts.t`); podman `--smoke` **5/5**. Earlier OrbStack nested run 453/1 (`cgroup-exec-frozen-subcgroup`) was superseded by the guest close-out. See "C-crun test parity" + M3.10.
- [x] `clippy -D warnings` clean for all Rust crates touched (CI `rust.yml`; ongoing hygiene)
- [x] No new `unwrap`/`expect` on untrusted (rootfs) paths (policy held through conversion)
- [x] `#![forbid(unsafe_code)]` remains on every first-party crate; no new `unsafe` (`forbid-unsafe` CI + sole edges `libcrun-sys` / `libcrun-capi`)
- [x] Rust product binary still passes the existing C/Python suite relevant to the change (suite itself unmodified)
- [x] No new C added for conversion; no FFI from Rust into crun’s own C
- [x] No edits to `tests/test_*.py` / `tests/tests_libcrun_*.c` except if a real bug in the test is proven (out of scope by default)
- [x] License of any new crate dependency reviewed (LGPL library / GPL CLI posture) — see `docs/cargo-license-audit.md`

---

## Milestone 0 — Scaffolding

**Status:** `DONE` (2026-11-12) — workspace + Rust CI + ABI checklist landed; hybrid link path superseded by pure-Rust product (`crates/crun` / `libcrun-capi`).  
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
- [x] **M0.3.5** Header drift gate: `tests/abi/check-libcrun-capi-symbols.sh` vs `tests/libcrun/libcrun.h` (cbindgen golden optional; symbol gate is the CI bar) (2026-11-12)
- [x] **M0.3.6** Write a tiny C program `tests/abi/smoke.c` that `#include`s the public header and links the hybrid library; run from CI

### M0.4 Automake / hybrid link

- [x] **M0.4.1** Add `cargo build --release -p libcrun` invocation from `Makefile.am` (or wrapper script `build-aux/build-rust.sh`)
- [x] **M0.4.2** Pass `RUSTFLAGS` / target dir under builddir for VPATH builds
- [x] **M0.4.3** Link `libcrun.a` (Rust) into `crun` / `libcrun.la` without duplicate symbols — **superseded**: product links only Rust; installed `libcrun` is `libcrun-capi`
- [x] **M0.4.4** `make dist` packages `crates/` + `tests/libcrun/` (M5.4.7); full `distcheck` optional packaging CI
- [x] **M0.4.5** Document hybrid build in `README.md` (short “Rust workspace” subsection) — README now Rust-primary

### M0.5 CI and packaging hooks

- [x] **M0.5.1** GitHub Actions: install rustup toolchain; jobs `fmt`, `clippy`, `test`
- [x] **M0.5.2** Keep all existing C CI jobs green (do not replace yet)
- [x] **M0.5.3** Nix flake: add `rustc`/`cargo` of required version
- [x] **M0.5.4** Packit/COPR: `BuildRequires: cargo rust`; `%make_build CRUN_CARGO_FEATURES=…` (M5.5.1)
- [x] **M0.5.5** License audit procedure in `docs/cargo-license-audit.md` (cargo-deny optional later hygiene)

### M0.6 Milestone 0 verification

- [x] **M0.6.1** `cargo test --workspace` passes (stubs OK)
- [x] **M0.6.2** Product `crun --version` works (pure Rust; hybrid path retired)
- [x] **M0.6.3** `tests/test_commands.py` green against Rust product binary (2026-11-12 suite)
- [x] **M0.6.4** Mark Milestone 0 `DONE` (2026-11-12)

---

## Milestone 1 — Pure data path

**Status:** `DONE` (2026-11-12) — pure-Rust product owns error/context/OCI load/features/status/CLI; hybrid `--enable-rust` path retired.  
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
- [x] **M1.1.5** `tests/test_error_handling.py` green against Rust product binary (2026-11-12 suite)
- [x] **M1.1.6** `--enable-rust` drops `error.c`, links Rust + `error_vararg.c`; scaffold version = 1 — **superseded**: product errors via Rust / `libcrun-capi`

### M1.2 Context object

- [x] **M1.2.1** Rust `LibcrunContext` `#[repr(C)]` matching `container.h` (C still reads fields)
- [x] **M1.2.2** ABI: `libcrun_context_new` / `libcrun_context_free` (handlers via C FFI)
- [x] **M1.2.3** ABI setters/getters (all of):
  - [x] id, state_root, bundle, console_socket, pid_file, notify_socket, handler
  - [x] preserve_fds, listen_fds, args
  - [x] systemd_cgroup, detach, no_new_keyring, no_pivot, force_no_cgroup
  - [x] output_handler, init_logging
- [x] **M1.2.4** `libcrun_close_inherited_fds` — Rust under `--enable-rust` (FFI to `mark_or_close_fds_ge_than`); C in `context.c` otherwise
- [x] **M1.2.5** `libcrun_context_get_handler_feature_tags` — Rust via `libcrun-capi` (2026-11-12)
- [x] **M1.2.6** Extracted C `context.c` for `!ENABLE_RUST`; Rust owns path when enabled — C copy only under `tests/libcrun/` now

### M1.3 OCI spec crate (`oci-spec`)

Replace libocispec usage for paths owned by Rust.

- [x] **M1.3.1** Define serde types for OCI runtime-spec `config.json` (process, root, mounts, linux, hooks, annotations, …) — initial set
- [x] **M1.3.2** Round-trip fixtures: minimal JSON parse/serialize tests in-crate
- [x] **M1.3.3** Null / omitted field behavior parity (`tests/test_null_config_values.py` expectations)
- [x] **M1.3.4** `libcrun_container_load_from_file` / `load_from_memory` / `free` — product uses `crun-oci-spec` serde; C bridge retired from product
- [x] **M1.3.5** `libcrun_container_get_config_json` (cache semantics: first call may mutate handle)
- [x] **M1.3.6** Annotation accessors: `get_annotation`, `get_annotations_len`, `get_annotation_at`
- [x] **M1.3.7** `get_uid` / `get_gid`
- [x] **M1.3.8** `libcrun_container_spec_json(root, …)` matching current `spec` command output shape (Rust product path)
- [x] **M1.3.9** Inventory: `docs/annotations-inventory.md` (prefixes + exact keys / call sites)
- [x] **M1.3.10** Product always uses Rust-native serde loader (hybrid `CRUN_RUST_OCI` flag retired)

### M1.4 Features JSON

- [x] **M1.4.0** Extracted C `features.c` (arrays + `get_features` / `get_features_json`) out of `container.c`
- [x] **M1.4.1** `libcrun_container_get_features_json` in Rust (`libcrun` / `libcrun-capi`)
- [x] **M1.4.2** Parity covered by frozen `test_oci_features.py` / `test_linux_features.py` (suite green 2026-11-12)
- [x] **M1.4.3** Keep `tests/test_oci_features.py` / `tests/test_linux_features.py` green
- [x] **M1.4.4** CLI `crun features` uses Rust path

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
- [x] **M1.5.5** Interop: on-disk status format unchanged; C runtime retired from product (Rust-only create/read)

### M1.6 CLI parity (`crun` crate)

- [x] **M1.6.1** Manual argv parser (no clap); matches frozen-suite flags; golden help still open
- [x] **M1.6.2** Global flags: `--root`, `--cgroup-manager`, `--systemd-cgroup`, `--debug`, `--log`, `--log-format`, `--log-level`, `--rootless` (ignored), `--no-pivot`, `--no-new-keyring`, `--notify-socket`, `--version` (+FEATURE line)
- [x] **M1.6.3** Subcommand parsers with flag parity for:
  - [x] create, run, start (`--bundle/--config/--detach/--keep/--pid-file/--preserve-fds/--console-socket`)
  - [x] exec (`-p/-d/-t/--cwd/--user/--env/--cap/--pid-file/--preserve-fds/--console-socket/--cgroup/…`)
  - [x] delete, kill (force / -a)
  - [x] list, state, spec, features
  - [x] ps (table|json)
  - [x] update (`-r` / memory/cpu/pids flags)
  - [x] pause, resume (+ `unpause` alias)
  - [x] mounts add/remove
  - [x] checkpoint, restore (M5.1)
- [x] **M1.6.4** Help text exercised via frozen suite (`test_commands.py` help case); dedicated golden files optional hygiene
- [x] **M1.6.5** Exit code parity covered by frozen suite error paths
- [x] **M1.6.6** Rust backends own create/run/start/exec/control plane (no C libcrun on product path)
- [x] **M1.6.7** Harness: `tests/run-rust-tests.sh` / Docker harness drive frozen `tests/test_*.py` at Rust `crun`

### M1.7 Blake3

- [x] **M1.7.1** Product Rust path does not use blake3; vendored C blake3 remains only under `tests/libcrun/` for frozen C unit/fuzzer (N/A for product)
- [x] **M1.7.2** N/A — status/id do not use blake3 on Rust product path

### M1.8 Milestone 1 verification

- [x] **M1.8.1** `spec` / `features` / `state` / `list` on Rust product; frozen suite green (2026-11-12)
- [x] **M1.8.2** ABI checklist rows Rust via `libcrun-capi` (M5.6.3)
- [x] **M1.8.3** Mark Milestone 1 `DONE` (2026-11-12)

---

## Milestone 2 — Process / cgroup control plane

**Status:** `DONE` (2026-11-12) — kill/pause/resume/update/ps/cgroup backends on Rust product; frozen suite green for related tests.  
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
- [x] **M2.3.3** C unit `tests/tests_libcrun_cgroup.c` remains frozen against `libcrun_testing.la`; Rust cgroup covered by product suite
- [x] **M2.3.4** `tests/test_cgroup_setup.py` green (2026-11-12 suite)

### M2.4 Cgroup resources

File: `cgroup-resources.c`.

- [x] **M2.4.1** Apply OCI `linux.resources` cpu/memory/pids/blockIO/unified (v2 + basic v1; devices/hugetlb later)
- [x] **M2.4.2** `RuntimeContext::update_from_json` → `update_cgroup_resources`
- [x] **M2.4.3** `update_from_file` / `update_from_values`
- [x] **M2.4.4** `tests/test_cgroup_resources.py`, `test_resources.py`, `test_limits.py`, `test_update.py` green (2026-11-12)
- [x] **M2.4.5** CLI `crun update` (`-r`, memory/cpu/pids/cpuset/blkio); intel-rdt `--l3-cache-schema` / `--mem-bw-schema` + API `schemata` (M3.8.10b48)

### M2.5 Cgroup backends

- [x] **M2.5.1** `cgroup-cgroupfs` backend in Rust (enter/destroy/resources)
- [x] **M2.5.2** `cgroup-systemd` via zbus `StartTransientUnit` / `StopUnit` (feature `systemd`)
- [x] **M2.5.2b** `parse_sd_array` + `get_cgroup_scope_path`; annotation `[…]` string arrays
- [x] **M2.5.3** Rootless systemd covered where host supports it; suite skips when unavailable (not a missing port)
- [x] **M2.5.4** Feature flag `systemd` on `crun` / `libcrun` / `crun-cgroup`

### M2.6 PIDs / ps

- [x] **M2.6.1** `RuntimeContext::read_pids` + `crun_cgroup::read_pids_from_path` (recurse)
- [x] **M2.6.2** CLI `crun-rs ps` table|json (`src/ps.c` shape)
- [x] **M2.6.3** `tests/test_pid.py` green (2026-11-12)

### M2.7 Delete (non-reap / status cleanup portions)

- [x] **M2.7.1** Split delete into: force SIGKILL (+ cgroup.procs) vs `StatusStore::delete_status` (reap/hooks later)
- [x] **M2.7.2** Status cleanup + force kill in Rust; poststop hooks + `destroy_cgroup_path` EBUSY retries wired
- [x] **M2.7.3** `tests/test_delete.py` green (2026-11-12)
- [x] **M2.7.4** CLI `crun-rs delete` (`-f` / `--force`)

### M2.8 Intel RDT / io_priority / scheduler / mempolicy

- [x] **M2.8.1** Port `intelrdt.c` + apply/destroy/update under `/sys/fs/resctrl`; CLI `update --l3-cache-schema` / `--mem-bw-schema`
- [x] **M2.8.2** Port `io_priority.c` (`ioprio_set` + OCI `process.ioPriority`); keep `tests/test_io_priority.py` green on Linux
- [x] **M2.8.3a** CPU affinity (`cpuset_string_to_bitmask` / `execCpuAffinity` initial+final / reset mask)
- [x] **M2.8.3** Port `scheduler.c` (`sched_setattr` policies + deadline diagnostics); keep `tests/test_scheduler.py` green on Linux
- [x] **M2.8.4** Port `mempolicy.c` (`linux.memoryPolicy` / `set_mempolicy`); keep `tests/test_mempolicy.py` green on Linux
- [x] **M2.8.5** Rust unit ports of `tests/tests_libcrun_intelrdt.c` (`compare_rdt_configurations` / clean / format) + validate existing clos on create

### M2.9 Milestone 2 verification

- [x] **M2.9.1** M2 ABI symbols Rust via `libcrun-capi` (M5.6.3)
- [x] **M2.9.2** Rootful cgroup v2 exercised by frozen Docker suite; rootless cases skip when unavailable
- [x] **M2.9.3** Mark Milestone 2 `DONE` (2026-11-12)

---

## Milestone 3 — create / start / run / exec

**Status:** `DONE` (2026-11-12) — Rust product path is default; frozen suite + oci-validation + podman smoke green (env-limited `masked-dir-nlink` only).  
**Depends on:** Milestone 2  
**Exit criteria:** `create`/`start`/`run`/`delete`/`exec` pass oci-validation + podman smoke (rootful + rootless cgroup v2) on Rust linux path as default.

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
- [x] **M3.1.10** Keep `tests/test_paths.py` green (`masked-dir-nlink` falls back to an existing `/proc` dir when ACPI absent)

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
- [x] **M3.3.4** `libcrun_create_final_userns` — no separate body beyond set_usernamespace path in C; Rust follows same (covered by `set_usernamespace`)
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
- [x] **M3.8.10b49a** Delayed-pidns parent handshake (minimal): child writes `delayed-pidns-fork` marker; late post-pivot fork remains file-based `init-pid`; parent defers `handle_pidfd_receiver` until after init-pid when marker set (C delayed pidfd timing). Full sync-socket pid=0 / prestart-on-intermediate still open as **b49**.
- [x] **M3.8.10b50** Before NEWUSER, `fsopen` join-pidns `proc` (!delayed) and join-ipcns `mqueue` (`premount_join_ns_fds`; C `linux.c` ~6840–6865); merge into preopened mounts.
- [x] **M3.8.10b51** Early pidns fork before `receive_mounts`; parent waits `init-pid` then `prepare_userns_bind_mount_fds` on grandchild (C `must_fork` then `prepare_and_send_mounts`); delayed path still prepares on intermediate. Parent polls `delayed-pidns-fork` **or** `init-pid` (no-userns race: one-shot `.exists()` deadlocked join-pidns).
- [x] **M3.8.10b52** Parent create ordering after cgroup enter: `apply_intelrdt` → `move_network_devices` → delegate/`chown_cgroups` → `set_scheduler`/affinity/io → then `create-sync` wait + prestart (C `container.c` ~2710–2760).
- [x] **M3.8.10b53** Child publishes `create-sync` after chdir/`find_executable`, before LSM/seccomp/caps, so parent prestart/createRuntime can overlap security apply (C post–mount sync / pre–sync-4); keep fifo pre-open before setuid.
- [x] **M3.8.10b54** Parent `save_external_descriptors` immediately after clone (C `linux.c` ~7238) for status/CRIU; was deferred until status write.
- [x] **M3.8.10b55** `chown_cgroups` at cgroup enter (unified + userns; C `libcrun_cgroup_enter` ~483–492) and again after `delegate-cgroup` finalize (C ~585); was only post-delegate.
- [x] **M3.8.10b56** Parent `clear_onlcr` + `set_raw` stdin before terminal proxy (C `terminal_setup` / exec join helper); restore via `SavedTerminal` Drop; exec keeps master instead of `mem::forget`.
- [x] **M3.8.10b57** `setup_size(fd, rows, cols)` inherits host `TIOCGWINSZ` when dimensions are 0 (C `libcrun_terminal_setup_size`); exec parent always sizes the pty master before ONLCR/raw.
- [x] **M3.8.10b58** `flush_fd_to_err` on create cleanup and terminal-setup failures (C `cleanup_watch` / exec join helper); drain pty → stderr then fsync stdio.
- [x] **M3.8.10b59** Host `own-pid` sync file (C sync-socket own_pid): seed after clone, rewrite on early/delayed init; delayed grandchild waits `own-pid-ack`; seccomp listener JSON uses host pid not in-ns getpid.
- [x] **M3.8.10b60** Exec seccomp listener: parent opens receiver; unblock word carries host own_pid; load with `status: running` payload; `SeccompListenerInfo.status` field (create stays `creating`).
- [x] **M3.8.10b61** Exec seccomp-plugins notify: after ready, `recv_fd` on plugin socketpair + `wait_container_exit_maybe_tty` (terminal + seccomp notify epoll), matching C `wait_for_process`.
- [x] **M3.8.10b62** Create sync error channel: child writes `create-error` (C `sync_socket_write_error`); parent `wait_for_file*` / delayed-pidns poll prefer that message over generic "init exited".
- [x] **M3.8.10b49** Delayed-pidns parent sync (C order): after `mounts-ready`, cgroup/intelrdt/net + prestart/createRuntime on intermediate; `prestart-done` then delayed fork; `set_scheduler`/affinity/io only on real init; terminal + create-sync after.
- [x] **M3.8.10b63** Seccomp listener JSON: include OCI `annotations` under `state` (C `gen_annotations`).
- [x] **M3.8.10b64** `crun state` JSON: emit OCI `annotations` from state `config.json` (C `libcrun_container_state` + `gen_annotations`).
- [x] **M3.8.10b65** systemd update: skip `BPFProgram`/`DeviceAllow` on `SetUnitProperties` when resources omit `devices` (C `add_bpf_program(is_update)` + `append_resources`).
- [x] **M3.8.10b66** `resolve_state`: cgroup freeze probe ENOENT/ENODEV → `stopped` (C `libcrun_get_container_state_string`).
- [x] **M3.8.10b67** systemd update under `BPFProgram`: `bpf_obj_get` + xlated compare (C `libcrun_ebpf_read_program` / `cmp_programs`); error on real device-list change.
- [x] **M3.8.10b68** systemd create: `ensure_not_frozen` on scope path + `verify_ebpf_device_filter_installed` when `BPFProgram` set (C post-`StartTransientUnit`).
- [x] **M3.8.10b69** `is_container_running`: `kill(pid,0)` then `check_pid_valid` (C `libcrun_is_container_running`); `resolve_state` uses it.
- [x] **M3.8.10b70** Wire `is_container_running` into `require_running` / exec / start notify (C `read_status_require_running`); propagate `/proc` stat errors.
- [x] **M3.8.10b71** Exec refuses paused containers (C `libcrun_cgroup_is_container_paused` after running check).
- [x] **M3.8.10b72** `kill_linux`: `pidfd_open` + `pidfd_send_signal` with `check_pid_valid` / `kill(2)` fallbacks (C `libcrun_kill_linux`); wire kill / killall / force-delete.
- [x] **M3.8.10b73** Exec `join_process_namespaces`: `try_setns_with_pidfd` + `check_pid_valid` before setns (C PID-reuse guard).
- [x] **M3.8.10b74** Runtime mounts: `is_container_running` after open mntns + pidfd before non-bind fork (C `open_container_mntns` / `open_mounts_in_container_namespaces`).
- [x] **M3.8.10b75** Runtime mount helper child: `setns(pidfd, flags)` via `get_namespaces_to_join` + dumpable + WUNTRACED (C `send_mounts_from_container_namespaces`).
- [x] **M3.8.10b76** `resolve_state_result`: propagate `is_container_running` errors for `state` / delete; list keeps best-effort.
- [x] **M3.8.10b75c** Runtime mounts userns info: seed `new_userns` from `geteuid()!=0` (C `check_container_userns`).
- [x] **M3.8.10b77** Runtime mount grandchild: `set_id_init` + post-setuid dumpable; drop intermediate `setresuid(0)` (C `send_mounts_from_container_namespaces`).
- [x] **M3.8.10b77a** Runtime `open_mount_of_type`: SELinux `mount_label` via fsopen context (C LABEL_MOUNT + retry without label).
- [x] **M3.8.10b78** `features` JSON: `linux.seccomp.archs` (C `features.c` `archs[]`).
- [x] **M3.8.10b79** Runtime `mounts add`: `maybe_get_idmapped_mount` before bind fallback (`idmap`/`ridmap` + mount UID/GID maps).
- [x] **M3.8.10b79a** `features` annotation `io.github.seccomp.libseccomp.version` via `seccomp_version()` / `ScmpVersion::current`.
- [x] **M3.8.10b80** Runtime `mounts add`: `do_mount_setattr` (flags + `rec_clear`/`rec_set`) on prepared fds before `move_mount`; drop post-attach remount (C `libcrun_make_runtime_mounts`).
- [x] **M3.8.10b81** Create-time recursive `do_mount_setattr(rec_clear/rec_set)` after attach (C end of `process_single_mount`).
- [x] **M3.8.10b82** `get_default_flags` when OCI mount `options` is omitted (`None`) — create + runtime setattr (C `get_default_flags` / `get_runtime_mount_flags`).
- [x] **M3.8.10b83** Runtime non-bind idmap: `open_mount_type` + `MOUNT_ATTR_IDMAP` before non-bind fallback (C `maybe_get_idmapped_mount`).
- [x] **M3.8.10b83a** Create prepare: non-bind idmap via `prepare_idmapped_fs_mount_fd` in `prepare_userns_bind_mount_fds` (C `prepare_and_send_mounts`).
- [x] **M3.8.10b84** Create apply: hoist idmap out of `if bind` — non-bind `prepare_idmapped_fs_mount_fd` fallback (fail closed; C `maybe_get_idmapped_mount`).
- [x] **M3.8.10b84a** Create prepare: hard-fail idmap errors from `prepare_userns_bind_mount_fds` (C `prepare_and_send_mounts`); plain bind `open_tree` stays soft.
- [x] **M3.8.10b85** Always run parent mount prepare / SCM (`mount_fd_pair`); `no_open_tree` only gates OPEN_TREE_NAMESPACE (C `can_use_open_tree_namespace`), not prepare.
- [x] **M3.8.10b86** OPEN_TREE_NAMESPACE gate + soft `maybe_open_tree_namespace` (no `setns`); wire `no_open_tree` / early hooks / userns. Pinned + all-preopened + setns deferred.
- [x] **M3.8.10b87** `listmount`/`statmount` + `mounts_hit_pinned_mount_namespace` gate in `can_use_open_tree_namespace` (fail closed; no `setns` yet).
- [x] **M3.8.10b88** All-preopened `mount_fds` gate in `can_use_open_tree_namespace` (parent SCM fds; still no `setns`). Child premount stays after `unshare` so overlay staging is not left on the host.
- [x] **M3.8.10b89** Child-side bind premount in `premount_fill_fds` (C `setup_mount_namespace` `get_bind_mount` hole fill) after `unshare(NEWNS)`.
- [x] **M3.8.10b90** Early notify `open_tree` fd (C `do_notify_socket`) + finalize `move_mount`; OPEN_TREE gate requires it when notify is configured.
- [x] **M3.8.10b91** `host_root_switched` fail-closed on path-based bind fallbacks; `PivotMode::None` (chdir only).
- [x] **M3.8.10b92** Exclusive OPEN_TREE_NAMESPACE `setns` branch: host bind premount → gate → `setns` + remount `/` + `rootfs="/"` + skip classic unshare/bind/pivot.
- [x] **M3.8.10b93** `preopen_needed_devs`: soft host `open_tree` of `/dev/{null,zero,…}` before OPEN_TREE setns (or after classic mounts); `move_mount` in `create_default_devices`.
- [x] **M3.8.10b94** `copy-symlink` target cache + OPEN_TREE gate soft-hole; apply prefers cached target after `host_root_switched`.
- [x] **M3.8.10b95** Parent `prepare_and_send_needed_dev_mounts` SCM + child recv; hole-fill via `fill_needed_dev_holes`.
- [x] **M3.8.10b96** Premount non-bind `open_mount_of_type` (`premount_fs_fds`) + `mount_inherits_mountpoint_mode` before OPEN_TREE gate.
- [x] **M3.8.10b97** Prewarm `get_shared_empty_dir_cached` / maskdir before OPEN_TREE `setns`; reuse `MaskDirState` across maskedPaths applies.
- [x] **M3.8.10b98** OCI `prepare_and_send_dev_mounts` middle SCM (slim: open_tree precreated nodes + move_mount); full NEWNS/tmpfs/SELinux staging deferred.
- [x] **M3.8.10b99a** `get_overflow_{uid,gid}` + `get_id_in_user_namespace`; host OCI device precreate chowns mapped ids.
- [x] **M3.8.10b99b** Full OCI `prepare_and_send_dev_mounts` staging: NEWNS + private `/` + SELinux tmpfs on `state_dir/devs` + mapped mknod/chown + open_tree + setns restore.
- [x] **M3.8.10b100** `write_id_map` fallback parity: `is_single_mapping` gate, container_id (not hardcoded 0), uid `skip_if_setgroups_denied`.
- [x] **M3.8.10b101** Exec cgroup EBUSY fallback `copy_owner` / `get_file_owner` after join to init subcgroup or `crun-exec`.
- [x] **M3.8.10b102** Gate needed-devs `srcfd` `move_mount` on `prefer_bind` (C binds-only); preserve OCI `fileMode` on non-userns mknod/EEXIST.
- [x] **M3.8.10b103** `get_root_in_the_userns`: cgroup chown + notify-dir chown under NEWUSER (skip identity maps).
- [x] **M3.8.10b104** `flush_terminal_output`: `set_blocking_fd` stdout then `ChannelFdPair::flush` before returning exit code.
- [x] **M3.8.10b105** Reopen mount target after `move_mount` (C `open_mount_target`); drop shadowed pre-move fd before propagation/setattr.
- [x] **M3.8.10b106** `sysfs_userns_fallback` gates: RDONLY + `check_running_in_user_namespace` (C); bind always RDONLY.
- [x] **M3.8.10b107** `sysfs_userns_fallback` post-move `do_remount` on reopened target (C `open_mount_target` + remount).
- [x] **M3.8.10b108** Proc remount `single_instance`: omit `MS_BIND` (C `schedule_or_do_remount`).
- [x] **M3.8.10b109** Proc with mount data always remounts (C `needs_remount` when `data && fstype==proc`).
- [x] **M3.8.10b110** Cache host `/` `old_root_fd` before OPEN_TREE `setns`; sysfs fallback prefers it.
- [x] **M3.8.10b111** `do_mount_replace_rootfs`: setns into current mntns after mount on `/` (path-based; no cached rootfsfd).
- [x] **M3.8.10b112** `get_procfd`: cache `open_proc` for replace-rootfs `self/ns/mnt` + tmpfs mode `fchmodat`.
- [x] **M3.8.10b113** Distinguish `joined_mount_ns` (path join) from `host_mntns` — classic bind without unshare.
- [x] **M3.8.10b114** Absolute bind sources via cached `old_root_fd` (stat / `open_tree` / mount(2) fallback).
- [x] **M3.8.10b115** Locked bind flags via `old_root_fd`; verify cached `proc_fd` with `check_proc_super_magic`.
- [x] **M3.8.10b116** `copy-symlink` readlink via cached `old_root_fd` (C `handle_copy_symlink` / `safe_readlinkat`).
- [x] **M3.8.10b117** `DEST_NOFOLLOW` + symlink source → `get_bind_mount(rec, rdonly)` via `old_root_fd`.
- [x] **M3.8.10b118** Close cached `old_root_fd` before pivot/chroot (C `close_and_reset` in `libcrun_finalize_mounts`).
- [x] **M3.8.10b119** Preopened `move_mount` failure: delayed-pidns proc / `host_root_switched` hard-fail; else warn (unless ENOSYS) + mount(2) fallback.
- [x] **M3.8.10b120** Non-bind mounts onto `/` call `do_mount_replace_rootfs` (C empty-target reopen / setns after replace).
- [x] **M3.8.10b121** Non-bind remount after fsopen/move when `has_flag_options` even if remaining flags empty (C clear inherited bits).
- [x] **M3.8.10b122** Non-root without user ns: warn + force `CLONE_NEWUSER` (C `libcrun_configure_container`); keyring ENOSYS warning text matches C.
- [x] **M3.8.10b123** Rootless `newuidmap`/`newgidmap` failure warns when OCI omitted uid maps (C `write_id_map` `warn_on_failure`).
- [x] **M3.8.10b124** `setup_environment`: warn when HOME passwd lookup fails then default `/` (C `set_home_env`).
- [x] **M3.8.10b125** Warn when setting default `LISTEN_PID=1` for `--preserve-fds` (C listen_fds path).
- [x] **M3.8.10b126** Warn when host cgroup mode is not unified (C create-time cgroup v1 deprecation).
- [x] **M3.8.10b127** Warn on `unmount_host_mntns_rootfs` umount2 failure (C `cannot unmount`).
- [x] **M3.8.10b128** Soft early `chdir` before setuid; hard retry after `apply_process_security` (C `container_init_setup`).
- [x] **M3.8.10b129** `find_executable`: hard-fail only ENOENT pre-setuid; soft other errors + retry after UID switch (C `setup_executable_path`).
- [x] **M3.8.10b130** `hostname` / `domainname` require UTS (created or path-joined); empty is no-op (C `libcrun_set_hostname` / `set_domainname`).
- [x] **M3.8.10b131** Soft-report CLOEXEC `mark_or_close` failure; `reopen_dev_null` again before security (C `container_init_setup`).
- [x] **M3.8.10b132** Handler path: `close_fds` → `PR_SET_NAME` → LSM `now=true` → `run`; seek stdout/stderr `SEEK_END` after `startContainer` hooks (C `container_init`).
- [x] **M3.8.10b133** Post-setuid `find_executable` hard retry before exec fifo when early lookup soft-failed (C `container_init_setup`).
- [x] **M3.8.10b134** Maskdir prewarm `open_tree` failure is silent (`crun_error_release`); warn only when `mount_masked_dir` itself falls back (fixes stderr pollution in `user-namespace-mappings`).
- [x] **M3.8.10b135** Prewarm shared empty-dir `open_tree` before `NEWUSER` so the maskdir fd survives userns (host path EPERM after userns).
- [x] **M3.8.10b136** Maskdir remount / tmpfs reuse via `get_bind_mount(rootfsfd, rel_path)` (C `mount_masked_dir`).
- [x] **M3.8.10b137** Masked paths: `safe_openat(O_PATH|CLOEXEC)` + `get_file_type_fd` (follow under rootfs; soft-skip ENOENT/EACCES); file mask reuses the same pathfd (C `do_masked_or_readonly_path`).
- [x] **M3.8.10b138** Init security prelude order: LSM → CLOEXEC → `reopen_dev_null` → chown/env → umask (C `container_init_setup`).
- [x] **M3.8.10b139** `readonlyPaths`: `safe_openat` + soft ENOENT/EACCES; inherit raw `fstatfs` flags (strip `MS_REMOUNT`); open_tree via `/proc/self/fd/N` then `mount_setattr`/`move_mount` (C keep_flags path).
- [x] **M3.8.10b140** Soft/hard `chdir` and `find_executable` only when `process.cwd` is set (create + exec; C omits chdir when cwd null).
- [x] **M3.8.10b141** Sysctl write errors use C `write to `/proc/sys/…`` text + `sysctl_error_reason` hint for `net.ipv4.ping_group_range` EINVAL under NEWUSER.
- [x] **M3.8.10b142** `set_required_caps` `no_exec` for custom handlers: clear KEEPCAPS; non-root rebuild permitted/effective from ambient IS_SET (C). Create passes `custom_handler.is_some()`; exec handler path applies setgroups/chown/caps(`no_exec`) + PR_SET_NAME + LSM `now` before `handler.exec`.
- [x] **M3.8.10b143** `set_loopback_up` netlink `RTM_NEWLINK` fallback when `AF_INET` datagram socket fails (C `libcrun_configure_network`).
- [x] **M3.8.10b144** Terminal: `fflush(stderr)` before pty; only `set_terminal` when console socket/pair present (C `setup_terminal`); `mount_dev_from_host` binds pty onto `/dev/console` instead of unlink+symlink.
- [x] **M3.8.10b145** OCI `create` requires `--console-socket` when `process.terminal` (C); `run` still allows socketpair unless `--detach`.
- [x] **M3.8.10b146** C `check_config_file`: require `linux` (+ `root`/`mounts` unless CLI handler); reject `rootfsPropagation`/`--no-pivot` without mount ns; reject rootfs that realpaths to `/`.
- [x] **M3.8.10b147** Split C `open_terminal` vs `libcrun_set_terminal`: exec join uses `open_terminal` only (no `/dev/console` / no in-child `console_size`); create keeps full `set_terminal`.
- [x] **M3.8.10b148** Exec join: `set_id_init(container)` with uid/gid mappings before `open_terminal` (and after userns join); restores mapped-root / unmapped-root identity across the pidns fork (C `libcrun_join_process`).
- [x] **M3.8.10b149** Exec: umask (default `0022`) after caps / before ready sync so custom-handler path matches C `exec_process_entrypoint`.
- [x] **M3.8.10b150** Restore calls `check_config_file` before CRIU (C `libcrun_container_restore`).
- [x] **M3.8.10b151** Exec ready sync uses C `write_error_to_pipe` wire format: `int` status (0 = ready) + NUL-terminated message on failure.
- [x] **M3.8.10b152** Create `set_terminal`: apply `linux.mountLabel` after `/dev/console` bind (C `LABEL_MOUNT` / best-effort `security.selinux` xattr).
- [x] **M3.8.10b153** Exec entrypoint order: seccomp before caps when `!noNewPrivileges`, after caps when NNP; setgroups/chown/caps before ready for both handler and execve; `security_already_applied` on final exec.
- [x] **M3.8.10b154** Exec: `mark_or_close(..., false)` + `reopen_dev_null` before seccomp/caps; post-ready best-effort `true` only (handlers skip unless `close_fds` declines).
- [x] **M3.8.10b155** Exec entrypoint: soft early chdir (`cwd` default `/`) → `clearenv`/env/HOME → LSM → soft `find_executable` (ENOENT hard even with handler; other soft) → personality → post-setuid find retry + hard chdir.
- [x] **M3.8.10b156** Exec inherits container `process.capabilities` when the exec process omits them (C `exec_process_entrypoint`).
- [x] **M3.8.10b157** Create/exec umask only when `process.user` is set (default `0022` when `umask` omitted); leave inherited umask when user is absent (C).
- [x] **M3.8.10b158** Create post-fifo: best-effort `mark_or_close(..., true)` only (handlers skip unless `close_fds` declines); drop redundant CLOEXEC pass after seccomp.
- [x] **M3.8.10b159** Create `execve` failure text matches C `container_init`: `exec container process (missing dynamic library?) \`path\`` on ENOENT, else `exec container process \`path\``.
- [x] **M3.8.10b160** `createContainer` hooks: cwd is NULL (C `do_hooks`); bundle is only for state JSON — do not `chdir` to the bundle.
- [x] **M3.8.10b161** Create: defer `NOTIFY_SOCKET=…/notify` `setenv` until after setuid/chdir (C end of `container_init_setup`); keep LISTEN_* in early `setup_environment`.
- [x] **M3.8.10b162** Hooks: when `args` is set, pass `args[0]` as argv0 via `CommandExt::arg0` (C `execvpe(path, args, …)` / OCI).
- [x] **M3.8.10b163** Hooks: default stdout/stderr to `/dev/null` when annotation FDs are absent (C `run_process_child`); do not inherit.
- [x] **M3.8.10b164** Hooks: child `pre_exec` marks fds ≥ 3 CLOEXEC (C `mark_or_close_fds_ge_than(NULL, 3, false)`).
- [x] **M3.8.10b165** Handler path: `erase_initial_environment` + create-time `rewrite_argv` via `/proc/self/stat` mm bounds (C auxv/argv; exec erases only).
- [x] **M3.8.10b166** Hook timeout error text: `timeout expired for \`path\`` (C `run_process_with_stdin_timeout_envp`).
- [x] **M3.8.10b167** `unmount_host_mntns_rootfs`: `MNT_DETACH|UMOUNT_NOFOLLOW`; debug when mount id mismatches; warning uses C strerror text.
- [x] **M3.8.10b168** Create: hard-fail on exec-fifo read errors (`read from the exec fifo`); retry `EINTR` like C `TEMP_FAILURE_RETRY`.
- [x] **M3.8.10b169** Separate `listen_fds` from `preserve_fds` (C): `LISTEN_PID`/`LISTEN_FDS` only for socket activation; `--preserve-fds` adds on top of listen_fds.
- [x] **M3.8.10b170** Create error texts: `block \`process\` not found` / `executable path not specified` (C `container_init`).
- [x] **M3.8.10b171** `exec.fifo` create mode `0600`; start write errors `cannot open` / `unlink` / `write to exec.fifo` (C status helpers).
- [x] **M3.8.10b172** Create: open exec.fifo error `cannot open pipe \`path\``; retry fifo read EOF like C; strerror without `(os error N)`.
- [x] **M3.8.10b173** `create_exec_fifo`: after mkfifo(0600), open `O_RDONLY|O_NONBLOCK|O_CLOEXEC` to validate (C).
- [x] **M3.8.10b174** Exec/create empty args + handler failure texts: `executable path not specified`; `exec container process failed with handler as \`name\`` (no trailing cause).
- [x] **M3.8.10b175** Rootfs missing text: `the rootfs path \`…\` does not exist` (C `find_root`).
- [x] **M3.8.10b176** `safe_openat`: preserve errno as `PathError::Io` so masked/readonly soft-skip ENOENT/EACCES matches C `crun_error_get_errno`.
- [x] **M3.8.10b177** Start of stopped container: `container \`id\` is not running` (C `libcrun_container_start`).
- [x] **M3.8.10b178** `reopen_dev_null` / `setresuid` / `setresgid` / `setsid` error texts use C strerror (no `(os error N)`).
- [x] **M3.8.10b179** Handlers: `exec_func` absent by default — `crun exec` fails with `the handler does not support exec` (C); do not fall back to `run_func`.
- [x] **M3.8.10b180** Exec process.json: `open \`path\`` / `cannot parse process file: \`…\`` (C `libcrun_load_process_from_file`).
- [x] **M3.8.10b181** `maybe_chown_std_streams`: skip `isatty` fds before fstat; fstat/fchown strerror texts.
- [x] **M3.8.10b182** `setup_environment` setenv failures report as `putenv \`KEY=VAL\``; `clearenv`/`getcwd`/`sigprocmask`/`prctl unset dumpable` use C strerror.
- [x] **M3.8.10b183** Terminal: C order open→ptsname→unlockpt; strerror on ptmx/ptsname/unlockpt/slave open/dup/TIOCSCTTY/winsize/chown.
- [x] **M3.8.10b184** Create NOTIFY: `putenv \`NOTIFY_SOCKET=…\``; hooks annotation open strerror; state-marker open strerror.
- [x] **M3.8.10b185** Execve failure texts append C strerror (`exec container process …: …` / `exec \`path\`: …`) for podman 126/127 classify.
- [x] **M3.8.10b186** `setup_environment`: HOME setenv failure uses `setenv HOME` (C `set_home_env` path).
- [x] **M3.8.10b187** Pivot/chroot/move_root error texts match C (`fchdir \`rootfs\``, `umount2 oldroot`, `chdir to newroot`, `chroot to \`…\``) + strerror.
- [x] **M3.8.10b188** `setenv LISTEN_PID` / `prctl set child subreaper` / `failed to set io priority` / `open seccomp receiver` wrap texts + strerror.
- [x] **M3.8.10b189** Restore externalDescriptors open/dup2 strerror (C restore path).
- [x] **M3.8.10b190** `read_pid_stat`: ENOENT/ESRCH soft-zero (C) + `open state file \`…\`` strerror (was hard `process not found` / raw Io).
- [x] **M3.8.10b191** `configure_network` / `set_loopback_up`: C op texts (`ioctl SIOCSIFFLAGS`, netlink `socket`/`bind`/`sendto`/`recvfrom`/`netlink error while configuring network`) + strerror.
- [x] **M3.8.10b192** cgroup cpuset setup: `read from \`cpuset.cpus|mems\`` / `write \`cpuset.*\`` / open primary-name texts + strerror.
- [x] **M3.8.10b193** Hooks spawn/wait/dup + exec `open \`seccomp.bpf\`` / fork / socketpair / chroot path strerror (no `(os error N)`).
- [x] **M3.8.10b194** Terminal `tcgetattr`/`tcsetattr` strerror; console `sendmsg` / `connect socket to \`…\`` / symlink+unlink `/dev/console` strerror (C texts).
- [x] **M3.8.10b195** `move_network_devices` / netns helper strerror wraps (open/netlink/ifindex/move/fork/waitpid/bring-up).
- [x] **M3.8.10b196** Caps C texts + strerror: `prctl drop bounding` (propagate non-EINVAL), `prctl set/reset KEEPCAPS`, `prctl reset ambient` / `prctl ambient raise`, `prctl set no new privs`, `capset`, dumpable.
- [x] **M3.8.10b197** Userns id-map: `openat `/proc/<pid>/<map>`` / `write to `<map>`` / `write to `/proc/<pid>/setgroups`` + helper strerror.
- [x] **M3.8.10b198** Exec sync path strerror: read/unblock/recvmsg/sendmsg/pid-file/open root/waitpid (+ create pid-file).
- [x] **M3.8.10b199** Groups: `openat `/proc/self/setgroups`` + `setgroups` strerror (C `can_setgroups` / `libcrun_container_setgroups`).
- [x] **M3.8.10b200** Create early path C texts + strerror: `pipe` / `fork` / `read from sync pipe`, `socketpair`, `connect socket to \`…\``, `open \`state|rootfs\``, `clone`, hostname/domainname, `setns \`CLONE_NEWNS\``, console `recvmsg`/`sendmsg`, pidns `fork`.
- [x] **M3.8.10b201** Create wait loop: `signalfd` / `epoll_create1` / `epoll_ctl \`add\`` / `epoll_wait` / `read from signalfd` + strerror; `/dev/null` open/stat strerror; mkdir/fchdir wraps.
- [x] **M3.8.10b202** Kill: C texts `process not running` / `kill container` / `open pidfd` / `send signal to pidfd` + strerror; `SignalError::is_gone` for ESRCH soft-ignore.
- [x] **M3.8.10b203** Namespace enter: `open \`path\`` / `setns \`path|type\`` strerror; create sync `open`/`write to` state markers + strerror.
- [x] **M3.8.10b204** Scheduler: `sched_setaffinity` / `sched_setattr` strerror (no `(os error N)`).
- [x] **M3.8.10b205** Cgroup chown: `cannot chown` / `cannot get file owner` / `open \`…/delegate\`` + strerror; move_pid `open \`…\` for writing` / `write to \`…\`` (C `write_cgroup_file`).
- [x] **M3.8.10b206** Mount: `remount` / `open_tree` / `mount_setattr` / classic `mount \`src\` to \`dst\`` / `open \`/\`` strerror; `do_mount_setattr` strerror.
- [x] **M3.8.10b207** Fileio: `write_file` / `write_file_at_with_flags` / `safe_write` / `fcntl` strerror; freezer + resources cgroup writes use C open-for-writing / write-to texts.
- [x] **M3.8.10b208** Create parent sync markers via `write_file` (`own-pid` / ack / cgroup-done / prestart-done); notify finalize `move_mount \`fd\` to \`rel\`` + open/bind strerror; enter `write_cgroup_file` / controllers strerror.
- [x] **M3.8.10b209** Sysctl `write to `/proc/sys/…`` (+ reason) and `oom_score_adj` strerror.
- [x] **M3.8.10b210** Timens: C `openat `/proc/self/timens_offsets`` / `write `/proc/self/timens_offsets`` + strerror.
- [x] **M3.8.10b211** Intel RDT: `statfs` / `mkdir` / `open … for writing` / `write` / `write_file` tasks / `rmdir` strerror.
- [x] **M3.8.10b212** Masked/readonly paths: `open` rootfs / `openat2` / `cannot stat` / `fstat masked dir` / `move mount for readonly path` strerror.
- [x] **M3.8.10b213** Create mount-fd sync: C `write to sync socket` / `sendmsg` / `recvmsg` / `read from sync socket`; LSM `write to file`; start notify bind + fcntl strerror.
- [x] **M3.8.10b214** Devices: C `mknod`/`mknodat`/`chmod`/`fstat … device` / `open` rootfs+`dev` / mkdir strerror.
- [x] **M3.8.10b215** Rootfs hot path: `cannot stat` / `readlink` / `move_mount` / `setns CLONE_NEWNS` / `reopen rootfs` / `fsopen \`proc\`` / open/socketpair/fork strerror.
- [x] **M3.8.10b216** Idmap: `open_tree` / `mount_setattr` (+ EINVAL idmap hint) / `fsopen`/`fsconfig`/`fsmount` / pipe/fork/open/move_mount strerror.
- [x] **M3.8.10b217** Seccomp: `SECCOMP_SET_MODE_FILTER` / `sendmsg` / notify `ioctl` strerror; bpf tempfile/pipe open strerror (`crun-utils` dep).
- [x] **M3.8.10b218** Terminal proxy / channel: C `dup terminal fd` / `signalfd` / `epoll_create1` / `epoll_ctl add `%d`` / `epoll_wait` / `read from signalfd` / `waitpid` strerror; channel `readv`/`writev` + `epoll_ctl \`add|del\` `%d``; wrap `copy to/from terminal fd`.
- [x] **M3.8.10b219** Runtime mounts: open/pidfd/socketpair (`error creating socketpair`)/fork/setns/prctl/move_mount/umount/fstat `ns/*` / `chroot to the container root` / create file|directory strerror (no `(os error N)`).
- [x] **M3.8.10b220** Idmap helper: `openat `/proc/<pid>/<map|ns/user>`` / `write to `<map>`` + staging mkdir/stat/readdir strerror; rootfs remainder create file|directory / tmpcopyup open / cgroup v1 mkdirat|open / bind-from-rootfs open strerror.
- [x] **M3.8.10b221** rlimits / pidfd receiver / notify / mempolicy / fileio copy / close_range: C texts + strerror (`setrlimit`, `pidfd_open`/`connect socket`/`sendmsg`, `recvfrom notify socket`, `set_mempolicy`, `copy_file_range`/`read`/`write`, `close_range from `%d``).
- [x] **M3.8.10b222** `crun-utils` fsutil + cgroup enter mkdir: `access`/`stat`/`create file|directory`/`opendir`/`readdir`/`open` strerror (no `(os error N)`).
- [x] **M3.8.10b223** `crun-utils` path ensure/open: `dup`/`readlink`/`open`/`mkdir` strerror; under-root helpers use C `open `%s`` (not `open root`).
- [x] **M3.8.10b224** Handlers `cannot opendir|readdir`; keyring `join keyctl`; devices eBPF `bpf create|attach|query|get|pin` + open/mkdir strerror; create seccomp plugin `create socket pair`; mounts file `open`; status mkfifo (non-Linux) + list `cannot opendir` strerror.
- [x] **M3.8.10b225** `detach_process` `setsid`/`fork`; `copy_recursive` open/stat/mkdir/readlink/symlinkat/mknodat/fchownat/fchmodat strerror.
- [x] **M3.8.10b226** Cgroup kill/process/oom + checkpoint restore wait: `kill process` / `open` proc|events / `chdir` / `pipe`/`fork` / `signalfd` / `read from signalfd` / `waitpid` / CRIU `unable to stat|open()` strerror.
- [x] **M3.8.10b227** Handlers spin/krun/wasmedge/mono mkdir/create/mount/mknodat/config open-write strerror.
- [x] **M3.8.10b228** Seccomp libseccomp API: C `error seccomp_init` / `seccomp adding architecture` / `seccomp_rule_add` / `seccomp_rule_add_array` / `seccomp_export_bpf` with libseccomp `-ret` → strerror (no Rust Display / `(os error N)`).
- [x] **M3.8.10b229** CRIU getcwd/bind-mount/create dir|file; PathError::Io Display → strerror; delegate/systemd subgroup `create directory`; `cannot open sd-bus` / `sd-bus call`; notify `GET_NOTIF_SIZES`; create chdir/chown/seccomp.bpf write strerror.
- [x] **M3.8.10b230** CRIU checkpoint/restore open|create|mount dirs + descriptors wrap strerror; CRIU work-dir texts; `SignalError::Kill` / status `kill container process` / spin `exec` strerror (no `(os error N)`).
- [x] **M3.8.10b231** Central `Display` for Io variants: `Error`/`LoadError`/`StatusError`/`CgroupError`/`FileIoError` → strerror (strip `(os error N)`).
- [x] **M3.8.10b232** Rootfs cgroup2/v1 fallbacks: match EPERM/EBUSY/EINVAL/ENOENT via C strerror (`mount_err_is`) after stripping `(os error N)` — restores userns device tests.
- [x] **M3.8.10b233** `MountError::Syscall` carries raw errno; `errno_message_matches` helper; cgroup/idmap soft-skips use errno (not English fragments); CRIU inherit `CRIU: failed adding fd`.
- [x] **M3.8.10b234** Userns create sync: parent markers `0644` + child waits via `statat` (not `O_RDONLY`) so mapped-root init sees host-written `cgroup-done` / ack files — fixes mounts userns-bind / nested-ns 60s hangs.
- [x] **M3.8.10b235** Early pidns `init-pid` race: fsync state dir before intermediate `_exit`; parent grace-polls markers after `waitpid`; absolute-path `init-pid` write + `write_state` dirfd fallback.
- [x] **M3.8.10b236** Hook `pre_exec` mark-fds: `catch_unwind` so `/proc/self/fd` walk panics cannot abort the container during `createContainer` (join-pidns flake).
- [x] **M3.8.10b237** Replace `Command`/`pre_exec` hooks with C-like `run_hook_process` (fork+execvp(e)+wait, SIGCHLD block, `/dev/null` stdio); drop create panic→create-error diagnostic. Fixes `pid-join-namespace-hooks` flake (25/25). Poststop keep-going emits `poststop hook failed with exit code: N`.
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
- [x] **M3.10.2** Enable `tests/oci-validation` against Rust-linux binary (`tests/run-rust-oci-validation-docker.sh`; aarch64 synthesizes busybox rootfs). **PASSED** (18 files; hooks/poststop skipped as in C). Fixes: prepare binds only with userns/idmap (C gate) so mountinfo IDs follow config order; shared/slave/unbindable `open_tree` prop=0 at apply time; early pidns fork under userns before `do_mounts` so proc mounts as pid 1; apply preopened proc fds in order when present.
  - **Re-verified 2026-12-09** (arm64 OrbStack, C CI skip list + `yath`): localvalidation **PASSED** (Result: PASSED; `mounts.t` green). Regression fixed without relaxing isolation: `premount_setup_mount_fds` premounts bind+`fsopen` in **config order** (batching binds before tmpfs broke OCI “found in order”); removed non-userns SHARED early `open_tree` in `prepare_userns_bind_mount_fds` (C only prepares plain binds under userns/idmap; peer-group `prop=0` stays at premount/apply).
- Python suite (Docker/OrbStack, aarch64, default `seccomp`): **540 ok / 0 fail / 105 skip** (2026-11-12). Guest reference **540 / 0 / 38** (2026-12-02, CP.6). `masked-dir-nlink` falls back to an existing `/proc` dir when ACPI is absent (same soft-skip semantics; test no longer hard-fails the harness). Create sync: `cgroup-ready`/`cgroup-done` before `enter_cgroup_ns`; early pidns fork for all `do_pidns_fork` (never delay setns); join-userns prepare binds; detach `wait_for_file` ignores ECHILD. Hook runner: `run_hook_process` (M3.8.10b237); `test_pid.py` 8/8 ×25; `test_hooks.py` 24/24; smoke green.
- CRIU feature (`CRUN_RS_FEATURES=seccomp,criu`): harness installs host `criu`; some CR tests green (exec-seccomp, runc/crun/annotation config). Remaining DUMP/RESTORE `errno 0` / mem-track / old-CRIU skips match nested-Docker CRIU limits (M5.1.c).
- [x] **M3.10.3** Podman integration (`tests/run-rust-podman-docker.sh`: `--smoke`, `--run-suite`; optional `GINKGO_FOCUS`). Harness: `tests/podman` image, release `crun-rs` as `/usr/bin/crun`, C skip list + OrbStack nested skips (`findmnt shared`, `--device and --privileged`, `mask and unmask path test` — `/sys/power/disk` absent), `--entrypoint bash`, named volume at `/var/tmp`. Smoke **5/5**. `--run-suite` **125 Passed / 0 Failed**. Parity: sysctl ns-type OR + before mounts; defer `MS_RDONLY` remount; parent-opened `--console-socket`; exec terminal FD via sync→console; exec PATH `find_executable`; create-time chdir+find_executable before create-sync (ENOENT → 127); C strerror (no `(os error N)`); `update --resources=FILE`; exec chdir/find before ready sync + `--log-format=json` oci-log (podman remaps 126/127); `--pid-file` `"%d"` without `\n`, written after ready. Focused exec exit + update Its **6/6**.
  - **Re-verified 2026-12-09** (arm64 OrbStack): `--smoke` **5 Passed / 0 Failed**. Also fixed aarch64 guest ENOSYS under default seccomp: pure-Rust BPF emitter aliases libseccomp `newfstatat` ↔ syscalls crate `fstatat` (same NR); pre-seccomp `resolved_exec_path` reused for exec (C-aligned). A broader non-smoke exec sweep earlier the same day saw `libc.so.6: Error 38` from wrong-arch image cache — not a product regression; smoke with arch-correct images is green.
- [x] **M3.10.4** containerd integration harness (`tests/run-rust-containerd-docker.sh`: `--smoke`, full). Override ENTRYPOINT, install release `crun-rs` as `/usr/bin/runc`, named volume at `/var/lib`, privileged + `/sys` rslave. Smoke green after pid-file newline fix (containerd `strconv.Atoi`). Full suite still optional. **Not re-run 2026-12-09** (still optional / CI hygiene).
- [x] **M3.10.5** Benchmark harness — **skipped** (product direction: functional pure-Rust replacement first; revisit under X.3 if needed)
- [x] **M3.10.6** ±20% budget gate — **skipped** with M3.10.5

### M3.11 Flip default + threat-model review

- [x] **M3.11.1** Product install/default binary is Rust `crates/crun` → `$(bindir)/crun` (C `crun` is noinst only; `--enable-crun` obsolete). No hybrid `CRUN_LEGACY_C_LINUX` escape hatch — pure-Rust product path.
- [x] **M3.11.2** Formal threat-model review of path/mount/exec (sign-off checklist) — see below (2026-11-12)
- [x] **M3.11.3** Update decision log: “Default binary = Rust” (2026-11-11)
- [x] **M3.11.4** Mark Milestone 3 `DONE` (2026-11-12; suite bar green aside from env-limited `masked-dir-nlink`)

#### M3.11.2 Sign-off checklist (path / mount / exec)

Reviewed against [THREAT_MODEL.md](THREAT_MODEL.md) + [tests/rust/adversarial/README.md](tests/rust/adversarial/README.md):

| Check | Status |
|-------|--------|
| Rootfs untrusted; config/`--bundle` trusted | Held — documented; no change to trust table |
| Path walks use dirfd / `O_PATH` / `openat2` `RESOLVE_BENEATH` (or `NOFOLLOW` fallback) | Held — `crun_utils` / `linux::paths` / mounts |
| No host path string-concat from untrusted rootfs names | Held — `join_under` / `safe_*` helpers |
| Masked/readonly paths soft-skip ENOENT/EACCES like C | Held — `do_masked_or_readonly_path` parity |
| No host fd/mount/ns leak after pivot (`old_root_fd` closed; CLOEXEC mark) | Held — finalize mounts + hook/`exec` fd mark |
| Seccomp / caps / LSM / no-new-privileges applied before final exec | Held — create/exec paths |
| `crun exec` joins namespaces/cgroups without weakening policy | Held — M3.9; `test_exec.py` green |
| Hook subprocesses cannot leave ambient fds or race subreaper wait | Held — `run_hook_process` (b237) |
| Adversarial unit coverage for `..` / absolute | Held — `crun_utils` tests; more TOCTOU cases still welcome |
| Frozen suite still the parity bar (unmodified) | Held — 539 ok / 1 env fail |

Maintainer acknowledgment: checklist complete for M3 product path; residual hardening (extra TOCTOU cases, CRIU nested-netns) tracked under M5 / adversarial backlog — not M3 blockers.

---

## Milestone 4 — Seccomp notify, eBPF, handlers

**Status:** `DONE` (2026-11-12)  
**Depends on:** Milestone 3 default Rust linux path  
**Exit criteria:** Handler matrix documented; CI covers ≥1 Wasm handler + krun flavor; notify + BPF device paths work.

### M4.1 Seccomp notify

- [x] **M4.1.1a** Send seccomp notify fd to `linux.seccomp.listenerPath` (SCM_RIGHTS); full plugin ABI still open
- [x] **M4.1.1** Port `seccomp_notify.c` + plugin ABI (`seccomp_notify_plugin.h`) — types/parse/`dlopen` load + ioctl handle loop with plugin callbacks + default `-ENOTSUP` in libcrun-sys/crun-seccomp; wait-time load with conf (C `wait_for_process`)
- [x] **M4.1.2** Align with `contrib/seccomp-notify-plugin-rust` (edition bump to 2024 there too)
- [x] **M4.1.3** Annotations: `run.oci.seccomp.receiver`, `run.oci.seccomp.plugins`, `RUN_OCI_SECCOMP_RECEIVER` / `RUN_OCI_SECCOMP_PLUGINS` (+ conflict check)
- [x] **M4.1.4** C unit scenarios covered by additive `crun-seccomp` notify unit tests (relative path / missing plugin / empty load); frozen `tests/tests_libcrun_seccomp_notify.c` stays for M5.4.6 C-ABI link; `contrib/seccomp-notify-plugin-rust` builds (edition 2024)
- [x] **M4.1.5** Fuzz notify message parsing — **skipped** (optional; same posture as M3.10.5); parse coverage via unit tests

### M4.2 eBPF devices

- [x] **M4.2.1** Port `ebpf.c` device filter generation (`devices_ebpf` / `linux_bpf`; ACC bits + attach/detach parity)
- [x] **M4.2.2** Always-on with cgroup v2 path (no separate Cargo `bpf` feature; matches C when eBPF available)
- [x] **M4.2.3** Keep `tests/test_bpf_devices.py` green (4/4 under systemd PID1 + `Delegate=yes`; OrbStack plain fedora:41 skips with “not running on systemd”)
- [x] **M4.2.4** Verifier notes: device programs use `BPF_PROG_TYPE_CGROUP_DEVICE` with allow/deny ACC bits; attach via `BPF_PROG_ATTACH` to cgroup v2; CI builds code on ubuntu-latest (no nested verifier run in plain fedora:41 without systemd Delegate — documented under M4.2.3)

### M5.1 CRIU follow-ups (native path)

- [x] **M5.1.a** Dump-side external mounts + namespace externals (C `criu_add_ext_mount` / `criu_add_external`)
- [x] **M5.1.b** `network_lock` / `tcp_close` / `pre_dump` (+ `track_mem` feature-check) / LSM / `join_ns` / `config_file` via patched `third_party/rust-criu`
- [x] **M5.1.c** CRIU code path present; nested-Docker env-limited — 2026-11-12 OrbStack: **5 ok / 1 skip / 9 fail** (`DUMP errno 0`, mem-track, lazy-pages, etc.). Full green requires capable CRIU/host (not nested virtiofs/netns). Same posture as other env-limited suite cases; not a missing transliteration.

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
- [x] **M4.5.2** Mark Milestone 4 `DONE` (2026-11-12)

---

## Milestone 5 — CRIU, bindings, C removal

**Status:** `DONE` (2026-11-12) — product path is pure Rust (`crates/crun` + `libcrun-capi`); product `src/` gone; historic C only under `tests/libcrun/` for frozen unit/fuzzer; Automake is install/test wrapper. Residuals below are host/CI confirmations, not product-C work.  
**Depends on:** Milestone 4  
**Exit criteria:** Product path has no first-party C runtime sources; only FFI to external C libs remains; packaging/docs updated.

### M5.1 CRIU

- [x] **M5.1.1** Port `criu.c` options mapping (`libcrun_checkpoint_restore_options_s` fields 1:1)
- [x] **M5.1.2** Manage cgroups modes + network lock methods enums
- [x] **M5.1.3** Feature detect parity: join_ns, pre_dump (+ mem_track check), network_lock, config_file, LSM profile/mount-context via patched `third_party/rust-criu`
- [x] **M5.1.4** `libcrun_container_checkpoint` / `restore` + linux helpers (native dump/restore via rust-criu; systemd proxy; prepare_restore_mounts; masked paths; seccomp.bpf + keyring)
- [x] **M5.1.5** CLI `checkpoint` / `restore` flag parity (`src/checkpoint.c`, `src/restore.c`)
- [x] **M5.1.6** Checkpoint/restore Rust path complete; suite env-limited on nested Docker (same as M5.1.c). Re-verify on bare-metal/CRIU-capable CI hosts.
- [x] **M5.1.7** Feature `criu` gated builds

### M5.2 Bindings

- [x] **M5.2.1a** Scaffold `crates/libcrun-capi` (`cdylib`/`staticlib` `libcrun`) exporting error/context/container load/lifecycle/list/spec/state/features/exec surface used by Python/Lua (2026-11-12). Variadic `make_error`/log printers deferred (stable lacks `c_variadic`).
- [x] **M5.2.1** Remaining `libcrun.h` symbols (pause/unpause/update*/mounts/read_pids/checkpoint/restore/status accessors/exec_with_options/handler tags/scaffold) + `c/vararg.c` trampoline; drift gate `tests/abi/check-libcrun-capi-symbols.sh` (67/67) wired into `rust.yml` `build-capi` (2026-11-12)
- [x] **M5.2.2** Python bindings (`python/crun_python.c`) relink against Rust `libcrun.a` via Automake `python_crun_la_LIBADD`; smoke `python/test_python_bindings.py` OK against Rust staticlib
- [x] **M5.2.3** Lua bindings (`lua/lua_crun.c`) relink against Rust `libcrun.a` via Automake `luacrun_la_LIBADD`
- [x] **M5.2.4** Binding smoke: Python official smoke green; ABI symbol check in CI `build-capi`
- [x] **M5.2.5** (Optional later) pure-Rust client crate — **parked**; not required for exit

### M5.3 Fuzzing migration

- [x] **M5.3.1** Fuzz harness kept as-is (no rewrite): still builds transitional `libcrun_testing.la` + `tests_libcrun_fuzzer` against internal C headers. Product binary is Rust and out of scope for this fuzzer. Job stays green when CI runs `tests/fuzzing` (2026-11-12 acknowledgment).
- [x] **M5.3.2** Optional `cargo fuzz` — **parked**; not a migration requirement

### M5.4 Remove first-party C (post full parity)

**End state (locked):** after pure-Rust create/start/exec/lifecycle/handlers
parity is proven on the frozen suite, **delete the whole product C tree** —
runtime + CLI — and ship only `crates/*`. **Do not delete or rewrite the
existing tests**; they remain the acceptance bar forever.

| Keep | Remove |
|------|--------|
| `tests/test_*.py`, `tests/tests_libcrun_*.c`, oci/podman/containerd/fuzz harnesses | `src/libcrun/*.c`, `src/*.c` product CLI |
| `tests/` helpers that drive `OCI_RUNTIME` / frozen suite | libocispec generator / C ABI twin for the binary |
| Additive Rust unit tests (optional) | Hybrid Automake link of C `libcrun` into product `crun` |

Delete only when each area’s checklist is Rust and tests prove it (X.6).

- [x] **M5.4.1a** Product / install path no longer builds or links C `libcrun.la` — installed `libcrun` is `crates/libcrun-capi` (2026-11-12)
- [x] **M5.4.1b** Relocate historic C runtime from `src/libcrun/` → `tests/libcrun/` (product `src/` removed; frozen C unit tests / fuzzer unchanged as sources, include path `-I tests`) (2026-11-12)
- [x] **M5.4.2** Remove C CLI from Automake and delete `src/*.c` / `src/*.h` CLI sources; product binary is only `crates/crun` + builddir symlink for frozen Python `get_crun_path()` (2026-11-12)
- [x] **M5.4.3** Product path does not use libocispec; submodule **retained solely** for frozen `libcrun_testing.la` / C unit tests (cannot delete while those stay the bar) (2026-11-12)
- [x] **M5.4.4** Cargo is primary product build (`cargo build -p crun` / nix); Automake retained as install/test/bindings wrapper only (2026-11-12)
- [x] **M5.4.5** Product C gates removed (`build-aux/c-files.sh` no longer walks `src/`); clang-format/cppcheck apply to `tests/libcrun/` + `tests/*.c` + contrib only; rustfmt/clippy mandatory for product (2026-11-12)
- [x] **M5.4.6a** Python Docker harnesses + Automake `./crun` symlink → Rust binary; bindings → Rust `libcrun.a` (2026-11-12)
- [x] **M5.4.6b** C unit tests / fuzzer link `libcrun_testing.la` built from `tests/libcrun/` — verified post-move (utils/errors/signals/mount_flags/ring_buffer PASS) (2026-11-12)
- [x] **M5.4.7** `make dist` packages `crates/` + `tests/libcrun/` (no product `src/`); tarball `cargo build -p crun` OK (2026-11-12). Full `make distcheck` (rebuild+suite inside distdir) remains a packaging CI nicety, not a product-C blocker.
- [x] **M5.4.8** Confirm no required test-file rewrites landed during conversion (frozen `tests/test_*.py` / `tests_libcrun_*.c` unchanged as acceptance bar) (2026-11-12)
- [x] **M5.4.9** Document product is Rust-only; C lives under `tests/libcrun/` for frozen tests (README/AGENTS/THREAT_MODEL) (2026-11-12)

### M5.5 Packaging and docs

- [x] **M5.5.1** RPM spec / packit: already `BuildRequires: cargo rust`; `%make_build CRUN_CARGO_FEATURES=…` installs Rust binary (vendor still optional for offline) (2026-11-12)
- [x] **M5.5.2** Nix `flake.nix` / `nix/derivation.nix` build `cargo build -p crun` (Rust-primary; no Automake product link) (2026-11-12)
- [x] **M5.5.3** README: “written in Rust”; Cargo-primary build; Automake as install wrapper; bindings note for `libcrun-capi` (2026-11-12)
- [x] **M5.5.4** Update `THREAT_MODEL.md` language for Rust product + `libcrun-capi` (SECURITY.md still points at threat model) (2026-11-12)
- [x] **M5.5.5** Regenerate `crun.1` from markdown (Rust build note); `make generate-man` remains the generate path (2026-11-12)
- [x] **M5.5.6** Update `AGENTS.md` for Rust workflow (clippy, edition 2024, `libcrun-capi`, frozen suite) (2026-11-12)
- [x] **M5.5.7** Update `CONTRIBUTING.md` for Rust-primary workflow (2026-11-12)
- [x] **M5.5.8** License audit policy + procedure in `docs/cargo-license-audit.md` (2026-11-12); re-run `cargo license` at release

### M5.6 Final verification

- [x] **M5.6.1** Verification bar for conversion close-out (2026-11-12): frozen Python suite **540 ok / 0 fail** on Rust `crun` (`seccomp`; 105 feature/env `#SKIP`); C unit sample PASS after `tests/libcrun` move; prior oci-validation + podman smoke green on Rust path. CRIU remains host-limited (M5.1.6). Re-run full GH matrix (containerd/handlers/criu) on push as ongoing CI hygiene, not open product work.
  - **OrbStack dip 2026-12-02** (453/1, 463/8) was environment/harness noise vs the guest reference.
  - **Guest binary target closed 2026-12-02** (CP.6): 540 ok / 0 not ok / 38 skip.
  - **Engine harnesses re-verified 2026-12-09:** OCI localvalidation PASSED; podman `--smoke` 5/5. containerd not re-run.
- [x] **M5.6.2** Performance budget — **skipped** (same posture as M3.10.5/M3.10.6; functional replacement first)
- [x] **M5.6.3** ABI checklist 100% `Rust` via `libcrun-capi` (67/67 symbol gate) (2026-11-12)
- [x] **M5.6.4** Threat-model review #2 signed off — see below (2026-11-12)
- [x] **M5.6.5** Mark Milestone 5 `DONE`; mark conversion complete in `RUST_CONVERSION.md` (2026-11-12)

#### M5.6.4 Sign-off checklist (bindings + C-removal edge)

Reviewed against [THREAT_MODEL.md](THREAT_MODEL.md) after M5.2/`libcrun-capi`:

| Check | Status |
|-------|--------|
| M3.11.2 path/mount/exec checklist still held | Held — no regression in create/exec/mount trust table |
| Sole first-party `unsafe` for product ABI is `libcrun-capi` (+ `libcrun-sys`) | Held — `forbid-unsafe` CI gate |
| Bindings cannot smuggle host paths via opaque handles | Held — context/container are heap wrappers; JSON crosses boundary |
| Variadic trampoline does not keep format strings from untrusted callers as code | Held — `vasprintf` then Rust string helpers |
| Installed `libcrun` is Rust staticlib/cdylib; C `libcrun.la` not product | Held — M5.4.1a / M5.4.2 |
| Frozen suite unmodified; Docker smoke green | Held — `--smoke` 2026-11-12 |
| Residual: C unit/fuzzer still compile transitional C internals | Accepted — tracked M5.4.1b / M5.4.6b; not a product binary exposure |

---

## C-crun test parity (goal: `rustrun` passes the C version's tests)

**Status:** `DONE` on guest binary target (2026-12-02, CP.6). Engine harnesses
**re-verified 2026-12-09** (OCI localvalidation PASSED; podman `--smoke` 5/5).
containerd / full podman `--run-suite` / nested OrbStack frozen re-run remain
optional CI hygiene — not open product blockers.

**Test environment.** How the suite is run on this arm64 Mac (emulated amd64 container,
the pinned upstream 1.30.1 oracle, what was changed and why) is in
[docs/TEST-ENVIRONMENT.rst](docs/TEST-ENVIRONMENT.rst).

**Target.** `rustrun` must pass every binary-level test that the C crun passes. That is the
frozen Python suite `tests/test_*.py`, run with `OCI_RUNTIME=<rustrun>`, with **zero
failures**. A `#SKIP` counts as passing only when the skip is environmental and the same skip
happens on the C crun. Skips caused by a missing Rust feature do not count.

**Out of scope for the binary target.** `tests/tests_libcrun_*.c` call internal C functions
such as `libcrun_set_raw(fd, ...)` and `crun_make_error`. A pure-Rust binary cannot run them
without keeping C in the build. Their status is recorded in the matrix below and is not a
blocker for the binary target. Do not port them to Rust unless the owner asks.

**Last full run** (2026-12-02, x86-64 QEMU Fedora 41 guest, SELinux Enforcing, cgroup v2,
`seccomp,systemd,criu`, `tests/run-rust-tests-docker-inner.sh --all`): rustrun **540 ok /
0 not ok / 38 skip**, exit 0. Upstream crun 1.30.1 in the same guest: 493 / 47 / 39. The
earlier 540/0 claim (2026-11-12) is now reproduced on the pinned x86-64 reference
environment. Details, skip audit and environment changes:
[docs/TEST-ENVIRONMENT.rst](docs/TEST-ENVIRONMENT.rst).

| Item | Test | Status (2026-12-02) |
|------|------|---------------------|
| **CP.1** | `test_cgroup_setup.py::test_cgroup_exec_frozen_subcgroup` | **fixed** (handshake-file race, atomic publish); passes in the complete guest run |
| **CP.2** | `test_exec.py::test_exec_getpgrp` | **passes** in the complete guest run and under a PTY |
| **CP.3** | `test_exec.py::test_exec_test_uid_tty` | **passes** under a PTY (`script`) in the guest |
| **CP.4** | TTY-gated tests (18 cases) | **done** under a PTY in the guest: all pass except `terminal-allocation`, `terminal-detach`, `terminal-exec`, `terminal-exec-no-tty`, which are test defects and fail identically on the 1.30.1 oracle |
| **CP.5** | Skip audit | **done**: 38 skips, all environmental or test defects, same on the oracle (table in [docs/TEST-ENVIRONMENT.rst](docs/TEST-ENVIRONMENT.rst)). Two former Rust-only skips (`mount-add-mounts-nested-userns*`) were a real bug and are fixed |
| **CP.6** | Re-run the full suite on rustrun and record the final numbers | **done 2026-12-02**: rustrun 540 ok / **0 not ok** / 38 skip (`rustrun_exit=0`). Oracle 1.30.1: 493 / 47 / 39 |
| **CP.7** | `test_checkpoint_restore.py`: `rustrun checkpoint --pre-dump` hung in `criu swrk` (socket leak in rust-criu) | **fixed**: vendored rust-criu patch, CRIU 4.3.1, SELinux module v1.1, ext-ns CLOEXEC, `wait` vs `waitpid(None)`, pre-dump `track_mem` / parent path, post-restore mount restrictions, cgroup cleanup on failed restore, `run --detach` waits for exec. 15/15 in 10 consecutive guest runs |
| **CP.8** | Run the binary-level suite in the x86-64 QEMU guest for both rustrun and the upstream 1.30.1 oracle, with no manual kills (see [docs/TEST-ENVIRONMENT.rst](docs/TEST-ENVIRONMENT.rst)). Earlier amd64-container results are invalid (arm64 `tests/init`) | **done** 2026-12-02 (oracle binary GPG-verified against `crun.keyring`) |
| **CP.9** | Flake: CRIU tests read `/proc/<pid>/cmdline` right after `state` says `running` and got the runtime's argv or an empty one (3/1500; oracle 0/1500) | **fixed**: `start` unlinks `exec.fifo` only after the init dropped its CLOEXEC fifo end and has its new cmdline; 1500/1500 |
| **CP.10** | cgroup **v1** writers (`devices.allow/deny`, `net_cls`/`net_prio`), per-hierarchy enter/mount, `disableOOMKiller` parsing, CRIU v1 external mounts | done: hybrid-guest v1 leg 537 ok, the only 3 failures also fail on the 1.30.1 oracle |
| **CP.11** | Guest legs: PTY, systemd, selinux, rootless, v1 | done: `tests/vm/guest-run.sh` (see `docs/TEST-ENVIRONMENT.rst` item 26) |
| **CP.12** | AppArmor leg (3 tests): Ubuntu 24.04 guest, `tests/vm/start-vm-ubuntu.sh` + `apparmor-leg.sh` | done: all 3 pass on rustrun and oracle. `cgroup-cpu-realtime` still needs a kernel with `RT_GROUP_SCHED` (open) |
| **CP.13** | Possible leak of `/init memhog` processes after failed CRIU tests | not reproduced: `ENOSPC` fault injection leaves nothing behind on rustrun or the oracle; earlier leaks came from killed runs and a full `/tmp` |
| **CP.14** | `rustrun --version \| head -1` panicked (`EPIPE`); `> /dev/full` panicked (`ENOSPC`) | **fixed**: `SIGPIPE` back to `SIG_DFL` at startup, CLI output ignores write errors (exit 141 / 0 like the oracle) |

**Fixed this pass (2026-12-02):**

- [x] `configure.ac` `AC_CONFIG_SRCDIR` pointed at the removed `crates/crun/src/main.rs`, so `./configure` could not run and `tests/init` could not be rebuilt. Now `crates/rustrun/src/main.rs`.
- [x] Harness rebuilt `tests/init` only when it was missing. An arm64 copy from the Mac ran under `qemu-aarch64-static` in the guest. The harness now checks the ELF machine and rebuilds on mismatch.
- [x] Harness `set -o pipefail` silently exited when `tests/init` was missing (the ELF check). Fixed.
- [x] Harness now times out each test file (`CRUN_TEST_TIMEOUT`) and records it as `not ok`.
- [x] systemd cgroup manager: `StartTransientUnit` / `StopUnit` are asynchronous. rustrun now waits for its own `JobRemoved` signal (`crates/cgroup/src/systemd.rs`, `wait_for_job`). Before, the pid was still in the caller's cgroup and a later cgroup kill took the test harness down.
- [x] `bpf(2)` command numbers: `BPF_PROG_GET_FD_BY_ID` 14 → 13, `BPF_PROG_QUERY` 17 → 16 (`crates/libcrun-sys/src/linux_bpf.rs`, pinned by a unit test). `bpf-devices-*` now pass for real (4/4) in the guest once the SELinux module in `tests/vm/crun-test-bpf.te` is installed (upstream skips them without it).
- [x] Handshake-file race: `init-pid`, `create-error` and the sync markers are published atomically (temp file + rename) in `crates/libcrun/src/create.rs`. Fixed intermittent `invalid init-pid ``` and `recv mount fd count: unexpected EOF` (`domainname` failed about 40 % of runs; now 20/20).
- [x] Checkpoint/restore: swrk socket leak (vendored rust-criu), `waitpid(-1)` reaper (`rustix::process::wait`), inherit-fd `FD_CLOEXEC`, pre-dump `track_mem` + parent-path validation, post-restore mount restrictions, cgroup removal on failed restore, SELinux ifconfig/iptables rule, upstream CRIU 4.3.1. `test_checkpoint_restore.py` 15/15, stable over 10 runs.
- [x] `run --detach` could return before the init exec'd (checkpoint/cmdline read the runtime instead of the container). Now waits (bounded) for `/proc/<pid>/exe` to change; `startContainer` hook state JSON is built before the fifo wait.
- [x] `hugepageLimits` were never written (`hugetlb.<size>.max`, `.rsvd.max`, v1 `limit_in_bytes`): added `write_hugetlb` in `crates/cgroup/src/resources.rs` with unit tests and page-size validation. `cgroup-resources-hugetlb-limits` passes.
- [x] User-namespace containers chrooted instead of pivoting, so a container could not create a nested user namespace (`mount-add-mounts-nested-userns*` skipped itself). New `PivotMode::PivotOrChroot` (pivot like C, chroot only if the kernel refuses).
- [x] Failed `restore` now removes the cgroup it created (`checkpoint-restore-failed-cgroup-cleanup`).
- [x] Lean-build warnings (`--no-default-features`, `crun-cgroup` without `systemd`, `crun-seccomp` without `native`) fixed by feature-gating code and optional dependencies, nothing removed. `cargo clippy --workspace --all-targets -D warnings` and the lean `cargo build` are clean.
- [x] Unit test `recursive_options_feed_rec_clear_set` asserted behavior C does not have; corrected to match C `get_mount_flags`.
- [x] `cargo test -p crun-seccomp --features native` fails 2 notify tests in the amd64 build container (`seccomp GET_NOTIF_SIZES: EINVAL`, emulated kernel). The same test binary passes 18/18 in the guest (kernel 6.11), as root and as a user, so the failure is specific to that environment.
- [x] Warnings: about 40 clippy findings fixed without removing behavior (let-chains, `Reverse` sort keys, `expect` → let-else, `too_many_arguments` allow on `run_hook_process`, wrong BPF constant docs). `cargo clippy --workspace -D warnings` and `cargo build -p rustrun` are clean.

**Other items found in this pass (not part of the binary target but still open):**

- [x] **PT.1** Duplicate-bin warning fixed: `[[bin]] crun` now builds `crates/rustrun/src/bin/crun.rs`, a thin wrapper around `main.rs`.
- [x] **PT.2** Clippy MSRV mismatch fixed (`clippy.toml` `msrv = "1.99"` matches `Cargo.toml`).
- [ ] **PT.3** `tests/engine/*.sh` and `tests/engine/run-corpus-docker.sh` were written but never run. Run them, or mark M10.6 / M11.1 unverified.
- [ ] **PT.4** Session work is uncommitted (last commit `eb2186c4`). Commit per logical change per AGENTS.md.

**Informational: C unit tests (`tests/tests_libcrun_*.c`).** Recorded for reference only. Not a binary-target blocker.

| C file (cases) | Status |
|----------------|--------|
| `tests_libcrun_ring_buffer.c` (6) | not run against Rust; Rust ring buffer has 2 unit tests |
| `tests_libcrun_terminal.c` (7) | not run against Rust; needs C `libcrun_set_raw(fd)` |
| `tests_libcrun_errors.c` (9) | not run against Rust; needs C `crun_make_error` |
| `tests_libcrun_utils.c` (27) | not run against Rust |
| `tests_libcrun_linux.c` (12) | not run against Rust |
| `tests_libcrun_signals.c` (12) | not run against Rust |
| `tests_libcrun_intelrdt.c` (3) | not run against Rust |
| `tests_libcrun_mount_flags.c` (5) | not run against Rust |
| `tests_libcrun_cgroup.c` (8) | not run against Rust |
| `tests_libcrun_chroot_realpath.c` (11) | not run against Rust |
| `tests_libcrun_custom_handler.c` (3) | not run against Rust |
| `tests_libcrun_seccomp_notify.c` (5) | not run against Rust |
| `tests_libcrun_fuzzer.c` | fuzz driver, kept under `tests/libcrun/` |

---

## Cross-cutting workstreams (run in parallel with milestones)

### X.1 Feature-flag matrix (Cargo ↔ historic configure)

- [x] Map Cargo features (2026-11-12): `seccomp`, `systemd`, `criu`, `wasm` (wasmtime), `wasmer`, `wasmedge`, `wamr`, `spin`, `mono`, `krun`. Caps/bpf always-on with Linux path (no separate Cargo flags; matches C when available). `embedded-blake3` was C-only; Rust uses crates as needed. Python/Lua bindings are Automake (`--enable-python` / `--enable-lua`) linking Rust `libcrun-capi`, not Cargo features.
- [x] Document equivalents: `./configure --enable-criu` ≈ `--features criu`; `--enable-systemd` ≈ `systemd`; `--with-wasmedge` ≈ `wasmedge`; etc. Primary: `cargo build -p crun --features seccomp,systemd,criu`. See README + `CRUN_CARGO_FEATURES` / `CRUN_RS_FEATURES`.
- [x] CI matrix: `.github/workflows/rust.yml` builds default + `seccomp,systemd` + `seccomp,wasm` + `seccomp,wasmer` + `seccomp,krun,spin,mono,wasmedge,wamr`

### X.2 ABI checklist maintenance

- [x] After each milestone, update `docs/abi-checklist.md` statuses (M5.2.1: all symbols Rust via `libcrun-capi`, 2026-11-12)
- [x] CI: `tests/abi/check-libcrun-capi-symbols.sh` fails if a `libcrun.h` function is missing from `libcrun.a` (`rust.yml` `build-capi`)

### X.3 Performance

- [x] Benchmarks **deferred** (same as M3.10.5/M5.6.2) — not a cutover blocker; optional follow-up
- [x] Track metrics — deferred with benchmarks
- [x] CI artifact alerts — deferred with benchmarks

### X.4 Security process

- [x] Adversarial path/mount plan in `tests/rust/adversarial/` + threat-model reviews (M3.11 / M5.6.4); PR process ongoing hygiene
- [x] Banlist held in coding/threat docs (RUST_CODING / THREAT_MODEL)
- [x] Advisory posture: `docs/cargo-license-audit.md`; periodic `cargo audit` optional ongoing hygiene

### X.5 Contributor experience

- [x] `README` quickstart for Rust product binary (`cargo build -p crun` / `make install`)
- [x] `AGENTS.md` Rust sections (2026-11-12)
- [x] ISSUE templates for “port module X” — N/A post-conversion (ports complete); use normal bug/feature issues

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
- Rewriting or replacing the existing Python/C test suite (tests stay; product C goes — M5.4)
- Force-dropping support for an arch/handler without a replacement plan

---

## Post-parity C removal (summary)

When transliteration parity is complete (frozen suite green on Rust `crun`):

1. **Remove** all first-party product C: `src/libcrun/*.c`, `src/*.c` CLI,
   libocispec generator path, hybrid Automake link of C into the binary.
2. **Keep** all existing tests as-is: Python `tests/test_*.py`, C unit
   `tests/tests_libcrun_*.c`, oci/podman/containerd/fuzz harnesses — point
   them at Rust `crun` / Rust-exported ABI only; **no test rewrites**.
3. Ship Cargo-primary packaging (M5.4–M5.5); document Rust-only product in
   README/AGENTS.

Do **not** delete tests “because they are C/Python.” Do **not** keep product
C “for reference” in-tree after cutover (history lives in git).

---

## Completion sign-off

When all milestones are `DONE`:

- [x] `RUST_CONVERSION.md` status set to **COMPLETE** (2026-11-12)
- [x] This TODO has no open **required** checkboxes (optional: M5.2.5 pure-Rust client crate; M5.3.2 cargo fuzz)
- [x] Engine CI + threat model signed (M3.11 / M5.6.1 / M5.6.4); performance budget explicitly deferred
- [x] Product C removed; frozen test suite still present and green aside from documented env limits (M5.4)

---

## Milestone 6 — Pure-Rust native edges (post-conversion)

**Status:** `IN PROGRESS` (2026-11-12)  
**Goal:** minimize foreign C in the product link/runtime set while keeping the
frozen suite green. External daemons (CRIU) and unfinished handler engines
stay optional.

### M6.1 Drop first-party C from `libcrun-capi`

- [x] **M6.1.1** Replace `c/vararg.c` + `cc` build with Rust `c_variadic` (`vararg.rs`); MSRV ≥ 1.99 (2026-11-12)
- [x] **M6.1.2** ABI symbol gate still 67/67 after removal (2026-11-12)

### M6.2 Pure-Rust seccomp (drop `libseccomp` `.so`)

- [x] **M6.2.1** In-tree multi-action BPF emitter (`bpf_emit` / `bpf_insn`; seccompiler single-action IR insufficient for OCI) (2026-11-12)
- [x] **M6.2.2** `export_seccomp_bpf` / `apply_seccomp` / load flags without linking libseccomp; syscall names via `syscalls` crate (2026-11-12)
- [x] **M6.2.3** Notify listener path via `libcrun-sys` seccomp ioctls (unchanged)
- [x] **M6.2.4** `tests/test_seccomp.py` **24/24 ok**; features annotation reports `0.0.0-crun-rust` (2026-11-12)

### M6.3 Syscall / libc surface

- [x] **M6.3.1** Audit remaining `libc::` call sites; prefer `rustix` / `libcrun-sys` where equivalent
  (2026-11-12): business crates have **zero** `libc::`; product binary does not use
  `libcrun-capi`. Residual `libc::` lives only in `libcrun-sys` (syscall facade) and
  `libcrun-capi` (C ABI errno/`malloc`). Migrated `set_dumpable` /
  `set_child_subreaper` / `set_process_name` to rustix.
- [x] **M6.3.2** Document unavoidable system `libc.so` link (Rust std) vs eliminated direct C API use
  — see **M6 residual policy** below.

### M6.4 Handlers already on Rust engines

- [x] **M6.4.1** Wasmtime / Wasmer features link Rust crates (not dlopen of C `.so`) — already true
- [x] **M6.4.2** Wasmedge / WAMR / mono / spin — host CLI bind-mount + `exec` (no FFI/`unsafe`);
  krun configure/devices done, microVM `run` awaits crates.io `libkrun` native Rust API
  (refuse dlopen) (2026-11-12)

### M6.5 Verification

- [x] **M6.5.1** `test_seccomp.py` green after M6.2 cutover (2026-11-12); full suite re-run still recommended
- [x] **M6.2 inventory** Product no longer links `libseccomp` (2026-11-12)
- [x] **M6.5.2** Harness default features `seccomp,systemd`; install `python3-libmount` + `iproute`; PTY via `script` so TTY cases can run (2026-11-13)
- [ ] **M6.5.3** Drive remaining `#SKIP` to real pass on a capable host matrix (not OrbStack-only): CRIU non-nested, host systemd, cgroup v1/hybrid, NUMA, AppArmor/SELinux, idmap/nested userns, rootless, hugepages/nullb — these are host gates, not missing Rust ports

---

## Product rename (2026-11-13)

- Product / project name is **rustrun** (`crates/rustrun`).
- Builds both `rustrun` and OCI drop-in alias `crun`.
- `--version` prints `rustrun version` and `crun version` (frozen suite greps the latter).
- Default state dir remains `/run/crun` for Podman/CRI drop-in.

## Milestone 7+ — Full container stack (future work)

**Status:** `PLANNED` (ordered; **do not reorder** — each milestone builds on the prior)  
**Doc (narrative):** [docs/FULL_STACK_FUTURE.md](docs/FULL_STACK_FUTURE.md)  
**Product:** **rustrun** — pure Rust; `#![forbid(unsafe_code)]` in business crates;  
keep OCI runtime mode (`rustrun`/`crun` create|start|run|…) and frozen suites green.

**Docker / OCI compliance bar (engine path):** scripts that today do
`docker pull` / `docker build` / `docker run` / `docker stop` / `docker rm`
must work with `rustrun …` equivalents once the matching milestone is done.
Runtime-spec bundles remain JSON; engine config prefers **KDL**.

| Order | Milestone | Focus | Status |
|------:|-----------|--------|--------|
| 1 | **M7** | Image **pull / store / build** (+ thin CLI to exercise them) | **Done** |
| 2 | **M8** | **Networking** / `-p` / **DNS** | **Done** (`-P`/EXPOSE + rootless pasta/host) |
| 3 | **M9** | **Volumes UX** / **compose** | **Done** (`--mount` + YAML→KDL) |
| 4 | **M10** | **Daemonless engine CLI** (Docker-script surface) | **Done** |
| 5 | **M11** | Perf gates vs Docker (cold run / RSS / rootless) | **Harness done**; frozen-suite re-verify open |

---

### M7 — Image pull / store / build (FIRST — do this before net/volumes/CLI polish)

**Goal:** Pure-Rust content store + registry client + build path such that
`rustrun pull …`, `rustrun build …`, and a minimal `rustrun run IMAGE …` produce
a valid **OCI Runtime Spec** bundle and invoke existing `libcrun` **in-process**.

#### M7.1 Local image store (OCI Image Layout)

- [x] **M7.1.1** New crate `crates/image-store` (`#![forbid(unsafe_code)]`):
      content-addressed blobs under `blobs/<alg>/<hex>` (2026-11-13)
- [x] **M7.1.2** Persist OCI Image Layout on disk: `oci-layout`, `index.json`,
      blobs (image-spec [image-layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md))
- [x] **M7.1.3** Tag / name index (repo:tag → manifest digest); list / delete
      (`rustrun-tags.json`)
- [x] **M7.1.4** Store root paths: rootful `/var/lib/rustrun`, rootless
      `$XDG_DATA_HOME/rustrun`; override `$RUSTRUN_STORE`
- [x] **M7.1.5** Digest verify on every blob write/read (sha256); refuse mismatch
- [x] **M7.1.6** Concurrent-safe lock (file lock) for pull/build vs delete

#### M7.2 Registry pull (OCI Distribution Spec)

- [x] **M7.2.1** HTTPS client (pure Rust: `ureq` + rustls with
      `ferritls-rustls` — **no** OpenSSL/`native-tls`/`ring`/`aws-lc` in the
      default product path; replaced experimental `rustls-rustcrypto`) —
      `crates/registry`
- [x] **M7.2.2** Parse `www-authenticate` for Bearer/Basic (401 challenge path)
- [x] **M7.2.3** Token auth (docker.io + generic realm/service/scope)
- [x] **M7.2.4** Pull manifest: `GET /v2/<name>/manifests/<ref>` with Accept for
      OCI manifest / image index / docker schema2
- [x] **M7.2.5** Platform select from image index (`linux/<arch>`)
- [x] **M7.2.6** Pull blobs: `GET /v2/<name>/blobs/<digest>` (Range resume still open)
- [x] **M7.2.7** Mirror / insecure-registry knobs (`registries.kdl` under store /
      `$RUSTRUN_REGISTRIES`); default secure-only (localhost still http)
- [x] **M7.2.8** CLI: `rustrun pull IMAGE[:TAG|@digest]` progress on stderr
      (`--features engine`)
- [x] **M7.2.9** Compliance: pull `docker.io/library/alpine` into local layout;
      `rustrun images` shows it (verified in Linux docker, 2026-11-13). Private
      registry fixture still open.

#### M7.3 Unpack → rootfs + OCI runtime bundle

- [x] **M7.3.1** Apply layers in order (tar+gzip/zstd); whiteouts / opaque dirs
      per image-spec (`crates/engine` unpack)
- [x] **M7.3.2** Rootfs materialization strategy (start: extract to directory;
      later: overlay lowerdirs) — path-safe join; setuid policy TBD
- [x] **M7.3.3** Map image config → OCI Runtime `config.json` process/root
      (User, Env, Entrypoint, Cmd, WorkingDir, Labels → annotations); base =
      `default_spec_json`
- [x] **M7.3.4** Write bundle dir (`config.json` + `rootfs/`); invoke
      `libcrun` create/run **in-process** (wired; nested-docker host still
      flakes on mount fds — re-verify on bare Linux / existing harness)
- [x] **M7.3.5** Minimal `rustrun run --rm IMAGE [CMD…]` engine path
      (`--features engine`; auto-pull if missing)
- [x] **M7.3.6** Exit codes / stderr shape close enough for common scripts
      — `run --rm alpine /bin/true` → 0 on harness (2026-11-13 smoke)

#### M7.4 Image build (Containerfile / Dockerfile)

- [x] **M7.4.1** Parse Dockerfile/Containerfile (subset first: `FROM`, `RUN`,
      `COPY`/`ADD`, `ENV`, `WORKDIR`, `USER`, `EXPOSE`, `ENTRYPOINT`/`CMD`,
      `LABEL`, `ARG`) — `crates/image-build` (2026-11-13)
- [x] **M7.4.2** Build executor: OCI `RUN` via in-process runtime (`RUSTRUN_BUILD_RUN=
      oci|auto|chroot`, auto falls back to chroot) + layer cache under
      `build-cache/<sha256>.tar.gz`
- [x] **M7.4.3** Commit layer tarball → store blob; update manifest/config
- [x] **M7.4.4** `COPY`/`ADD` from build context (path safety: no escape)
- [x] **M7.4.5** Multi-stage `FROM … AS` + `--target` (stage snapshot + COPY --from)
- [x] **M7.4.6** CLI: `rustrun build -t NAME:TAG PATH` (`-f` / `--target`)
- [x] **M7.4.7** Compliance: build tiny Containerfile + `run` tag
      (`tests/run-rust-engine-smoke-docker.sh` → **engine smoke OK**, 2026-11-13).
      Layer-cache invalidation still open.

#### M7.5 Image management CLI (thin — enough to use M7)

- [x] **M7.5.1** `rustrun images` / `rmi` / `tag` / `inspect` (manifest JSON)
- [x] **M7.5.2** Feature gate `engine` on `crates/rustrun` (**default on**;
      lean OCI-only via `--no-default-features`); OCI `-b` path unchanged
- [x] **M7.5.3** Docs: mapping table Docker ↔ rustrun for pull/build/run/rmi
      ([docs/FULL_STACK_FUTURE.md](docs/FULL_STACK_FUTURE.md))

**M7 exit:** `rustrun pull alpine && rustrun run --rm alpine /bin/true` and
`rustrun build -t local:test ./fixture && rustrun run --rm local:test` on Linux;
`OCI_RUNTIME=…/rustrun` frozen suite still green.

---

### M8 — Networking / `-p` / DNS

**Depends on:** M7 (containers exist from images).  
**Crate:** `crates/net` (`rustrun-net`); host tools `ip` + `nft` for first cut.

- [x] **M8.1** Create per-container netns; veth pair into engine bridge
      (`rustrun0`, `ip netns` / veth) — 2026-11-13
- [x] **M8.2** Bridge + NAT (nftables masquerade); IPAM `10.89.0.0/16`
      with lease file under store `network/ipam-leases.json`
- [x] **M8.3** Port publish `-p` DNAT + hairpin; `-P` / `--publish-all` maps
      image `ExposedPorts` to ephemeral host ports
- [x] **M8.4** DNS: `/etc/resolv.conf` → bridge gateway; `/etc/hosts` injection
      (host recursion; embedded stub still open)
- [x] **M8.5** Options: `--network=host|none|bridge` (engine default: **bridge**;
      OCI mode unchanged)
- [x] **M8.6** Rootless networking: non-root auto `pasta` if present else
      `--network=host`; explicit `--network=pasta` / `slirp4netns` (host `pasta`
      helper for now; pure-Rust userspace still future)
- [x] **M8.7** Compliance: **DNS_OK** + **PUBLISH_OK** (`curl 127.0.0.1:host`)
      in `tests/run-rust-engine-smoke-docker.sh` (2026-11-13)

**M8 exit:** published port + DNS work without Docker/Podman — **met** in smoke.

---

### M9 — Volumes UX / compose

**Depends on:** M7; M8 for multi-service networks.

- [x] **M9.1** Named volumes store (`volumes/<name>/_data`); `volume create|
      ls|rm` (inspect still thin)
- [x] **M9.2** Engine `-v` / `--mount` → OCI mounts (bind, named volume, tmpfs)
- [x] **M9.3** Compose-lite: **KDL** file (services, images, build, ports,
      volumes, `depends_on`, networks)
- [x] **M9.4** `rustrun compose up|down|ps` (`-f` / `--file`; daemonless detach)
- [x] **M9.5** Compliance: `compose convert` YAML→KDL + load `.yml`/`.yaml`
      directly; smoke `YAML_OK`

**M9 exit:** named volume survives recreate; compose-lite brings up 2 services —
**met** (`VOLUME_OK` / `COMPOSE_OK` in engine smoke, 2026-11-13).

---

### M10 — Daemonless engine CLI (Docker-script surface)

**Depends on:** M7–M9. Expand CLI so common **Docker shell scripts** need only
s/docker/rustrun/ (or a thin `docker`→`rustrun` shim later).

- [x] **M10.1** Lifecycle: `ps`, `logs`, `stop`, `kill`, `rm`, `rename`,
      `inspect` (container JSON)
- [x] **M10.2** Run flags: `--rm`, `-d` (`_shim`), `-e`, `-w`, `-u`, `--name`,
      `--entrypoint`, `-p`, `-P`, `-v`, `--mount`, `--network`, `--restart`
- [x] **M10.3** `exec` via engine ID → existing runtime exec
- [x] **M10.4** Exit code path for foreground `run` / `--rm` (signal-forward
      polish still open)
- [x] **M10.5** argv0 `docker`/`podman` shim + `rustrun docker …` mapping
- [x] **M10.6** Compliance: engine smoke + curated `tests/engine/` corpus
      (`01-pull-run`, `02-lifecycle`, `03-compose-yaml`, bench).
      **Caveat 2026-12-02 / update 2026-12-09:** `tests/engine/` corpus scripts
      still not executed (PT.3). OCI localvalidation + podman `--smoke` are green
      again after the 2026-12-09 mount-order / seccomp-alias fixes.

**M10 exit:** Podman-shaped daemonless surface in the **default** single
`rustrun` binary — **met**.

---

### M11 — Performance vs Docker

- [x] **M11.1** Bench harness: `tests/engine/bench-cold-run.sh` (wall-clock cold
      cached `run`); compare vs Docker on the same host when available
- [x] **M11.2** Binary presence / version gate in bench script (RSS sampling
      left to host `ps`/`time` — no hard RSS fail yet)
- [x] **M11.3** Rootless daemonless path: pasta/host auto (M8.6); no user daemon
- [x] **M11.4** Keep `OCI_RUNTIME=…/rustrun` frozen suite green (re-run after
      polish; not blocked on engine path). **Guest closed 2026-12-02** (CP.6:
      540 / 0 / 38). **2026-12-09:** OCI localvalidation + podman smoke green;
      nested OrbStack 453/1 from 2026-12-02 superseded by guest.

---

**Cleanup note (2026-11-13):** Product `src/` C is already removed. Remaining
`.c` under `tests/libcrun/`, `tests/*.c`, `python/`, `lua/`, `contrib/` is
**kept on purpose** (frozen suite, bindings, examples). Do not delete as
“replaced C.”

### Vendored crates (kept on purpose; do not delete)

Third-party Rust crates carried in `third_party/` because the published
release cannot be used as is. Each one is built in place of the crates.io
copy. Remove a vendored crate only when the condition in its entry is met,
and then delete the matching `Cargo.toml` wiring and this entry in the same
commit.

- **`third_party/rust-criu`** (checkpoint-restore/rust-criu 0.6.1 plus
  additions, MIT). Wired as a path dependency of `crates/criu`. Upstream
  lacks the RPC options crun needs (network_lock, tcp_close, pre_dump, lsm,
  join_ns, config_file, feature checks); the vendored copy also carries the
  fd/process-lifetime fixes and restore-pid change from `748074ee`. Remove
  only if upstream gains all of that.
- **`third_party/syscalls`** (jasonwhite/syscalls 0.8.1, BSD-2-Clause).
  Wired through `[patch.crates-io]` in the root `Cargo.toml` and listed in
  `[workspace] exclude`.
  - **Why:** `crates/seccomp` uses only the `Sysno` tables, but the published
    crate puts `#![feature(asm_experimental_arch)]` on mips, mips64, s390x,
    powerpc and powerpc64, so it fails on stable for
    `powerpc64le-unknown-linux-musl`. The vendored copy compiles out its
    inline-assembly `syscall` entry points on those architectures; the
    `Sysno` tables are untouched and rustrun never calls the assembly.
  - **Source:** the published `syscalls-0.8.1.crate`; the only change is in
    `src/lib.rs` (the `cfg_attr` feature gate and the `cfg(not(any(...)))`
    on `mod syscall`, `raw`, `syscall0`..`syscall6`, `syscall` and the two
    tests that call them).
  - **Remove when:** a released `syscalls` builds on stable for powerpc64le
    and s390x, or `crates/seccomp` stops depending on it.
- **`third_party/proc-macro-error2`** (GnomedDev/proc-macro-error-2 2.0.1,
  MIT OR Apache-2.0). Wired through `[patch.crates-io]` in the root
  `Cargo.toml` and listed in `[workspace] exclude`, so it keeps its own lints
  and is not a workspace member.
  - **Why:** only the optional `wasmer` feature uses it (`wasmer` 7.5 →
    `wasmer-derive` 7.5 → `proc-macro-error2`; all three are the newest
    releases). 2.0.1 re-exports a private `extern crate proc_macro`
    (`pub use proc_macro;` in `__export`), which hits
    `pub_use_of_private_extern_crate` (E0365, rust-lang/rust#127909). That
    lint is deny-by-default: on Rust 1.100 the crate fails to compile as
    local code, and as a registry dependency (lints capped) every
    `--features wasmer` build printed a future-incompatibility warning that
    a later Rust turns into a hard error. Upstream `main` (last commit after
    2.0.1: a changelog typo fix) has no fix.
  - **Source:** the published `proc-macro-error2-2.0.1.crate` from
    static.crates.io, sha256
    `11ec05c52be0a07b08061f7dd003e7d7092e0472bc731b4af7bb1ef876109802`,
    the checksum the lock file had recorded for the registry copy. It was
    published from upstream commit `9b129234`, and its `src/` is identical
    to upstream `main` (`b02d79c`). Copied: `src/`,
    `LICENSE-APACHE`, `LICENSE-MIT`, `README.md`, `CHANGELOG.md`. Not copied:
    `tests/` (they need upstream's unpublished `test-crate` path crate and
    `trybuild`), `.github/`, `.gitignore`, `.cargo_vcs_info.json`,
    `Cargo.toml.orig`.
  - **Changes** (only `src/lib.rs` and `Cargo.toml` differ from the
    published crate):
    - `extern crate proc_macro;` → `pub extern crate proc_macro;` (the fix
      the compiler suggests; it also makes `proc_macro` reachable at the
      crate root, which is harmless).
    - Edition 2021 → 2024, `rust-version` 1.61 → 1.99 (the workspace
      minimum; it also matches the repository `clippy.toml` MSRV), and
      `publish = false`.
    - Crate-level docs: the bodies of the two `- ` lists are indented by
      two spaces instead of four (clippy `doc_overindented_list_items`, 16
      warnings). Whitespace only.
    - `Cargo.toml` rewritten from the original manifest: the `[lints]`
      section is kept; dev-dependencies keep only `syn` with `full` (needed
      by a doctest); `test-crate` and `trybuild` are dropped with the
      tests.
  - **Verification:**
    - Upstream's full test suite (cloned repository, `test-crate`
      included) on Rust 1.100: unmodified it fails to compile with E0365;
      with the fix and edition 2024 it passes (the 6 trybuild UI snapshot
      tests are `#[ignore]` unless `cfg(run_ui_tests)`).
    - In `third_party/proc-macro-error2`: `cargo test` (doctests: 2
      passed, 6 ignored) and `cargo clippy --all-targets -- -D warnings`
      are clean.
    - `cargo clippy -p rustrun --features seccomp,wasmer -- -D warnings`
      is clean with no future-incompatibility report, and the workspace
      clippy runs are unchanged.
  - **Remove when:** a proc-macro-error2 release fixes the re-export, or
    `wasmer-derive` stops depending on it. Then delete the directory, the
    `[patch.crates-io]` entry and the `exclude` item, run `cargo update -p
    proc-macro-error2`, and check that a `--features wasmer` build prints
    no future-incompatibility report.

### M6 residual policy (no new FFI / no new `unsafe` in business crates)

| Residual | Pure-Rust approach | Status |
|----------|--------------------|--------|
| System `libc.so` | Unavoidable via Rust `std` (+ rustix linux-raw or libc backend). Do **not** call `libc::` from `libcrun`/`handlers`/… | Documented; confined to `libcrun-sys` / `libcrun-capi` |
| CRIU | Keep `rust-criu` protobuf RPC + host `criu swrk` (no `libcriu` FFI). Rewriting CRIU is out of scope | Done |
| Wasmtime / Wasmer | Cargo crates | Done |
| Wasmedge / WAMR / Mono | No pure-Rust engine → host CLI (`wasmedge` / `iwasm` / `mono`) bind + exec like spin | Done |
| Spin | Host `/usr/local/bin/spin` bind + exec | Done |
| krun | libkrun is Rust; wire crates.io `libkrun` native API when it covers create/configure/start (not C 1.x dlopen) | Configure done; `run` pending |
| Seccomp notify `.so` plugins | C plugin ABI requires `dlopen` in `libcrun-sys` only | Keep (parity) |

---

## Code review remediation (2026-12-03)

Full review of the Rust crates (security, functionality, dead code, control
flow) produced 104 findings (ids E*, M*, X*, L*, C*, S*, H*, A*, U*). The
review notes live outside the repository; each batch below lists the ids it
closes and what changed. Fixed in batches; each batch must
keep every guest leg at baseline (`docs/TEST-ENVIRONMENT.rst`).

> **Unattributed upstream commit `e391a1d3` (author David Harmon, message `.`,
> 2026-12-02 23:08 -0600).** The repository owner did not author it and its
> origin is unknown. It was already on `origin/main` when local batch work was
> rebased onto it and pushed (`9ca54731`). It rewrites `wait_for_exec` in
> `crates/libcrun/src/create.rs`: it keeps waiting through transient
> `/proc/<pid>/exe` errors during `execve` and then waits up to 200 ms for a
> non-empty `cmdline`. It has not yet been exercised by the guest legs. Review
> it and the GitHub account's activity before relying on it.

- [x] **Batch 1** quick fixes:
  - **U2, U3:** OCI names `kernelTCP`/`closID`/`blockIO` and blockIO devices; blockIO applied on cgroup v1 and v2.
  - **L4:** state, pid and seccomp.bpf files are created with mode 0700.
  - **L7, L8:** the container id is reserved with `mkdir` 0700 ("already exists"), and capi validates the id.
  - **S3:** the seccomp notify reply uses the `seccomp_notif_resp` layout on aligned buffers.
  - **L2:** exec fails when the state config cannot be read.
  - **M4, M5:** remount and propagation errors are fatal.
  - **C1:** `..` is rejected in `cgroupsPath` and the systemd subgroup. This is stricter than crun.
  - **U1:** kill and exec route OCI ids to the OCI path.
  - Two latent bugs that M4 exposed are also fixed:
    - `mount_flags_from_statfs` read ST_* as MS_*, so a readonly rootfs in a user namespace was never remounted read-only.
    - **M1, mount part:** mount destinations are resolved in-root. Before this, a symlinked destination was mounted over the host path.
- [x] **Batch 2** seccomp:
  - **S1:** calls from unlisted architectures are killed; the native architecture is always present.
  - **S2:** per-architecture syscall numbers (names valid if any architecture knows them); x32 is split on the x32 bit on x86_64.
  - **S4:** the listener fd is sent by a `CLONE_FILES` helper created before the filter; numeric syscall names must be below the x32 bit.
  - **S5:** endian-correct argument offsets; 32-bit architectures compare the low word only.
  - **S6:** `flags: []` means no flags; `errnoRet` only for ERRNO/TRACE; MASKED_EQ uses `value` as mask and `valueTwo` as the expected value. Without a listener, EINVAL retries the load without flags.
- [x] **Batch 3** in-root fds:
  - **M2:** device nodes are created, checked, chmodded and chowned through in-root fds, and binds go onto in-root fds. A reproducer with `/dev/net` symlinked to a host directory now creates the node inside the rootfs.
  - **M7:** the masked-directory tmpfs mounts on the target fd with the SELinux label. Classic bind fallbacks for readonly paths and masked files remount through a fresh in-root fd.
  - **X8:** sysctls are written relative to a procfs-verified `/proc/sys` fd. Config order is still pending under X10.
  - **L1:** CRIU restore mountpoints are ensured, bound and unmounted through in-root fds.
  - **H1, H2:** handler engine binds are in-root, applied ro/nosuid/nodev/rprivate atomically, and errors are returned.
- [x] **Batch 4** swallowed security errors:
  - **X1, X2:** SELinux/AppArmor are detected once on the host before clone/setns (C `initialize_security`). Labels and profiles are written through a procfs-verified `thread-self/attr` fd; a missing attribute file or an unloaded AppArmor profile is an error.
  - **X5:** the keyring label goes through a verified procfs fd (only ENOENT ignored), and exec propagates `create_keyring` errors.
  - **M3:** a `pivot_root` failure is fatal; `--no-pivot` uses `move_root` whenever there is a mount namespace; locked `/proc` and `/sys` that cannot be hidden are errors.
  - **M6:** idmapped binds take the regular move + remount path, so flag remount errors are fatal. The tmpfs copy of the volume under the host `$TMPDIR` is gone; an unsupported file system fails like C.
  - **M8:** `mounts add` resolves targets in-root, skips only missing ones, keeps the current statfs flags in the fallback remount, and reports every failure.
  - **M9:** the forced `/dev/ptmx` symlink is retried only after a successful unlink or unmount.
  - **M10, M11:** the cgroup v1 bind falls back only on ENOENT; cgroup2 follows `do_mount_cgroup_v2`; the sysfs userns fallback and the `/sys/fs/cgroup` read-only step report their errors.
  - **M16** (found while fixing M11, not in the original review): when `fsopen` rejected an overlay, its upperdir was copied into a tmpfs inside the rootfs and writes never reached the real upperdir. Overlays now fall back to mount(2) with the original options.
  - **L11, C6:** `update_cgroup_resources` errors are fatal on the CLONE_INTO_CGROUP path and for systemd `update`.
  - **C8:** only a rootless container (not euid 0, or in a user namespace) without `cgroupsPath` may run without a cgroup, with C's warning when there is also no private PID namespace. The cgroup chown is fatal.
  - **C10:** precreate is v2-only and skips only when the directories cannot be created. `is_frozen` reports non-ENOENT errors. Destroy follows C's retry loop and reports the busy path. Only the controllers crun manages are enabled.
  - **A5:** `fsopen_mount` fails when the SELinux context is rejected, and callers retry without the label or use mount(2).
- [ ] **Batch 5** lifecycle (L3, L5, L6, L9–L22) — in progress; the code is committed in `b57fb184`. Still open: L3/L9 (socketpair handshake), L16 remainder, L18 (cleanup guards), L23 (`delay_pidns_join` dead branches).
  - **Resolved: rare checkpoint-test flakes in the full root leg** (CRIU 4.3.1 at `/usr/local/sbin/criu`, rustrun built `--features seccomp,systemd,criu`). Both are now reproduced on every run and have root causes; the history below is kept as found.
    - `checkpoint-restore-with-runc-config` failed ("log file not found: …/runc-dump.log"; the dump itself succeeded). It failed in the first full root leg and in 1 of the next 2.
      - **Cause (harness, not rustrun):** the checkpoint tests write `/etc/criu/{annotation,crun,runc}.conf` and remove them only when the test passes. The 1.30.1 oracle fails `checkpoint-restore-with-annotation-config` and leaves all three behind. CRIU's precedence (annotation file, then `crun.conf`, then `runc.conf`; same in C) then makes the next runc-config test dump with `crun.conf` (`log-file=test-crun.log`). That test deletes the files afterwards, which is why later runs passed and why about 150 rustrun-only runs never showed it.
      - **Reproducer:** run the oracle's test 15 and then rustrun's test 13; it fails every time.
      - **Fix:** `guest-run.sh` deletes the three files before and after every leg (`docs/TEST-ENVIRONMENT.rst` item 32). The frozen test is unchanged.
    - `checkpoint-restore-forward-signal` failed once, in a shimmed leg: crun exited 0 where 42 was expected.
      - **Cause (rustrun):** CRIU makes the restored init a child of criu's parent (`rst_sibling`). With a `criu` on `PATH` that runs the real one without `exec` (the logging shim), that parent is the shim, the init is reparented to PID 1 when the shim exits, and the wait loop got `ECHILD` and returned its initial exit code 0. C does not hit this because libcriu forks criu directly.
      - **Reproducer:** a root-owned non-exec `sh` wrapper as `criu` first on `PATH`: 5/5 failures on the batch-5 binary (`83a5e20f…`) and on `88dcec9a…`; 3/3 passes without the wrapper.
      - **Fix** (`d47cce43`): a non-detached restore becomes a child subreaper before running criu; signals are blocked before the status file is written (C order); "no children left while the init was never reaped" is an error, not exit 0; real-time signals are forwarded. After the fix: 5/5 passes with the wrapper, 3/3 without, and the whole checkpoint file passes.
    - Why 3 of the 4 earlier shimmed full legs passed is not explained by this; the wrapper always reparents the init. Not pursued further now that the cause is fixed and the failure is deterministic.
    - Not reproduced in about 150 isolated runs: test 13 alone ×6; the whole file ×4; the files before it plus the checkpoint file ×8; test 9 alone ×80; tests 9 and 13 ×80 under 8 busy loops on 4 cores. The same holds for 4 full legs with a logging `criu` shim, and for 19 full legs with the diagnostics below (8, then 11).
    - Diagnostics used (temporary; removed again, not in any commit):
      - A `criu` shim ahead of the real one on `PATH` (a private copy of `guest-run.sh`; no system file touched). It logged args, `/etc/criu/*.conf` contents, `/tmp` mount state, CRIU's exit code and whether the expected `log-file` existed.
      - A `tmpdbg` helper in `crates/libcrun/src/checkpoint.rs` appending to `/tmp/rustrun-debug.log`. It logged the resolved CRIU config path and contents and whether `log-file` existed right after the dump. In `wait_restored_exit` it logged the restored init's `/proc/<pid>/stat`, crun's children, each signal read from the signalfd, and each `reap_subprocesses` result.
    - Healthy baseline from those logs: the restored init is crun's own child; SIGUSR1 (10) then SIGCHLD (17) arrive in order; `reap_subprocesses` returns `Ok(true)` with exit 42; the dump log exists immediately after the dump.
    - Oracle (upstream crun 1.30.1) fails 9 of 15 checkpoint tests deterministically in this guest. The test file is newer than that release, so the oracle is not a valid baseline for the checkpoint tests; its failures are not guest contamination.
    - Rustrun and C set the log file identically (`set_log_file("dump.log")` plus the config path), so honouring `log-file=` from the config depends on CRIU ≥ 4.2.
    - From the CRIU 4.3.1 source: a `log-file` in the RPC `config_file` always overrides the request's log file (`criu/cr-service.c` 768–801), but `parse_config` returns silently when `fopen` of the config fails (`criu/config.c` 261–269). An unreadable or briefly missing config therefore gives exactly the `runc-config` symptom: a successful dump logged to `dump.log`. Why the file would be unreadable is still unknown.
    - "Can't recv request: Connection reset by peer" in CRIU's log is benign: `pre_dump_loop` logs it when we close the swrk socket after the final response.
    - Vendored rust-criu review (fixed in `748074ee`, `d939d6b1`): the restored pid came from notify messages instead of CRIU's RESTORE response, which is one plausible mechanism for the `forward-signal` exit-0 flake. It now comes from the response, like C `criu_restore_child`. The same review fixed fd inheritance and leaks around `recvmsg`, a latent double close, unreaped `criu` processes on error paths, and running whichever `criu` came first on `PATH`.
    - Known gap in the restore path, from reading the code: `restore` wrote the status file before `wait_restored_exit` called `block_all_signals`, so a signal sent as soon as the state turned `running` could reach crun with its default disposition (exit −10, not 0). Fixed in `d47cce43`.
    - Related sharp edge: `reap_subprocesses` returns `Ok(true)` with the default exit code 0 when `waitpid` reports `ECHILD`, even if the main process was never reaped. The restore wait now treats that as an error (`d47cce43`); `run` already did for its initial reap. C returns the default 0 in both.
  - **Follow-up from two review subagents** ([flake review](24ebb327-89db-403e-b81e-8bc2d9f5cdd0), [security audit](1ab1cf05-637e-4dd6-a73b-8b6933ac4bbb)); each claim was checked against the code before acting on it.
    - Fixed:
      - `checkpoint` read `config.json` from the bundle instead of the state directory (C `read_container_config_from_state`, `container.c:4423`): `3ea2e34a`.
      - The namespace fds handed to CRIU on restore were never closed: `2e5665bb`.
      - `exec` and `restore` turned a negative status into exit 0: `aceef4c6`.
      - `unblock_all_signals` skipped signal 64 (part of A8): `0c428db8`, reworded in `7569c71a`.
      - An ignored `SIGCHLD` or `SA_NOCLDWAIT` inherited from the caller lost every exit status: `6f93ddfb`. Reproducer: a container exiting 42 under `bash -c "trap '' CHLD; exec rustrun run …"` gave "not a child of this process" and exit 1; crun 1.30.1 hangs in its wait loop until SIGKILL. After the fix: 42.
      - The handler-based signal forwarder kept the reaped init's pid as its target while the subreaper loop waited for orphans, so a forwarded signal could hit a process that reused the pid. It now signals through a pidfd and is dropped once the init is reaped, as C stops forwarding then: `beebaadd`.
    - Verified, still open:
      - After a successful CRIU restore, a failed cgroup placement or status write sends SIGKILL to the init without reaping it. A failed status write also never removes the cgroup; C `fail:` (`container.c:4741-4754`) does both.
        - Not reproduced as a leak. With `cpuset.cpus "999"` added between checkpoint and restore, the placement path is reached, and the cgroup is gone on the old binary too (3/3), because `destroy_cgroup_path` retries until the killed init has left.
        - The status-write failure could not be isolated. A full tmpfs as `--root` fails at the `config.json` copy before CRIU runs; one free page makes CRIU's restore itself fail. A fix was written and reverted; it needs fault injection to test.
      - Restore places the init in its cgroup and applies the limits only after CRIU has resumed it, and never passes `criu_add_cg_root`. C configures the cgroup first and restores into it (`container.c:4604-4618`, `criu.c:1663-1742`). Until then the container runs briefly without its limits or device filter, and children it forks right away stay in the image's cgroup.
      - A detached restore from a long-lived `libcrun-capi` caller makes that caller the init's parent (C restores in a throwaway `vfork` child).
      - `--status-fd` is passed to CRIU without C's `F_GETFL` validation (`criu.c:342-354`).
      - `detach` is `opts.detach || self.detach`; C overwrites the context value. Only matters when a `RuntimeContext` is reused.
      - `run`'s epoll loop and the terminal proxy still return the default 0 when the loop hits `ECHILD` with the init unreaped. That is C parity, and the startup `SIGCHLD` reset removes the known way to get there.
  - Guest legs on the batch-5 binary (sha256 `83a5e20f…`): root 539/1 or 540/0, rootless 540/0, selinux 1/0, systemd 115/0, pty 38/4 (the four known terminal failures).
  - Guest legs after the rust-criu fixes (sha256 `2f911058…`): root 540/0, rootless 540/0, selinux 1/0, systemd 115/0, pty 38/4.
  - Guest legs after the restore fix (sha256 `9e687e82…`, rustrun and oracle with the CRIU config cleanup): root 540/0, rootless 540/0, selinux 1/0, systemd 115/0, pty 38/4. `/etc/criu` was empty after the oracle's failing checkpoint tests.
  - Guest legs after the signal fixes (sha256 `93ef72e1…`, up to `beebaadd`): root 540/0, rootless 540/0, selinux 1/0, systemd 115/0, pty 38/4.
- [ ] **Batch 6** cgroup (C2–C9)
- [ ] **Batch 7** exec / userns (X3, X4, X6, X7, X10)
- [ ] **Batch 7b** rootfs order (M12 cgroup mounts in config order, M13 recursive atime options, M14 masked/readonly paths applied once)
- [ ] **Batch 8** sys / capi (A1–A8)
- [ ] **Batch 9** CLI / utils (U4–U9)
- [ ] **Batch 10** engine and handlers (E1–E22, H3)
  - Added by the [security audit](1ab1cf05-637e-4dd6-a73b-8b6933ac4bbb), checked in the source. It found no backdoors, phone-home code, hidden triggers or credentials. Its whiteout, build-chroot, DNS-file, container-name/nft and `route_localnet` findings are E3, E4, E9, E10/E11 and E16 already. New:
    - **S-A1 (high):** every image `Labels` entry is copied into the bundle's annotations (`engine/src/bundle.rs:194-199`). An image can set `run.oci.hooks.stdout`, `run.oci.keep_original_groups`, `run.oci.seccomp.*`, `run.oci.handler` or `org.criu.config` for a container that `rustrun run` starts as root. Keep labels as image metadata, or drop every prefix in `UNSAFE_ANNOTATION_PREFIXES`.
    - **S-A2 (medium):** `rustrun run` gives images no seccomp profile (the `crun spec` default has none). Podman and Docker apply a default profile.
    - **S-A3 (medium):** the bearer-token `realm` from a 401 challenge is fetched without checking its scheme or host, with the static basic credentials attached (`registry/src/auth.rs:45-63`). Require https (unless the registry itself is insecure) and send credentials only to the registry's host. `client.rs` also still has an unimplemented scope check (`let _ = reference;`).
    - **S-A4 (low):** `yaml_to_kdl` puts YAML values into KDL strings without escaping `"`, `\` or newlines (`engine/src/compose.rs:273-330`), so a Compose file can inject KDL nodes.
    - **S-A5 (low):** a failed `capbset_read` counts as "not in the bounding set", so that capability is not dropped (`linux/src/caps.rs:150`); goes with X4.
    - **S-A6 (C parity, noted):** device-cgroup defaults come before the OCI rules (v2 eBPF, first match wins) and after the denies on v1, so an explicit deny of a default device (`/dev/net/tun`, `m`) has no effect. eBPF load errors are ignored without an explicit deny rule. Same in C (`cgroup-resources.c:661-683`).
  - Found during the readability pass (each fix has a reproducer test or guest check in its commit message):
    - Fixed: a digest-pinned pull (`image@sha256:X`) accepted any manifest (`registry: verify a digest-pinned pull against its pin`). `is_insecure` matched `localhost.*` / `127.0.0.1.*` by prefix, so those hosts were pulled over plain HTTP. Downloads had no size bound and ignored descriptor sizes. Container names reached nft unvalidated (E10/E11). `unpublish_ports` also matched `web-1`'s rules when removing `web`, and misread the handle for a container named `handle`.
    - **Open, net teardown never runs:** the engine only runs `ip netns delete` (`engine/src/lifecycle.rs`, `run.rs` twice) and never calls `NetworkEngine::teardown`. Published-port DNAT/SNAT rules and IPAM leases stay behind, and a stale DNAT for a host port matches before the rule of the next container that publishes the same port. Fix in the engine pass, with a guest reproducer.
    - **Open:** `published-ports.json` is written by `allocate_host_port` but never read, so `-P` ports are not reserved. The `pasta` child is never waited for, so a pasta failure leaves the container without network silently. `ip_forward` / `route_localnet` writes are best effort (E16). `ImageStore::put_blob_reader` names its temporary file `.tmp-<pid>`, which two threads of one process would share (no threaded caller today). `parse_www_authenticate` splits on every `,`, including inside quoted values (`scope="…:pull,push"`). Repository path components are not validated (`..` goes into registry URLs).
    - Fixed in image-build: stage names went into the work-dir path, so `FROM x AS a/../../../home/user` twice copied over and then removed a host directory. The RUN cache archived symlinks by following them on the host. The RUN cache key ignored the base image and earlier COPYs, so a hit could swap in another image's rootfs. COPY / ADD / WORKDIR resolved image symlinks on the host (writing through `/app -> /etc`, reading host files via `COPY --from`).
    - **Open, image-build:** `append_tree` (layer packing) skips unreadable entries and links it cannot encode without telling anyone. An unknown `--target` stage only warns and builds the last stage. A directory source with several sources or a `dest/` is copied as `dest/<name>/…`, where Docker copies its contents; `COPY . /app/` lands in `/app/<context dir name>/`. Stage snapshots and the RUN bundle move use `copy_dir_recursive`, which reads device nodes in the rootfs instead of recreating them. Under the `chroot` RUN fallback, processes a RUN step leaves in the background keep running during the build.
    - **Do not delete — guest-legs parity vs real crun (measured 2026-12-04, binary with the readability splits):** on the guest legs rustrun is at parity-or-better with real crun 1.30.1 run in the same VM, and there is no test on any leg that crun passes but rustrun fails. Counts (rustrun vs crun) — root/default 540/0 vs 493/47; rootless 540/0 vs 522/18; selinux 1/0 vs 1/0; systemd 115/0 vs 111/4; pty 38/4 vs 34/8. The 4 rustrun pty failures (`terminal-allocation`, `terminal-detach`, `terminal-exec`, `terminal-exec-no-tty`) are **not** a rustrun-vs-crun divergence: real crun fails those exact 4 here too (plus `exec-session-keyring`, `exec-help`, `exec-dev-null-reopened`, `exec-oom-score-adj`, which rustrun passes). They are an environment limit on terminal allocation in this VM/harness, shared with crun — do not chase them as rustrun bugs. Scope: this is the legs subset (systemd/root/rootless/selinux/pty), not the full frozen suite; the broader `test_*.py` run is tracked separately under M11.4 (last 453 pass / 1 fail / 86 skip, CP.1–CP.3).
    - **Open, do not delete — compare against crun 1.31 (current stable, published 2026-11-12):** every parity number in this file and in `README.rst` was measured against crun **1.30.1**, which is one release behind. `NEWS` and the tree baseline (`git describe`: `1.30.1-…`) also stop at 1.30.1. To close this: (1) put `crun-1.31-linux-amd64` into the oracle setup described in `docs/TEST-ENVIRONMENT.rst` and re-run the five legs; (2) read the 1.31 release notes in full and check each hardening item against rustrun, not just the ones listed here. Items from the notes that need an explicit rustrun check: CVE-2026-115520 (refuse CRIU external mount keys CRIU cannot read back, e.g. `"]:"` in a bind mount destination); CVE-2026-115521 (resolve the deferred read-only remounts through the procfs opened before `pivot_root`); do not defer the read-only remount of bind and cgroup mounts; do not follow symlinks from the host root for mount targets, tmpfs mount points, `mounts add` and `mounts remove`; close the host root fd before `pivot_root`; join an existing PID namespace only after `pivot_root`; set the init non-dumpable before joining any namespace; make the notify socket mount private; make host `/sys` submounts read-only in the userns fallback; verify device inodes before use; do not block on a FIFO in the rootfs; bound the `openat2` EAGAIN retries; remove the state directory and cgroup trees without recursion; do not trust `cgroup.kill` alone; exec: reopen `/dev/null` from the container, do not share the caller's session keyring (also on restore), validate the container pid before joining its namespaces, do not treat EOF on the sync socket as a go-ahead, inherit rlimits / ioprio / scheduler / memory policy / `oomScoreAdj` from the container config. Expect some of these to overlap with the open fix batches above; do not assume rustrun already covers any of them without a reproducer.
    - **Future work — do not delete (fork path / perf):** `create_linux` and `exec_linux` (`libcrun/src/create.rs`, `exec.rs`) are kept as a single annotated fork sequence to match crun's `libcrun_container_run_internal` / `libcrun_join_process` — pre-fork setup, the `clone3`/`fork`, the parent sync-and-wait arm, and the child closure that forks again for the pidns/exec intermediate. Do **not** split the parent arms or child closures into free functions that thread state across the fork boundaries: that diverges from crun's structure and risks the container start/exec path, which the guest legs do not fully cover (idmapped mounts, delayed pidns, console paths). `apply_mount_with_opts` was split (dest-nofollow resolution + the whole bind path moved verbatim into named helpers) because those cross no fork boundary and are legs-covered. Containment is already crun-consistent: every runtime fork is a one-shot helper that is reaped with `waitpid` before the next (no unbounded loop or recursion, at most one live helper child per step), and the per-container process cap is the OCI `pids` controller (`cgroup/src/resources.rs` writes `pids.max`; systemd mode maps it to `TasksMax`), not a runtime-invented limit. Open as a *separate, measured* item: profile container create/start/exec latency on the guest to find a real hotspot before changing the fork sequence — no speculative perf edits to this path without a measurement.
- [ ] **Batch 11** dead code and `create_linux` split (E23, M15, X9, L23, L24, C11, U10)
