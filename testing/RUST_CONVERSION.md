# Rust conversion plan for crun

This document is the working plan for converting crun from C to Rust while
preserving OCI runtime behavior, the libcrun library contract, performance
characteristics, and the security posture in [THREAT_MODEL.md](THREAT_MODEL.md)
and [SECURITY.md](SECURITY.md).

Status: **COMPLETE** (2026-11-12) for C→Rust product conversion (M0–M5).
Product default binary is pure Rust `crates/rustrun`; public C ABI is
`crates/libcrun-capi`. Product `src/` tree removed; historic C runtime lives
only under `tests/libcrun/` for frozen unit tests / fuzzer.

**Follow-on (M6 — pure-Rust native edges):** drop remaining foreign C from
the product link set while keeping the frozen suite green. Landed:
`libcrun-capi` variadic ABI is pure Rust (`c_variadic`, no `vararg.c`);
seccomp BPF generation is in-tree Rust (no `libseccomp` `.so`;
`tests/test_seccomp.py` 24/24). Wasmtime/Wasmer Cargo-linked; wasmedge/
wamr/mono/spin run host CLIs (bind+exec, no FFI); CRIU via `rust-criu` +
`criu swrk`; system `libc.so` only via Rust std / `libcrun-sys`. Residual:
krun microVM `run` (await native `libkrun` Rust API — no dlopen).

**Future (M7+ — full stack):** optional pure-Rust engine (images/net/UX) in
this repo toward a Docker-class one-binary — see
[docs/FULL_STACK_FUTURE.md](docs/FULL_STACK_FUTURE.md). OCI runtime mode and
frozen tests stay.

### Locked product decision (2026-11-07)

- **Convert the main binary/package** (`crun` / `libcrun` product path) to
  Rust **edition 2024**.
- **Do not change the existing C-era tests.** The current Python integration
  suite (`tests/test_*.py`), C unit tests (`tests/tests_libcrun_*.c`), and
  engine/OCI CI jobs remain the parity bar and stay as-is.
- New Rust unit tests may be added only where they help the Rust code; they
  do **not** replace or rewrite the existing suite.

### Locked architecture (2026-11-07, amended)

- The **product `crun` binary is a complete Rust replacement**: implement
  behavior in Rust crates, ship `crates/rustrun` as the binary.
- **No hybrid FFI for the binary path.** Do not write new C shims/bridges
  or link the product binary against C `libcrun` / libocispec for migrated
  functionality.
- **No `unsafe` in first-party `crates/*`.** Use layered safe APIs (`rustix`,
  `std`, safe third-party crates). `#![forbid(unsafe_code)]` on every crate.
- **Syscall / OS access** via safe `rustix` (or other safe facades)—not raw
  `libc` calls from business logic.
- **External native libs** only through crates that expose a **safe** Rust
  API. Prefer pure-Rust alternatives when available.
- Product C under `src/` has been **removed** (2026-11-12). Historic runtime
  sources live under `tests/libcrun/` for frozen C unit tests / fuzzer only.
- **Keep the original test suite** (`tests/test_*.py`, `tests/tests_libcrun_*.c`,
  engine/OCI harnesses) unchanged as the permanent parity bar. libocispec
  remains solely for that frozen C test library. See TODO **M5.4**.

---

## 1. Goals and non-goals

### Goals

- Ship a Rust implementation that remains a drop-in OCI runtime for Podman,
  CRI-O, and containerd (`create` / `start` / `run` / `exec` / `kill` / …).
- Keep **libcrun usable as a library**, including a stable **C ABI** for
  existing C/Lua/Python consumers during and after migration.
- Preserve crun’s product differentiators: low memory footprint, fast cold
  start, rootless + systemd cgroup support, Wasm/krun/mono handlers, CRIU
  checkpoint/restore, and crun-specific annotations/features.
- Improve memory safety where attacker-controlled rootfs content is parsed or
  walked (primary threat-model win), without weakening isolation semantics.
- Use **Rust edition 2024**, `cargo` as the primary build, and prefer **KDL**
  for project/tooling config where a format choice exists (not for OCI
  `config.json`, which remains JSON by spec).

### Non-goals

- Becoming a container engine, image tool, or network/storage manager.
- Matching youki feature-for-feature as a design target; youki is a useful
  reference and competitor, not a fork base unless explicitly chosen later.
- Rewriting the kernel, CRIU, libkrun, or Wasm engines in Rust.
- Dropping functionality to silence warnings or shrink scope.

### Success criteria

| Area | Bar |
|------|-----|
| OCI | Pass `oci-runtime-tools` validation and existing crun integration suites |
| Engines | Podman + containerd smoke/integration green |
| ABI | `libcrun.h` symbols remain callable from C with current semantics |
| Footprint | Memory and latency within ~10–20% of current C crun on `/bin/true` loops (tune after first binary) |
| Security | Threat model unchanged; TOCTOU/`openat2`/`O_PATH` discipline preserved or strengthened |
| Tests | Existing C/Python/engine suites stay unchanged and must stay green against the Rust binary |

---

## 2. Current C architecture (inventory)

Approximate first-party C size under `src/`: **~55k lines** (libcrun dominates).

### Layers

```
CLI (src/*.c)  →  libcrun public API (libcrun.h)
                      │
         ┌────────────┼────────────────────────────┐
         ▼            ▼                            ▼
   container.c    linux.c / utils.c          cgroup-*, seccomp,
   status.c       mounts, ns, caps,          criu, handlers/*,
                  devices, LSM, pivot        ebpf, intelrdt, …
                      │
                      ▼
              libocispec (generated OCI types) + libc / libcap /
              libseccomp / libsystemd / CRIU / Wasm|krun|mono SDKs
```

### Hot / hard modules (migrate carefully, late)

| Module | ~LOC | Risk | Why hard |
|--------|------|------|----------|
| `linux.c` | ~9.1k | Critical | namespaces, mounts, devices, pivot, path safety |
| `container.c` | ~5.8k | Critical | lifecycle orchestration, sync pipes, hooks |
| `utils.c` | ~3.2k | High | path/`openat` helpers used everywhere |
| `cgroup-systemd.c` | ~2.5k | High | D-Bus + cgroupv2 + rootless |
| `criu.c` | ~1.8k | High | external CRIU protocol / options |
| `cgroup-resources.c` / `cgroup-utils.c` | ~1.5k each | High | resource controllers |
| `seccomp.c` | ~1.1k | Medium | libseccomp + notify |
| Handlers (`handlers/*`) | varies | Medium | FFI to Wasm/krun/mono |

### CLI surface (must stay compatible)

`create`, `delete`, `exec`, `list`, `kill`, `ps`, `run`, `spec`, `start`,
`state`, `update`, `pause`, `resume`, `features`, `checkpoint`, `restore`,
`mounts` (+ global flags: `--root`, `--log`, systemd cgroup, handler, …).

### Public library surface

`tests/libcrun/libcrun.h` is the **only** supported external C header. Opaque
handles, JSON crossing the boundary, trailing `libcrun_error_t *err`, and the
lifecycle/status/checkpoint APIs defined there are the ABI contract to keep.

### Existing Rust foothold

`contrib/seccomp-notify-plugin-rust/` proves out-of-tree Rust + `dylib` plugins
are already acceptable. Treat it as a pattern for handler plugins, not as the
core runtime.

### Tests today

- ~42 Python integration tests (`tests/test_*.py`) + static `tests/init`
- ~13 C unit tests (`tests/tests_libcrun_*.c`)
- Engine/OCI jobs: podman, containerd, oci-validation, fuzzing, distro builds

The existing Python and C test suites are **frozen as the official harness**
for the conversion: run them against the hybrid and then Rust-primary binary.
Do not rewrite, delete, or “Rust-ify” those tests as part of this effort.

---

## 3. Strategy: incremental rewrite behind a stable ABI

**Chosen approach: strangler-fig migration**, not a big-bang rewrite.

1. Introduce a Cargo workspace that builds `crun` / `libcrun` and can link
   remaining C objects.
2. Re-express the public API as a Rust `libcrun` crate with a **`cdylib` /
   `staticlib` C ABI** matching `libcrun.h`.
3. Move subsystems one crate/module at a time; keep calling into C until each
   piece is proven.
4. Delete C only when the Rust path has equivalent tests and no feature gap.
5. Keep automake/packaging working during transition via hybrid build, then
   retire autoconf when C is gone.

### Alternatives considered

| Option | Pros | Cons | Verdict |
|--------|------|------|---------|
| Big-bang rewrite | Clean design | Long dark period; high regression risk | Reject |
| Wrap C forever via bindgen | Fast | No safety win; dual maintenance | Reject as end state |
| Adopt/fork youki | Existing Rust OCI runtime | Different product goals/ABI; hard to keep libcrun | Reference only unless leadership chooses otherwise |
| Hybrid strangler | Continuous ship; ABI stable | Temporary dual build complexity | **Accept** |

### Hard constraints during migration

- Do not break OCI or engine integration on `main`.
- Do not remove CLI commands, annotations, or handlers to “finish” a milestone.
- Preserve error-handling spirit from [design-docs/error_handling.md](design-docs/error_handling.md): fallible ops return structured errors; no silent drops.
- `unsafe` is allowed at the syscall / FFI boundary only, reviewed and minimized.
- Panic = abort in the runtime binary/library (`panic = "abort"`) to avoid
  unwinding across C ABI.

---

## 4. Target Rust workspace layout

Proposed end state (names adjustable, structure not):

```
/
├── Cargo.toml                 # workspace, edition = "2024"
├── crates/
│   ├── crun/                  # CLI binary (clap or manual argv parity)
│   ├── libcrun/               # public Rust API + C ABI shims
│   ├── libcrun-sys/           # thin libc/nix/rustix + remaining C FFI
│   ├── oci-spec/              # OCI types (serde_json); replace libocispec
│   ├── linux/                 # namespaces, mounts, devices, pivot, path walk
│   ├── cgroup/                # cgroupfs + systemd backends
│   ├── seccomp/               # libseccomp bindings + notify
│   ├── status/                # on-disk state, list, features JSON
│   ├── criu/                  # checkpoint/restore
│   ├── handlers/              # wasm*/krun/mono/spin plugin loading
│   └── utils/                 # fd, path, ring buffer, terminal, signals
├── include/libcrun.h          # kept in sync with cbindgen or hand-maintained
├── RUST_CONVERSION.md         # this plan
└── (legacy src/ removed after cutover)
```

### Crate principles

- **Small crates**, clear dependency DAG; `linux` must not depend on CLI.
- Default to **`rustix`** (or `nix` where needed) over raw `libc` except where
  crun needs bleeding-edge or arch-specific syscalls.
- JSON: `serde` + `serde_json` for OCI documents; no libocispec C generator.
- Hashing: use a maintained Blake3 crate instead of vendored C blake3.
- Features gate optional deps: `systemd`, `criu`, `wasm-*`, `krun`, `seccomp`,
  `ebpf`, matching today’s configure flags.

### Build / packaging

| Phase | Build system |
|-------|----------------|
| 0–2 | Cargo workspace + existing `Makefile.am` linking Rust staticlib |
| 3–4 | Cargo primary; make/nix wrappers call `cargo` |
| 5 | Remove autoconf/libtool; keep distro-friendly `cargo vendor` / nix flake |

Nix flake, Packit, COPR, and GitHub Actions must gain Rust toolchains early
(milestone 0), not at cutover.

---

## 5. Phased milestones

Each milestone is independently shippable: tests green, no intentional feature
loss, documented `unsafe` budget.

### Milestone 0 — Scaffolding (1–2 weeks)

- Create workspace, edition 2024, `panic = "abort"`, LTO release profile.
- `cbindgen` (or checked-in header) emitting/validating `libcrun.h` parity.
- CI job: `cargo fmt`, `clippy -D warnings`, `cargo test`, and a hybrid link
  of empty/stub `libcrun` with existing C for smoke.
- Document coding standards: error type (`thiserror`/`anyhow` internally,
  C ABI mapping at edge), no new Python tests, prefer KDL for tool configs.
- Inventory every `libcrun.h` symbol → Rust `extern "C"` checklist.

**Exit:** `cargo build` produces a static library that C CLI can link (even if
most symbols still forward to C).

### Milestone 1 — Pure data path (2–4 weeks)

Move code with low syscall surface first:

- Error/logging types + C ABI wrappers (`libcrun_error_*`, verbosity).
- OCI spec load/generate (`container_load_from_*`, `spec`, `features` JSON).
- Status file read/write and list/state JSON (still calling C for live probes
  if needed).
- CLI argument parsing rewritten in Rust with **byte-for-byte help/flag parity**
  tests against current crun.

**Exit:** `crun spec`, `crun features`, and JSON status paths can run on Rust
implementations under feature flags; C remains default until parity proven.

### Milestone 2 — Process / cgroup control plane (4–8 weeks)

- `kill`, `pause`/`resume`, `update`, `ps`/`read_pids`, delete-without-reap paths.
- Cgroup backends: cgroupfs + systemd (D-Bus via `zbus` or thin C shim initially).
- Intel RDT / io_priority / scheduler / mempolicy as isolated modules.

**Exit:** Lifecycle commands that do not create namespaces work in pure Rust
with integration tests.

### Milestone 3 — Container create/start/run (8–16 weeks)

Largest risk; split into ordered sub-phases:

1. **Path and mount helpers** (`utils` / `openat2` / `O_PATH` / masked paths)
   with adversarial rootfs tests (symlink races, mount escapes).
2. **Namespace + user/idmap + caps + securebits + no-new-privileges.**
3. **Devices, seccomp, LSM labels, sysctl, masked/readonly paths.**
4. **Sync pipe / intermediate process model** matching current `container.c`
   (prefork options, notify socket, console socket, detach).
5. **Hooks, terminal, execve into init, deleted state cleanup.**

Land behind `CRUN_RUST_LINUX=1` (or build feature) and run the full Python
suite against the hybrid binary until Rust is default.

**Exit:** `create`/`start`/`run`/`delete`/`exec` pass oci-validation + podman
smoke on cgroup v2 rootless and rootful.

### Milestone 4 — Seccomp notify, eBPF devices, handlers (4–8 weeks)

- Seccomp notify plugin ABI (reuse lessons from contrib Rust plugin).
- eBPF device filter generation.
- Custom handlers: wasmedge, wasmer, wasmtime, wamr, spin, mono, krun —
  each as optional feature + `dlopen`-style or build-time linkage.
- Preserve handler feature tags in `features` JSON.

**Exit:** Documented handler matrix; CI covers at least one Wasm handler and
krun build flavor.

#### Handler support matrix (Rust `crun`)

| Handler | Cargo feature | Engine linkage | `run` status |
|---------|---------------|----------------|--------------|
| wasmtime (`wasm` alias) | `wasm` | crates.io `wasmtime` 50 + `wasmtime-wasi` p1 | linked |
| wasmer (`wasm` alias) | `wasmer` | crates.io `wasmer` 7.5 + `wasmer-wasix` 0.705 | linked |
| wasmedge (`wasm` alias) | `wasmedge` | host `wasmedge` CLI bind + exec (no FFI) | linked when host binary present |
| wamr (`wasm` alias) | `wamr` | host `iwasm` CLI bind + exec (no FFI) | linked when host binary present |
| spin | `spin` | host `/usr/local/bin/spin` bind + exec | linked when host binary present |
| dotnet (Mono) | `mono` | host `mono` CLI + `/etc/mono` + `/usr/lib/mono` mounts | linked when host binary present |
| krun | `krun` | config dump + kvm/sev/nitro device allow | configure done; `run` awaits `libkrun` Rust API |

Build examples: `cargo build -p rustrun --features seccomp,wasm` (and likewise
`wasmer`, `krun`, …). CI builds these feature sets in `.github/workflows/rust.yml`.
Workspace MSRV is **1.99**.

### Milestone 5 — CRIU + bindings + C removal (4–8 weeks)

- Checkpoint/restore options struct parity and CRIU integration tests.
- Reintroduce Lua/Python bindings as thin wrappers over the **C ABI** (or
  native Rust crates later); do not require embedding CPython in the runtime.
- Remove remaining C objects, autoconf, libocispec submodule, clang-format
  gates for C; replace with rustfmt/clippy.
- Update README, man pages (`crun.1.md` / `krun.1.md` → `make generate-man`
  equivalent), threat model wording (“written in Rust”), packaging.

**Exit:** C sources gone from the product path; only optional C FFI to external
libs (seccomp, systemd, criu, krun, Wasm) remains.

---

## 6. Module-by-module mapping

| C today | Rust target | Notes |
|---------|-------------|-------|
| `error.c` / `error.h` | `libcrun::error` | Map to `Result`; ABI keeps status+message |
| `utils.c` | `utils` + `linux::path` | Highest security scrutiny |
| `linux.c` | `linux` | Split files by concern (ns, mount, device, pivot) |
| `container.c` | `libcrun::lifecycle` | Orchestration only; call subsystems |
| `status.c` | `status` | On-disk format must stay compatible |
| `cgroup*.c` | `cgroup` | Feature `systemd` |
| `seccomp*.c` | `seccomp` | Keep notify plugin ABI |
| `criu.c` | `criu` | Feature `criu` |
| `handlers/*` | `handlers` | Optional features per engine |
| `ebpf.c` | `cgroup::ebpf` or `seccomp::ebpf` | Verify verifier assumptions |
| `terminal.c`, `signals.c`, `ring_buffer.c` | `utils` | |
| `cloned_binary.c` | `utils::cloned_binary` | Security-sensitive |
| `blake3/*` | crates.io `blake3` | |
| `src/*.c` CLI | `crun` binary | |
| `libocispec` | `oci-spec` crate | serde types; validate against OCI schema fixtures |
| `python/`, `lua/` | bindings via C ABI | After Milestone 1 ABI freeze |

---

## 7. Testing strategy

### During hybrid phase

- Run the **unchanged** existing Python + C unit tests against the hybrid and
  Rust-primary binaries (`make check` and CI as today).
- Optional: small Rust unit tests next to new crates for helpers; these are
  additive only and never a substitute for the existing suite.
- Fuzz: keep existing fuzz jobs working; optional extra `cargo fuzz` targets
  are additive, not a migration requirement.

### Parity harness

- Golden CLI tests: help text, exit codes, `features` JSON (normalize volatile
  fields).
- Runtime parity: same bundle → compare namespace, cgroup, seccomp, caps,
  mounts via `/proc` introspection helpers.
- Engine jobs unchanged in intent: podman, containerd, oci-validation.

### Definition of done per subsystem

1. Rust implementation feature-complete vs C for that subsystem.
2. Unit + integration coverage ≥ C coverage for that area.
3. No new `unwrap`/`expect` on untrusted paths.
4. Clippy clean; `unsafe` blocks justified with safety comments.
5. Threat-model review for path/mount/exec changes.

---

## 8. Security and `unsafe` policy

- Untrusted: rootfs content and in-container processes (see threat model).
- Trusted: `config.json`, CLI args from the engine.
- All rootfs traversal must use directory-fd + `openat2` (or equivalent)
  patterns; no string-concatenated host paths from container-controlled names.
- `unsafe` only for: syscalls, FFI, and carefully reviewed `*const c_char`
  ABI edges.
- Forbid: unbounded stack alloc from untrusted sizes, TOCTOU on mount
  destinations, retaining host fds across `exec`.
- Re-validate [THREAT_MODEL.md](THREAT_MODEL.md) at Milestones 3 and 5.

---

## 9. Performance budget

crun’s pitch is speed and low RSS vs runc. Track from Milestone 3 onward:

- Wall time for 100× `/bin/true` (rootful and rootless).
- Peak RSS of runtime process during `run --rm`.
- Binary size (stripped) with default features.

If Rust exceeds the success-criteria band, prioritize: fewer allocations in
mount setup, avoid `libstd` bloat via feature trim, LTO, and selective
`musl`/static builds as today.

---

## 10. Packaging, distro, and docs impact

- RPM/deb/nix: depend on `cargo`/`rustc` ≥ edition 2024 toolchain; vendor deps
  for offline builds.
- Man pages and README: dual-language notes during hybrid; Rust-only after
  Milestone 5.
- `AGENTS.md` / contrib guides: update build and test instructions per
  milestone.
- License: remain LGPL for library / GPL for CLI as applicable; audit
  crate licenses before cutover (especially copyleft FFI deps).

---

## 11. Risk register

| Risk | Impact | Mitigation |
|------|--------|------------|
| Mount/path TOCTOU regressions | Container escape | Adversarial tests; delay deleting C `linux.c` |
| systemd/D-Bus subtlety | Rootless cgroup breakage | Keep C backend behind FFI until `zbus` parity |
| Handler FFI soundness | Memory corruption | Isolate handlers; `Abort` on panic; fuzz loaders |
| ABI drift in `libcrun.h` | Break Podman/bindings | cbindgen CI diff gate |
| Schedule underestimation of `linux.c` | Stalled rewrite | Sub-phase Milestone 3; keep hybrid shippable |
| Dual build fatigue | Contributor friction | Time-box hybrid; automate make↔cargo |
| Footprint regression | Lose crun niche | Continuous benchmarks in CI |

---

## 12. Decision log (fill as choices lock)

| Date | Decision | Rationale |
|------|----------|-----------|
| 2026-11-07 | Strangler-fig hybrid rewrite | **SUPERSEDED** — see pure-Rust binary decision |
| 2026-11-07 | Edition 2024 | Project Rust standard |
| 2026-11-07 | Keep C ABI (`libcrun.h`) | **Amended**: product binary is pure Rust; C ABI only if/when exposed as a Rust `cdylib`, not dual C+Rust |
| 2026-11-07 | `rustix` primary (+ `libc` as needed) | Lean syscall facade; gaps documented when used |
| TBD | `clap` vs manual argv | Must match help/compat; spike in M1 |
| TBD | youki code reuse | Default no; revisit if mount/ns helpers save months |
| 2026-11-07 | Leave existing tests unchanged | C/Python/engine suites are the parity bar |
| 2026-11-07 | Convert main binary/package to Rust | Edition 2024 product path; not a test rewrite |
| 2026-11-07 | Workspace under `crates/*`; exclude contrib plugin | No collision with seccomp-notify-plugin-rust |
| 2026-11-07 | C owns `libcrun_*` until moved; Rust archive `libcrun_rs.a` | **SUPERSEDED** for binary path |
| 2026-11-07 | Header strategy: keep `src/libcrun/libcrun.h`; cbindgen later | **Amended 2026-11-12**: header at `tests/libcrun/libcrun.h`; implemented by `libcrun-capi` |
| 2026-11-12 | Conversion complete; product C deleted | Pure Rust binary + `libcrun-capi`; C only under `tests/libcrun/` |
| 2026-11-07 | Container load via `container_oci_bridge.c` + libocispec | **SUPERSEDED** — use `crun-oci-spec` serde only |
| 2026-11-07 | Features stay in extracted `features.c` until Rust JSON port | **SUPERSEDED** — implement features in Rust; delete C when replaced |
| 2026-11-07 | **Pure Rust product binary; no crun-C FFI / no new C shims** | User direction: complete replacement of C for the container binary |
| 2026-11-07 | **`#![forbid(unsafe_code)]` in all first-party crates** | Safe layered design; no hand-written unsafe/FFI in crun Rust |
| 2026-11-11 | Default install = Rust `crun` | Product flip: `crates/rustrun` binary named `crun`; Automake installs Rust; C is noinst; benches deferred |
| 2026-12-02 | Guest frozen suite close-out (CP.6) | x86-64 QEMU Fedora 41: **540 ok / 0 not ok / 38 skip**; supersedes nested OrbStack 453/1 |
| 2026-12-09 | Premount in config order (`premount_setup_mount_fds`) | C `setup_mount_namespace` parity; batching binds before tmpfs broke OCI `mounts.t` “found in order”; no isolation change |
| 2026-12-09 | No non-userns SHARED early `open_tree` in parent prepare | Match C `prepare_and_send_mount_mounts`; peer-group `prop=0` stays at premount/apply |
| 2026-12-09 | Seccomp `newfstatat`↔`fstatat` alias + pre-seccomp resolved exec | Same NR on aarch64; restores intended allow without widening filter; C-aligned exec path |

---

## 13. Immediate next actions

Conversion milestones are complete. Follow-ups (hygiene, not open transliteration):

1. Re-run CRIU suite on a capable (non-nested) host / CI job.
2. Optional: full `make distcheck` in packaging CI; optional containerd /
   full podman `--run-suite` on push.
3. Keep rustfmt/clippy/`forbid-unsafe` + guest legs / OCI smoke green on every PR.
4. Owner research **R.1** (four PTY cases that also fail on crun 1.30.1).

---

## 14. Out-of-scope reminders

- Do not “simplify” OCI semantics or drop crun annotations.
- Do not replace CRIU/libkrun/Wasm runtimes with incomplete stubs.
- Do not commit conversion code until this plan’s Milestone 0 is explicitly
  started; this file is the plan, not permission to rewrite `src/`.

---

## 15. Transliteration size (LOC inventory)

Measured 2026-11-07 from first-party sources under `src/` (unique paths).
This is the surface being converted to Rust; **tests are not included**.

| Slice | LOC |
|-------|-----|
| All `src/` `.c` + `.h` | ~46.5k |
| Same, excluding vendored blake3 | **~45.4k** (primary transliteration surface) |
| `libcrun` only (excl. blake3) | ~41.3k |
| CLI layer (`src/*.[ch]`) | ~4.0k |
| Handlers (Wasm / krun / mono / …) | ~2.7k |
| Vendored blake3 | ~1.2k (replace with crates.io `blake3`, do not port) |
| Core product (no handlers, no blake3) | ~42.6k |

Heaviest `.c` files: `linux.c` (~9.1k), `container.c` (~5.8k), `utils.c`
(~3.2k), `cgroup-systemd.c` (~2.5k), `criu.c` (~1.8k).

**Not in the transliteration count** (frozen / out of product path):

| Slice | LOC |
|-------|-----|
| Python integration tests (`tests/test_*.py`) | ~19.2k |
| C unit tests (`tests/tests_libcrun_*.c`) | ~5.8k |
| Python / Lua bindings | ~1.3k |

**Summary:** on the order of **~45k lines** of first-party C for the main
`crun` / `libcrun` package; existing test suites stay as-is and are not
transliterated.
