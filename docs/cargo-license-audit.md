# Cargo dependency license audit

Library crates are LGPL-2.1-or-later (workspace). The `rustrun` binary crate
is GPL-3.0-or-later. Third-party crates come from crates.io via `Cargo.lock`.

## How to audit

```bash
# Optional tools (not required in CI yet):
cargo install cargo-license   # or: cargo install cargo-deny
cargo license -d              # list license expressions per crate
# cargo deny check licenses   # with deny.toml allow-list
```

## Policy (M5.5.8)

- Prefer MIT / Apache-2.0 / BSD-2/3 / ISC / Zlib / Unicode-* for deps.
- LGPL-2.1 / GPL-2.0-or-later / MPL-2.0: document and confirm linkage model
  (dynamic system libs such as libseccomp/systemd are expected).
- No AGPL or proprietary transitive deps in the release binary graph.
- Re-run after any `Cargo.lock` bump that adds crates; attach the
  `cargo license` summary when cutting a release.

## Snapshot

Audit date: 2026-11-12. Primary build features: `seccomp,systemd,criu`.
System libraries (libseccomp, libsystemd, libcap) remain host LGPL/GPL as
before the Rust conversion. First-party crates: LGPL-2.1-or-later.
