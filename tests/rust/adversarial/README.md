# Adversarial rootfs / path tests

Threat model: the OCI config and `--bundle` are trusted; the **rootfs** is hostile
(symlink races, mount flips, `..` traversal, dangling links). See
`THREAT_MODEL.md` / M3.0.1.

## Covered in unit tests (always)

| Area | Location |
|------|----------|
| `..` / absolute reject | `crun_utils::path` tests (`adversarial_dotdot_*`) |
| `chroot_realpath` parent-at-root | `crun_utils::chroot_realpath` |
| `delegate-cgroup` `..` reject | `crun_cgroup::delegate` |
| `openat_beneath` / `RESOLVE_*` | Linux-only; exercised via `crun_utils::path` |

## Requires Linux (integration)

Run against `crun-rs` with a crafted rootfs:

```bash
./tests/run-rust-tests.sh test_paths.py
./tests/run-rust-tests.sh test_mounts.py
```

Manual scenarios to add over time (M3.1.7):

1. Symlink escape: `rootfs/etc` → `/etc`, mount destination `etc/passwd`
2. Mount-point flip TOCTOU between path walk and mount
3. Dangling symlink as final mount component
4. Nested `..` in maskedPaths / readonlyPaths

Do **not** rewrite frozen `tests/test_*.py`; add Rust unit/integration tests here
or under `crates/*/src/**/tests`.
