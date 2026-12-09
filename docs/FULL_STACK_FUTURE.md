# Full container stack in one Rust binary (future work)

**Status:** M7–M10 core shipped in the default `rustrun` binary (2026-11-13 smoke);
polish + M11 remain  
**Product name:** **rustrun** (`crates/rustrun`; OCI alias `crun`)  
**Checkbox source of truth:** [RUST_CONVERSION_TODO.md](../RUST_CONVERSION_TODO.md) § Milestone 7+

**Goal:** a single pure-Rust binary that is **better and faster than Docker** for
the common path: pull / build / run / stop / rm on a minimal Linux OS — daemonless
by default — while remaining an OCI runtime drop-in for Podman/CRI-O/containerd.

---

## Order of work (do not skip ahead)

| # | Milestone | Scope | Status |
|---|-----------|--------|--------|
| 1 | **M7** | Image **pull / store / build** (+ thin CLI to exercise) | **Done** — engine path; OCI/podman smoke re-verified 2026-12-09 |
| 2 | **M8** | **Networking** / `-p` / **DNS** | **Done** — bridge/`-P`/pasta-rootless (pasta path unverified) |
| 3 | **M9** | **Volumes UX** / **compose** (KDL) | **Done** — `--mount` + YAML→KDL |
| 4 | **M10** | **Daemonless engine CLI** (Docker-script surface) | **Done** — corpus scripts in `tests/engine/` not yet executed |
| 5 | **M11** | Perf gates vs Docker | Harness written; frozen guest **closed** 2026-12-02 (540/0/38); OCI + podman smoke **re-verified 2026-12-09** |

**Status note (2026-12-09):** engine milestones are not a claim of full Docker
feature parity. C-crun binary parity is tracked in `RUST_CONVERSION_TODO.md` →
"C-crun test parity" (guest DONE; OCI/podman smoke re-green).

**Why this order:** without a local image store and pull/build, networking and
compose have nothing durable to attach to. A thin `pull`/`build`/`run` CLI is
part of M7 so images are testable; M10 widens flag/script parity after net and
volumes exist.

---

## Where we are today (gap vs Docker)

| Layer | Docker / Podman | rustrun today |
|-------|-----------------|---------------|
| OCI runtime | runc / crun | **Done** (`crates/rustrun`) |
| Image pull / store / build | dockerd / c/storage / BuildKit | **Done** — pull/store/unpack/build/`run IMAGE` (engine **default**) |
| Networking / `-p` / DNS | libnetwork / netavark | **Done** — bridge + NAT + `-p` + DNS (rootless open) |
| Volumes / compose | local vols + compose | **Done** — named volumes + KDL compose-lite |
| Daemonless engine CLI | podman / docker CLI | **Done** — pull/build/run/-d/ps/logs/stop/rm/volume/compose |

Cold create/start as `OCI_RUNTIME` can already beat runc. End-to-end
`rustrun pull && rustrun run` lives in the **same default binary**.

---

## Locked decisions

1. Keep OCI runtime argv (`create`/`start`/`run -b`/…) working; engine is
   **default** (`--features engine`); lean OCI-only via `--no-default-features`.
2. Pure Rust business crates (`#![forbid(unsafe_code)]`); syscalls only via
   `libcrun-sys` / rustix.
3. Frozen OCI Python/C suites stay; add **additive** `tests/engine/` later.
4. Runtime `config.json` stays JSON (OCI). Engine/compose config prefers **KDL**.
5. Default daemonless (Podman-like).

---

## M7 — Image pull / store / build (detail)

### Specs to implement

- [OCI Image Spec](https://github.com/opencontainers/image-spec) — manifests,
  config, layers, **image layout** on disk
- [OCI Distribution Spec](https://github.com/opencontainers/distribution-spec) —
  `GET /v2/…/manifests/…`, `GET /v2/…/blobs/…`, Bearer/Basic auth
- [OCI Runtime Spec](https://github.com/opencontainers/runtime-spec) — bundle
  produced from image config, executed by existing `libcrun`

### Flow (Docker-equivalent)

```
docker pull IMG     →  rustrun pull IMG
docker build -t T . →  rustrun build -t T .
docker run --rm IMG →  rustrun run --rm IMG   (engine default: bridge)
docker images/rmi   →  rustrun images / rmi
```

Build (engine is default):

```bash
cargo build -p rustrun --features seccomp
export RUSTRUN_STORE=/var/lib/rustrun   # or $XDG_DATA_HOME/rustrun
./target/debug/rustrun pull alpine:latest
./target/debug/rustrun build -t local/app:dev ./path
./target/debug/rustrun run --rm local/app:dev
./target/debug/rustrun run -d --name web -p 8080:80 nginx:alpine
./target/debug/rustrun compose -f compose.kdl up
```

Smoke (Linux / OrbStack Docker): `./tests/run-rust-engine-smoke-docker.sh`

### Docker ↔ rustrun mapping (default binary)

| Docker / Podman | rustrun | Notes |
|-----------------|---------|--------|
| `docker pull IMG` | `rustrun pull IMG` | OCI layout under `$RUSTRUN_STORE` |
| `docker images` | `rustrun images` | Tag index |
| `docker rmi IMG` | `rustrun rmi IMG` | Untag (blob GC later) |
| `docker tag A B` | `rustrun tag A B` | |
| `docker inspect NAME` | `rustrun inspect NAME` | Image or container JSON |
| `docker build -t T .` | `rustrun build -t T .` | Containerfile/Dockerfile; RUN via chroot today |
| `docker run --rm IMG CMD` | `rustrun run --rm IMG CMD` | Engine default bridge; `-b` for OCI bundle |
| `docker run -d -p …` | `rustrun run -d -p …` | `_shim` + nft DNAT/hairpin |
| `docker ps` / `logs` / `stop` / `rm` | same verbs | Engine container state under store |
| `docker volume …` | `rustrun volume …` | Named volumes |
| `docker compose …` | `rustrun compose -f FILE.kdl …` | KDL compose-lite |

Pipeline: **registry → verify digests → local OCI layout → unpack layers →
write `config.json`+`rootfs` → in-process `libcrun` run**.

### Crates (planned)

| Crate | Role |
|-------|------|
| `crates/image-store` | OCI layout, tags, locks, GC |
| `crates/registry` | Distribution client (rustls) |
| `crates/image-build` | Dockerfile/Containerfile → layers |
| `crates/engine` | Orchestrates store+registry+bundle+net+libcrun |
| `crates/net` | Bridge / IPAM / nft NAT / DNS inject |
| `crates/rustrun` | Single binary; `engine` feature **default** |

### Build subset (first cut)

`FROM`, `RUN`, `COPY`/`ADD`, `ENV`, `WORKDIR`, `USER`, `EXPOSE`,
`ENTRYPOINT`/`CMD`, `LABEL`, multi-stage `AS` + `--target`. Each `RUN` is an
OCI container from the previous layer (cache by instruction digest).

### M7 exit criteria

1. `rustrun pull alpine && rustrun run --rm alpine /bin/true`
2. `rustrun build -t local:test ./fixture && rustrun run --rm local:test`
3. Frozen suite still green with `OCI_RUNTIME=…/rustrun`

Full checkbox list: TODO **M7.1–M7.5**.

---

## M8 — Networking / `-p` / DNS (detail)

**Done:** bridge (`rustrun0`) + IPAM + nft masquerade/DNAT/hairpin + DNS
inject; `--network=bridge|host|none`; smoke **DNS_OK** / **PUBLISH_OK**.

Still open: rootless userspace net (M8.6); `-P` / EXPOSE auto-publish.

Checkboxes: TODO **M8.1–M8.7**.

---

## M9 — Volumes UX / compose (detail)

- **Done:** named volumes + `-v` → OCI mounts; `compose.kdl` up|down|ps
- Still open: `--mount`/tmpfs polish; YAML→KDL importer (M9.5)

Checkboxes: TODO **M9.1–M9.5**.

---

## M10 — Daemonless engine CLI (detail)

**Done (core):** `ps`, `logs`, `stop`, `rm`, `inspect`, `-d`, `-e`, `-w`, `-u`,
`--name`, `--entrypoint`, `--rm` in the default binary. Still open: engine
`exec`/`kill`/`rename`/`--restart`, argv0 `docker` shim, curated `tests/engine/`
corpus. Do **not** rewrite frozen OCI Python tests.

Checkboxes: TODO **M10.1–M10.6**.

---

## M11 — Faster than Docker (detail)

Bench cold cached `run`, RSS, rootless daemonless; keep OCI suite green.

---

## Annotations that must keep working

| Knob | Why |
|------|-----|
| Cargo `seccomp` / `systemd` / `criu` / handlers | Features JSON / Podman probes |
| OCI `run.oci.*` annotations | Existing CRI/Podman behavior |
| `libcrun-capi` + frozen `tests/libcrun` | ABI + parity bar |
| State dir `/run/crun` | Drop-in layout |

---

## Non-goals

- Rewriting the kernel, CRIU, or Wasm engines in-tree
- Breaking OCI runtime mode to shoehorn engine commands
- Deleting frozen tests as “replaced C”
