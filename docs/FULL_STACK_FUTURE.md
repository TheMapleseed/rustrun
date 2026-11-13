# Full container stack in one Rust binary (future work)

**Status:** planning (post M0–M6 OCI runtime conversion)  
**Product name:** **rustrun** (`crates/rustrun`; OCI alias `crun`)  
**Checkbox source of truth:** [RUST_CONVERSION_TODO.md](../RUST_CONVERSION_TODO.md) § Milestone 7+

**Goal:** a single pure-Rust binary that is **better and faster than Docker** for
the common path: pull / build / run / stop / rm on a minimal Linux OS — daemonless
by default — while remaining an OCI runtime drop-in for Podman/CRI-O/containerd.

---

## Order of work (do not skip ahead)

| # | Milestone | Scope | Status |
|---|-----------|--------|--------|
| 1 | **M7** | Image **pull / store / build** (+ thin CLI to exercise) | **Not started — do first** |
| 2 | **M8** | **Networking** / `-p` / **DNS** | Not started (join netns only today) |
| 3 | **M9** | **Volumes UX** / **compose** (KDL) | Not started |
| 4 | **M10** | **Daemonless engine CLI** (Docker-script surface) | Not started |
| 5 | **M11** | Perf gates vs Docker | Not started |

**Why this order:** without a local image store and pull/build, networking and
compose have nothing durable to attach to. A thin `pull`/`build`/`run` CLI is
part of M7 so images are testable; M10 widens flag/script parity after net and
volumes exist.

---

## Where we are today (gap vs Docker)

| Layer | Docker / Podman | rustrun today |
|-------|-----------------|---------------|
| OCI runtime | runc / crun | **Done** (`crates/rustrun`) |
| Image pull / store / build | dockerd / c/storage / BuildKit | **Not started** |
| Networking / `-p` / DNS | libnetwork / netavark | Join existing netns only |
| Volumes / compose | local vols + compose | OCI mounts only; no compose |
| Daemonless engine CLI | podman / docker CLI | OCI CLI only |

Cold create/start as `OCI_RUNTIME` can already beat runc. End-to-end
`docker pull && docker run` is **not** in this binary until M7+.

---

## Locked decisions

1. Keep OCI runtime argv (`create`/`start`/`run`/…) working; engine behind
   feature `engine` (or `rustrun engine …`) so Podman does not break.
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
docker run --rm IMG →  rustrun run --rm IMG   (host net OK until M8)
docker images/rmi   →  rustrun images / rmi
```

Pipeline: **registry → verify digests → local OCI layout → unpack layers →
write `config.json`+`rootfs` → in-process `libcrun` run**.

### Crates (planned)

| Crate | Role |
|-------|------|
| `crates/image-store` | OCI layout, tags, locks, GC |
| `crates/registry` | Distribution client (rustls) |
| `crates/image-build` | Dockerfile/Containerfile → layers |
| `crates/engine` | Orchestrates store+registry+bundle+libcrun |
| `crates/rustrun` | CLI feature `engine` |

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

**After images exist.** Provide bridge network, IPAM, NAT, `-p`/`-P`, and DNS
injection so containers are reachable like `docker run -p`.

- `--network=bridge|host|none` (engine default: bridge)
- Rootless: prefer pure-Rust userspace; document any temporary helper
- Exit: curl host→published port; DNS works inside container  

Checkboxes: TODO **M8.1–M8.7**.

---

## M9 — Volumes UX / compose (detail)

- Named volumes + `-v`/`--mount` → OCI mounts
- Compose-lite in **KDL** (services, build, ports, volumes, `depends_on`, nets)
- `rustrun compose up|down|ps`
- Optional importer from a minimal compose YAML fixture  

Checkboxes: TODO **M9.1–M9.5**.

---

## M10 — Daemonless engine CLI (detail)

Widen surface so common **Docker shell scripts** work with `rustrun` (or a
compatibility shim): `ps`, `logs`, `stop`, `rm`, `exec`, `-d`, `-e`, `--name`,
`--rm`, etc. Additive tests under `tests/engine/` — do **not** rewrite frozen
OCI Python tests.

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
