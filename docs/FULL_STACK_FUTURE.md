# Full container stack in one Rust binary (future work)

**Status:** planning (post M0–M6 OCI runtime conversion)  
**Goal:** a single pure-Rust binary that is **better and faster than Docker** for
the common path: pull/run/stop/rm images and containers on a minimal Linux OS
— without a privileged daemon as the default model.

This document is the roadmap annotation. The **shipped product today** remains
the OCI runtime in `crates/rustrun` (also built as `crun` for Podman/CRI-O/
containerd drop-in). Full-stack work must not regress that runtime contract
or the frozen suite.

---

## Where we are today (honest gap vs Docker)

Docker (and Podman) are **engines**. crun is the **runtime** they call.

| Layer | Docker / Podman today | This repo today | Closeness |
|-------|----------------------|-----------------|-----------|
| OCI runtime (namespaces, cgroups, mounts, seccomp, exec) | runc / crun | **Rust `crates/rustrun`** | **Done** (~100% of this layer) |
| Image pull / push / store | dockerd / containers/storage + containers/image | — | **0%** |
| Image build | BuildKit / buildah | — | **0%** |
| Content trust / registries | distribution client | — | **0%** |
| Networking (bridge, DNS, port publish) | libnetwork / netavark + aardvark | join existing netns only | **~5%** |
| Volumes / bind / named volumes | local volume drivers | OCI mounts only | **~10%** |
| Daemon / API / UX | dockerd + CLI | OCI CLI only | **~5%** |
| Compose / multi-container | compose | — | **0%** |
| Rootless-by-default UX | dockerd rootless / podman | runtime supports rootless; no engine UX | **partial** |

**Rough overall:** we are **complete on the runtime that Docker shells out to**,
and **early on a Docker-class one-binary engine**. Cold-start container create is
already in crun’s historic strength (low RSS, fast vs runc). Beating Docker
end-to-end means owning image+net+UX with the same discipline — not only the
runtime.

**What “faster than Docker” already means here:** when Podman/containerd use
this binary as `OCI_RUNTIME`, create/start overhead is the Rust runtime path
(no Go re-exec, no historic crun C). We do **not** yet beat Docker on
`docker pull && docker run` wall-clock, because those steps are not in this
binary.

---

## Product decision (locked for M7+)

1. **Keep** the OCI runtime as a first-class, spec-compatible mode (`crun run`,
   `crun create`, …) so Podman/CRI-O/containerd keep working.
2. **Add** an integrated engine mode in the **same** workspace / eventually the
   same binary (feature-gated), pure Rust, `#![forbid(unsafe_code)]` in business
   crates — same rules as [AGENTS.md](../AGENTS.md).
3. **Do not** delete frozen tests (`tests/test_*.py`, `tests/libcrun/`,
   libocispec for that suite). They remain the runtime parity bar.
4. Prefer **daemonless** by default (Podman-like); optional long-running supervisor
   only if measured wins require it.
5. Config for the engine layer: prefer **KDL** where we choose a format
   (not for OCI `config.json`, which stays JSON by spec).

---

## Milestone 7 — Engine spine (images + run)

**Goal:** `crun-engine run IMAGE CMD` (name TBD) pulls (or uses local) an image,
unpacks a rootfs, synthesizes an OCI bundle, invokes the existing Rust runtime
in-process (no subprocess to another runtime).

### M7.1 Image store (pure Rust)

- [ ] Content-addressed blob/store crate (`crates/image-store` or similar)
- [ ] OCI image layout + docker registry v2 pull (HTTPS)
- [ ] Unpack layers → rootfs (overlay or fuse-overlayfs / hardlink where safe)
- [ ] Annotation: store path (`XDG_DATA_HOME` / `/var/lib/…`) documented

### M7.2 Bundle synthesis

- [ ] Map image config → OCI `config.json` (env, entrypoint, cmd, user, mounts)
- [ ] Wire existing `libcrun` create/run **in-process** (no `exec` of `crun`)
- [ ] Preserve OCI annotations needed by kube/cri (`io.kubernetes.*`, etc.)

### M7.3 Minimal CLI surface

- [ ] `pull` / `run` / `ps` / `rm` / `rmi` / `images` (engine subcommands or
      `crun engine …` to avoid breaking OCI argv)
- [ ] Rootless default path documented and tested

**Exit:** pull a public image and run `/bin/true` with one binary; frozen OCI
suite still green when invoked as pure runtime.

---

## Milestone 8 — Networking & publish

- [ ] Per-container netns + bridge/CNI-less simple NAT (or embed netavark-class
      logic in Rust)
- [ ] Port publish (`-p`)
- [ ] Optional DNS (aardvark-class or minimal stub)

**Exit:** `run -p 8080:80` reaches a container HTTP server from the host.

---

## Milestone 9 — Volumes, build, compose-lite

- [ ] Named volumes + bind mounts UX
- [ ] Build: Dockerfile/Containerfile → image (reuse buildah/buildkit ideas in
      Rust, or stage an external builder before in-tree)
- [ ] Compose-lite: multi-container KDL file (networks + depends_on)

---

## Milestone 10 — Performance & “better than Docker” bar

Measurable gates (document numbers in CI):

| Metric | Bar |
|--------|-----|
| Cold `run` image→exit 0 (cached image) | Faster than Docker Desktop / dockerd on same host |
| RSS of one-shot run | Below dockerd+containerd equivalent path |
| Daemonless rootless run | Works without root and without a user daemon if possible |
| OCI runtime suite | Still green (`OCI_RUNTIME=…/rustrun`) |

---

## What stays annotated so the runtime keeps working

| Annotation / knob | Why it must remain |
|-------------------|--------------------|
| Cargo features `seccomp`, `systemd`, `criu`, Wasm/krun handlers | Optional capability surface; Podman probes `crun --version` / features JSON |
| OCI `run.oci.*` annotations | Existing Podman/CRI behavior |
| `libcrun-capi` + `tests/libcrun/libcrun.h` | Python/Lua + frozen C unit ABI |
| Frozen Python/C suites | Parity bar — **not** deleted as “replaced C” |
| `tests/libcrun/**` historic C | Test/fuzzer only — **not** product |

---

## Non-goals (still)

- Rewriting the Linux kernel, CRIU, or entire Wasm engines in-tree
- Breaking OCI runtime argv compatibility to shoehorn engine commands
- Replacing Podman/containerd overnight; we absorb their engine layers
  incrementally behind features
