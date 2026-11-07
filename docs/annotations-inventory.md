# crun / run.oci annotation inventory

Consumed by the C runtime today. Preserve keys and semantics when moving
loaders or annotation accessors to Rust (`M1.3.9`).

## Features `potentiallyUnsafeConfigAnnotations` prefixes

From `container.c` `potentially_unsafe_annotations[]`:

| prefix / key | notes |
|---|---|
| `module.wasm.image/variant` | wasm handler selection |
| `io.kubernetes.cri.container-type` | CRI sandbox vs container |
| `run.oci.` | crun extension namespace (prefix) |
| `org.criu.` | CRIU config (prefix) |
| `krun.` | libkrun (prefix) |

## Exact keys read via `find_annotation` / string map

| key | location |
|---|---|
| `run.oci.hooks.stdout` | `container.c` |
| `run.oci.hooks.stderr` | `container.c` |
| `run.oci.seccomp.plugins` | `container.c` |
| `run.oci.seccomp.receiver` | `container.c` (+ `RUN_OCI_SECCOMP_RECEIVER` env) |
| `run.oci.seccomp_fail_unknown_syscall` | `container.c` |
| `run.oci.seccomp_bpf_data` | `container.c`, `seccomp.c` |
| `run.oci.handler` | `custom-handler.c`, `handlers/*` |
| `run.oci.mount_context_type` | `linux.c` |
| `run.oci.systemd.force_cgroup_v1` | `linux.c` |
| `run.oci.keep_original_groups` | `linux.c` |
| `run.oci.pidfd_receiver` | `linux.c` |
| `run.oci.delegate-cgroup` | `cgroup.c` |
| `run.oci.systemd.subgroup` | `cgroup-systemd.c` |
| `module.wasm.image/variant` | `handlers/handler-utils.c` |
| `io.kubernetes.cri.container-type` | `custom-handler.c` |
| `org.criu.config` | `criu.c` |
| `krun.variant` | `handlers/krun.c` |
| `krun.cpus` / `krun.ram_mib` / `krun.nested_virt` / `krun.custom_kernel` / `krun.gpu_flags` / `krun.tap_name` / `krun.use_passt` | `handlers/krun.c` |

## Features JSON annotation fields (emitted, not consumed)

| key |
|---|
| `run.oci.crun.checkpoint.enabled` |
| `run.oci.crun.commit` |
| `run.oci.crun.version` |
| `run.oci.crun.wasm` |
| `io.github.seccomp.libseccomp.version` (when seccomp built) |
