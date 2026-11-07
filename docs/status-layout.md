# On-disk container state layout (M1.5.1)

Interoperability requirement: Rust status read/write must accept and produce
the same files as the C `status.c` / lifecycle path.

## State root

Resolved by `get_run_directory`:

1. Explicit `libcrun_context_t.state_root` if set
2. Else `$XDG_RUNTIME_DIR/crun` when `XDG_RUNTIME_DIR` is non-empty
3. Else `/run/crun`

Created with mode `0700` if missing.

Per-container directory: `<state_root>/<id>/` (`libcrun_get_state_directory`).

Shared empty dir for masked paths: `<state_root>/.empty-directory` (mode `0555`).

## Files under `<state_root>/<id>/`

| path | role |
|---|---|
| `status` | JSON status blob (see below); written atomically via `status.tmp` then `rename` |
| `config.json` | Copy of the OCI config used at create (`libcrun_copy_config_file`) |
| `exec.fifo` | Create→start handoff FIFO |
| `seccomp.bpf` | Generated seccomp filter (when applicable) |

Other runtime artifacts may appear (notify sockets, etc.); status JSON and
`config.json` are the primary interop surfaces for M1.5.

## `status` JSON schema (keys)

Written by `libcrun_write_container_status` (beautified JSON object):

| key | type | notes |
|---|---|---|
| `pid` | number | init pid |
| `process-start-time` | number | from `/proc/<pid>/stat`; `ULLONG_MAX` if process already exited at write |
| `cgroup-path` | string | may be `""` |
| `scope` | string | may be `""` |
| `rootfs` | string | required |
| `systemd-cgroup` | bool | |
| `bundle` | string | |
| `created` | string | timestamp |
| `owner` | string | optional (omitted if unset) |
| `detached` | bool | |
| `no-new-keyring` | bool | |
| `external_descriptors` | string | optional JSON string payload |
| `rootfs-mount-id` | number | optional; only if non-zero |

## Live state (not on disk)

`creating` / `created` / `running` / `stopped` / `paused` are probed via pid
validity + cgroup freezer (`libcrun_status_get_state`), not stored in `status`.
