# Rust create / run process model

Subset of the C `libcrun_run_linux_container` graph used by the product Rust path.

## Roles

| Role | Who | Notes |
|------|-----|--------|
| CLI / parent | `crun` calling `libcrun::create` / `run` | Owns status file, notify socket wait, optional console proxy |
| Intermediate (optional) | child after first fork | Joins / creates userns; parent writes uid/gid maps; unshares remaining ns |
| Init | final container PID 1 | Pivot/chroot, mounts finalize, hooks, seccomp, exec |

## Sync points (create)

1. Parent forks intermediate (or uses `clone3` + `CLONE_INTO_CGROUP` when available).
2. If userns: child pauses; parent writes `setgroups`/`gid_map`/`uid_map` (or `newuidmap`/`newgidmap` when non-root).
3. Child unshares remaining namespaces; parent enters cgroup / systemd scope.
4. Delayed pidns: after pivot, child may `setns` into a held pidns and `fork` again so init is PID 1 (`sync_init_pid`).
5. Child writes status / opens `exec.fifo`; parent returns from `create`.
6. `start` / `run`: parent opens fifo write side; child reads one byte, runs startContainer hooks, applies seccomp/LSM, execs process.

## `run` extras

- Non-detach: parent waits on init; optional poststop hooks + delete.
- Notify: host binds `NOTIFY_SOCKET`; waits for `READY=1` when requested.
- Terminal: child sends master fd over console socket; parent proxies with `RingBuffer`.

## Parity notes (vs historical C)

Most create/run/exec sync and wait paths are at C parity on the Rust product
binary (prefork/keep, terminal epoll + signalfd/notify/seccomp-notify drain,
early pidns fork, OPEN_TREE namespace, hooks via `run_hook_process`). Remaining
product gaps are tracked under Milestone 4–5 (handler dynload plugins, CRIU
nested-netns harness, bindings, C tree removal)—not as missing create graph
nodes.
