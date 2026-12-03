# Test environment for the binary-level suite (macOS, Apple Silicon)

This records how the binary-level test suite (`tests/test_*.py`, run through
`OCI_RUNTIME=<binary>`) is run on this machine, what was changed to make it run,
and what the results can and cannot prove.

Rules that apply throughout:

- The frozen test files (`tests/test_*.py`, `tests/tests_libcrun_*.c`) are **not**
  edited. Only the runner scripts under `tests/run-rust-tests-docker*.sh` and the
  build files they depend on changed.
- The reference binary is the **standard upstream** crun 1.30.1 release, x86-64.
  Distribution packages (Fedora, etc.) are not used as the reference.
- No gcc or C build of crun on the Mac. C tooling only runs inside the guest and
  container, where the harness installs it for the tests' own `tests/init`.

## Host

- macOS, `uname -m` = `arm64`.
- Docker is provided by OrbStack (`docker info` context `orbstack`). If
  `~/.orbstack/run/docker.sock` is missing, start OrbStack first (`open -a OrbStack`).
- No gpg, no Homebrew, no QEMU on the Mac. QEMU runs inside a container.

## Two ways to run the suite

### 1. Container (`tests/run-rust-tests-docker.sh`), x86-64 under emulation

- Base image `fedora:41`, platform `linux/amd64` (`CRUN_DOCKER_PLATFORM`). On this
  Mac that is x86-64 emulation, not a native kernel.
- Limitation seen: the emulated environment reports `mount_setattr: Function not
  implemented`, and the upstream reference fails 75 tests there. This is an
  emulation artifact. **Results from this container are not a valid
  reference comparison.**

### 2. x86-64 QEMU guest (the reference environment)

The whole suite runs inside a real x86-64 Fedora 41 kernel, booted by QEMU, so
the kernel is the one the tests expect. Nothing is installed on the Mac.

Layout (all under the gitignored `.oracle/`):

- `crun-1.30.1-linux-amd64`: upstream 1.30.1 static x86-64 binary. Verified
  against the release `CHECKSUMS` (SHA-256 matches). **GPG not verified**: no gpg
  on the Mac, and `crun.keyring` in the repo still needs checking.
- `Fedora-Cloud-Base-Generic-41-1.4.x86_64.qcow2`: Fedora 41 x86-64 cloud image
  from `http://mirror.etf.rs/fedora/releases/41/Cloud/x86_64/images/`. SHA-256
  `6205ae0c524b4d1816dbd3573ce29b5c44ed26c9fbc874fbe48c41c89dd0bac2`, matching
  the Fedora checksum file. The first download was aborted at about 460 MB and
  resumed with `curl -C -`.
- `vm/start-vm.sh`: runs inside a native arm64 Fedora container (`crun-vm`).
  Installs `qemu-system-x86-core`, `qemu-img`, `genisoimage`, `openssh-clients`.
  Creates a qcow2 overlay on the base image and resizes it to 40G. Builds a
  cloud-init NoCloud seed ISO (`genisoimage -volid cidata -joliet -rock`). Starts
  `qemu-system-x86_64 -machine pc -cpu max -accel tcg,thread=multi -smp 4 -m 4096`
  with SSH forwarded to `localhost:2222` inside the container. No `/dev/kvm`, so
  this is TCG (software emulation). It is slow but correct.
- `vm/guest-run.sh`: copied to the guest. Runs the inner harness twice, once with
  `CRUN_PREBUILT_RUSTRUN=/home/fedora/crun/target/debug/rustrun` and once with
  `CRUN_ORACLE=1 CRUN_ORACLE_BIN=/home/fedora/oracle/crun-1.30.1
  CRUN_ORACLE_VERSION=1.30.1`. Logs go to `/home/fedora/results/` and a `status`
  file records start, `rustrun_exit=`, `oracle_exit=`, and `finished`.

Reaching the guest: `docker exec crun-vm ssh -i /root/vmkey
-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222
fedora@localhost`.

The rustrun binary is built in an amd64 Fedora container (about 3.5 minutes) and
copied into the guest. Building it inside the guest under TCG is much slower.

## Architecture-specific problems found

1. **`tests/init` was an arm64 binary.** The Python suite runs `tests/init` as the
   container init. Copying the workspace from the Mac brought an aarch64 ELF
   (`e_machine` 0xb7). Under the guest it ran through `qemu-aarch64-static`,
   silently changing behavior. Fixed in the harness: it compares the ELF machine
   (`od -An -tx1 -j18 -N1`, `3e` for x86-64, `b7` for aarch64) and rebuilds when
   they differ. **All earlier amd64 container results and the first guest run were
   invalid because of this.**
2. **`configure.ac` pointed at a removed path.** `AC_CONFIG_SRCDIR` named
   `crates/crun/src/main.rs`, but the product binary is `crates/rustrun`. Any
   `./configure` run (including the harness rebuild of `tests/init`) failed. Fixed
   to `crates/rustrun/src/main.rs`.
3. **Pipefail in the harness.** With `set -o pipefail`, the `tests/init` ELF check
   failed silently when `tests/init` was missing, which exited the harness with
   no message. Fixed with `|| true` on that pipeline.
4. **Overlapping guest runs.** Two harness runs at once rewrote the same
   `build-aux/` and `config.status` and broke each other. Only one run may be active
   at a time. Check with `pgrep -fa "[g]uest-run"` before launching.
5. **TTY.** `docker run -t` did not give the tests a real TTY (`os.isatty(1)`
   stayed 0). `CRUN_TEST_PTY=1` runs each test under `script` for a real PTY.
6. **Sandbox process limits (host side).** Background `nohup ... &` jobs started
   from the host shell were killed. The guest run is started with
   `sudo setsid nohup ... &` through SSH, which survives.
7. **Hung CRIU checkpoint under TCG.** In `tests/test_checkpoint_restore.py`, a
   `rustrun checkpoint --pre-dump` stayed in `criu swrk` for more than 13 minutes
   inside the VM (the `memhog 10` helper was still alive). It was killed by hand.
   Whether the upstream oracle hangs the same way is not yet known. The harness now
   has a per-test timeout (below) so one hang cannot stall the run.
8. **Launch the guest job as a transient system unit.** Run
   `sudo systemd-run --unit=<name> /bin/sh /home/fedora/guest-run.sh`. An SSH-session
   background job is killed when logind removes the user slice. Pass the script to
   `/bin/sh` explicitly: executing it directly from the unit failed with 203/EXEC
   (permission denied). Under systemd `HOME` is unset, so `guest-run.sh`
   exports `HOME=/root`.
9. **`/home/fedora` must be traversable (`chmod o+x /home/fedora`).** The user-namespace
   mount tests run container processes as mapped uids that cannot walk into a `0700`
   home directory, giving `Permission denied`. The upstream oracle fails the same
   way before the fix.
10. **SELinux (Enforcing) blocks the eBPF device filter handed to systemd.** The
    Fedora 41 policy has no rule letting `init_t` run BPF programs loaded by an
    unconfined domain, so systemd logs `bpf-foreign: Failed to create foreign BPF
    program: Permission denied` (AVC `denied { prog_run } scontext=init_t
    tclass=bpf`, hidden by `dontaudit` until `semodule -DB`). All four
    `bpf-devices-*` tests then skip with "eBPF device filter not supported", on the
    upstream oracle as well. SELinux stays Enforcing. The local policy module
    `.oracle/vm/crun-test-bpf.te` allows exactly that access:
    `checkmodule -M -m -o m.mod crun-test-bpf.te && semodule_package -o m.pp -m m.mod
    && semodule -i m.pp` (needs the `checkpolicy` package).
11. **systemd scope creation is asynchronous.** `StartTransientUnit` returns a job
    path before the unit exists. rustrun now subscribes to `JobRemoved` first and
    waits for its own job before reading the pid's cgroup (and before returning from
    scope removal). Without that wait the pid still sat in the caller's cgroup, and a
    later cgroup kill took the harness down.
12. **`bpf(2)` command numbers.** `BPF_PROG_GET_FD_BY_ID` is 13 and `BPF_PROG_QUERY`
    is 16 (`enum bpf_cmd`); rustrun had 14 and 17 (`BPF_MAP_GET_FD_BY_ID`,
    `BPF_RAW_TRACEPOINT_OPEN`). A unit test now pins the numbers.
13. **Handshake file race.** Peers poll for `init-pid` and `create-error` and read them as
    soon as they exist. They were written as create-then-write, so a reader could see
    an empty file (`invalid init-pid ``` / `recv mount fd count: unexpected EOF`,
    about 40 % of `domainname` runs under TCG). They are now published atomically
    (temp file plus rename).
14. **SELinux blocks CRIU's helper tools.** CRIU runs `ip addr/route/rule save` and
    `iptables-save` with stdout redirected to a file in the image directory. The
    Fedora policy denies `ifconfig_t` / `iptables_t` write access to `user_home_t`
    (the suite lives under `/home/fedora`), so the network images came out empty and
    restore failed with `Magic mismatch`. Local module `.oracle/vm/crun-test-bpf.te`
    (v1.1) adds `allow {ifconfig_t iptables_t} user_home_t:file { write append ioctl
    getattr };`. SELinux stays Enforcing.
15. **Upstream CRIU 4.3.1 is required.** The distribution CRIU is too old for the
    page-server test (`>= 40300`). The guest uses the upstream 4.3.1 release built
    from source. The binary and checksums are kept in `.oracle/vm/criu/`
    (`criu.sha256`, `criu-4.3.1.tar.gz.sha256`).
16. **rust-criu socket handling (vendored fix in `third_party/rust-criu`).** The
    swrk socketpair is now `SOCK_CLOEXEC` with only the child end made inheritable,
    and the parent end is closed before `criu.wait()`. Before, a leaked descriptor
    kept the CRIU service alive after `PRE_DUMP` and `checkpoint --pre-dump` hung
    forever.
17. **`waitpid(None)` is not "any child".** In rustix it is `wait4(0)` (own process
    group). A restored init is a child in another group, so the restore reaper never
    saw it. `libcrun-sys` now uses `rustix::process::wait` for "any child".
18. **`std::fs` opens are `O_CLOEXEC`.** Descriptors for external namespaces handed to
    CRIU (`--inherit-fd`) must survive exec; `collect_namespace_inherit_fds` now
    clears `FD_CLOEXEC`.
19. **Checkpoint behaviour gaps (found by the suite, not by the environment).**
    Pre-dump needs `track_mem` plus the relative `--parent-path` validation of C;
    restore applies the mount restrictions in a `post-restore` hook; a failed restore
    removes the cgroup it created (C `fail:` path).
20. **`run --detach` returned before the init had exec'd.** Under TCG the forked init
    can be descheduled between reading `exec.fifo` and the final exec, so a caller
    reading `/proc/<pid>/cmdline` (or checkpointing) right after `run --detach` saw the
    runtime instead of the container command (about 1 run in 8 of the checkpoint
    file). C has the same window but its parent has more work left. rustrun now waits
    (bounded, 5 s) until `/proc/<pid>/exe` changes before `run --detach` returns.
21. **The test files are newer than the 1.30.1 oracle.** Some tests exercise features
    added after 1.30.1, so the oracle fails them; rustrun is held to the tests, not to
    the oracle, for those.
22. **User-namespace containers used `chroot` instead of `pivot_root`.** A chrooted
    process cannot create a user namespace, so `mount-add-mounts-nested-userns[-mountns]`
    (container `unshare(CLONE_NEWUSER)`) failed with `EPERM` and the test skipped itself
    ("cannot create a nested user namespace"). C always pivots when there is a mount
    namespace. rustrun now pivots and falls back to `chroot` only when the kernel
    refuses the pivot (`EINVAL` / `EPERM`, nested Docker/OrbStack). `--no-pivot` in a
    user namespace is unchanged.
23. **`hugepageLimits` were never written.** `hugetlb.<size>.max` (and `.rsvd.max`
    when present; `limit_in_bytes` on cgroup v1) is now written like C
    `write_hugetlb_resources`. `cgroup-resources-hugetlb-limits` failed on rustrun
    (`hugetlb.2MB.max` stayed `max`). The oracle also fails that test, but earlier
    for a different reason (1.30.1 predates the `.rsvd.max` check).
24. **The upstream oracle binary was verified.** `crun-1.30.1-linux-amd64` (sha256
    `86d1e6a0e769…c346a0`) has a good detached signature (`.asc` from the release page)
    by Giuseppe Scrivano, primary key `AC40 4C1C 0BF7 35C6 3FF4 D562 263D 6DF2 E163
    E1EA`, checked against the repo's `crun.keyring` (`gpg --import crun.keyring` first;
    the file is a listing plus armored blocks, not a binary keyring). The guest copy has
    the same hash.

25. **The guest `/tmp` is a 2 GB tmpfs.** Leaked CRIU test containers (`/init memhog 10`)
    and large `strace` outputs filled it and produced `ENOSPC` flakes (one was
    mistaken for CP.9). Before a long run: `ls /tmp`, kill stray `memhog` processes,
    remove old logs. Unit output files and scripts for the legs live in `/tmp`.
26. **Legs and how each one is launched** (`.oracle/vm/guest-run.sh`, `LEGS=` and
    `RUNTIMES=` select a subset):
    - `root`: `--all` through the inner harness (cgroupfs manager).
    - `pty`: one invocation per TTY test file under `script` (the harness stops at the
      first file with a failure, which hid every later file).
    - `systemd`: `CGROUP_MANAGER=systemd`, one invocation per file for the same reason,
      plus `annotation-systemd-force-cgroup-v1` run on its own after mounting a v1
      `name=systemd` hierarchy at `/sys/fs/cgroup/systemd` (the test needs that path
      to exist on a v2 host; it is mounted and removed by the script).
    - `selinux`: `process-selinux-label` under `systemd-run -p
      SELinuxContext=unconfined_u:unconfined_r:unconfined_t:s0`. A unit started by
      systemd runs as `unconfined_service_t`, which may not transition to the label
      the test asks for, and the oracle skips it there.
    - `rootless`: `systemd-run --uid=fedora --gid=fedora -p Delegate=yes` running
      `rootless-leg.sh`. Unit output must go to a file under `/tmp` that is **not**
      pre-created as root (`fs.protected_regular` in a sticky directory makes it
      unwritable for `fedora`; the results directory is blocked by SELinux). The log is
      copied afterwards.
    - `v1`: same as `root`, only meaningful after booting the guest with
      `grubby --update-kernel=ALL --args="systemd.unified_cgroup_hierarchy=0
      SYSTEMD_CGROUP_ENABLE_LEGACY_FORCE=1"` and rebooting (hybrid hierarchy). Revert
      with `grubby --remove-args=…` and reboot. The guest reboots fine (QEMU runs
      without `-no-reboot`); wait about 2 minutes for SSH.
27. **Root legs are started as transient units** (`systemd-run --wait --collect -p
    StandardOutput=file:/tmp/x`), with scripts run through `/bin/sh` because SELinux
    blocks executing a script directly from `/tmp`.
28. **Product defects the extra legs found** (all fixed): rootless `oomScoreAdj`
    written twice; `mknod` failure during device precreation aborting the container
    (C ignores per-device failures); `setns` into a user namespace must come first;
    a spurious stderr warning that broke `sysctl` output; cgroup creation denied
    rootless (C `can_ignore_cgroup_enter_errors`); Rust std aborting on an `OwnedFd`
    whose number `close_range` already closed (the child now only marks inherited
    descriptors close-on-exec); systemd resource errors being swallowed (C
    `fail_destroy`); the systemd scope path never enabling controllers along its
    path (C `systemd_finalize` → `enable_controllers`; visible only when a
    controller such as `hugetlb` was not yet enabled in `system.slice`).
29. **cgroup v1 / hybrid support was incomplete** and was only visible on the hybrid
    guest: the process was not placed in every hierarchy of `/proc/self/cgroup`, the
    container's per-controller mounts used the wrong sub-path (the child mounts before
    the parent enters the cgroup), `devices`/`net_cls`/`net_prio` writers were missing,
    `memory.disableOOMKiller` was never parsed (serde `camelCase` turns
    `disable_oom_killer` into `disableOomKiller`, the OCI key is `disableOOMKiller`),
    CRIU did not treat the v1 hierarchies as external mounts (C
    `checkpoint_cgroup_v1_mount` / `restore_cgroup_v1_mount`) so every dump failed
    with `doesn't have a proper root mount`, and the "cgroup v1 is deprecated"
    warning went to stderr instead of the (hidden by default) warning log.

30. **AppArmor needs a second guest.** Fedora's kernel has no AppArmor, so the three
    `process-apparmor-profile*` tests always skip there. They run in an Ubuntu 24.04
    x86-64 guest (`noble-server-cloudimg-amd64.img`, sha256 `04e8f246…b6c94`, matching
    Ubuntu's `SHA256SUMS`; the GPG signature of `SHA256SUMS` was not checked) booted by
    `.oracle/vm/start-vm-ubuntu.sh` in the same `crun-vm` container (TCG, 2 vCPU, 3 GB,
    SSH on `localhost:2223`, user `ubuntu`, same key). Setup: copy `tests/` (without
    `tests/libcrun`), the **x86-64 `tests/init` taken from the Fedora guest** (the one
    in git is arm64), the Fedora-built `rustrun` (it only needs glibc 2.39, Ubuntu 24.04
    has 2.39) and the 1.30.1 oracle; then `.oracle/vm/apparmor-leg.sh <binary>`. Both the
    oracle and rustrun pass all three tests there (not skips). Ubuntu sets
    `kernel.apparmor_restrict_unprivileged_userns=1` and a 0750 home directory; the
    latter exposed a product defect: after `unshare(CLONE_NEWUSER)` the container init
    wrote `userns-wait` through a **path** under the state directory, and a path walk
    through a directory owned by an unmapped id fails (`EACCES`). The init now uses the
    state directory fd it opened before the clone (as C does with its sync socket).
31. **Flakes are measured against the oracle with a loop, not a single run.** A rare
    failure is only meaningful next to the oracle's rate on the same guest. Run one test
    many times as root from `/home/fedora/crun` (`mount --make-rshared /` first, like the
    harness), with `PYTHONPATH=tests OCI_RUNTIME=<binary> INIT=tests/init
    RUN_TESTS=<name> python3 tests/<file>.py`, and keep the TAP log of each failure.
    `checkpoint-restore` this way: oracle 0/1500, rustrun 3/1500 (`first_cmdline` empty
    or still the runtime's), and 1500/1500 after the `start` fix (open items, CP.9).
    `checkpoint-restore-with-runc-config` fails on every run on the 1.30.1 oracle (it
    does not hand `/etc/criu/runc.conf` to CRIU), so that one only measures rustrun.
    Under TCG, `pkill -f <pattern>` over `ssh` also matches the remote shell whose
    command line contains the pattern; anchor it (`pkill -f "^sh /tmp/loop"`).
32. **CRIU configs leak from one runtime's legs into the next.** The checkpoint tests
    write `/etc/criu/annotation.conf`, `crun.conf` and `runc.conf` and remove them only
    when the test passes. CRIU reads them for every later dump and restore: the file
    named by the `org.criu.config` annotation, else `crun.conf`, else `runc.conf`. The
    1.30.1 oracle fails `checkpoint-restore-with-annotation-config` and leaves all
    three behind. The next `checkpoint-restore-with-runc-config` (the oracle's or
    rustrun's) then dumps with `crun.conf` (`log-file=test-crun.log`) and fails with
    "log file not found: …/runc-dump.log". This was the intermittent runc-config
    failure in the full root legs. It is reproduced every time by running the oracle's
    test before rustrun's, and C's precedence is the same. `guest-run.sh` now deletes
    those three files before and after every leg (`clean_criu_configs`). The same
    change removed a stray copy of the v1 `name=systemd` block that sat above the
    script's `#!/bin/sh` line and ran, half-defined, at the start of every run.

## Harness changes (runner scripts and build files)

| Change | Why |
|--------|-----|
| Fail on any `^not ok ` TAP line | The Python runner always exits 0, so failures were hidden |
| `CRUN_TEST_PTY=1` runs each test under `script` | Gives a real PTY for TTY-gated tests |
| `CRUN_TEST_TTY=1` passes `docker -t` (opt-in) | Interactive terminal runs only |
| `CRUN_ORACLE=1` + `CRUN_ORACLE_BIN` + `CRUN_ORACLE_VERSION` | Runs the same suite against the reference binary, with a version check |
| `CRUN_DOCKER_PLATFORM` (default `linux/amd64`) | x86-64 reference |
| `tests/init` ELF machine check | Prevents a foreign-arch init from being used |
| `CRUN_TEST_TIMEOUT` (default 1200 s) per test file, via `timeout -k 60` | A hung test is recorded as `not ok` and its children are killed, instead of stalling the run |
| CRIU enabled by default (`seccomp,systemd,criu`) | Lets the CRIU tests run instead of skipping |
| `guest-run.sh` deletes `/etc/criu/{annotation,crun,runc}.conf` around every leg | A failed checkpoint test's leftover config changed the next runtime's CRIU runs (item 32) |
| `configure.ac` `AC_CONFIG_SRCDIR` set to `crates/rustrun` | Makes `./configure` work again |

## Results recorded (binary-level suite, `--all`)

| Date | Binary | Environment | ok | not ok | #SKIP | Valid? |
|------|--------|-------------|----|--------|-------|--------|
| 2026-12-02 | `rustrun` | amd64 container, emulated kernel, arm64 `tests/init` | 468 | 57 | 76 | No |
| 2026-12-02 | upstream 1.30.1 | amd64 container, emulated kernel | 450 | 75 | 72 | No |
| 2026-12-02 | `rustrun` | arm64 native | 529 | 11 | 73 | Not the pinned oracle, Fedora defaults |
| 2026-12-02 | `rustrun` | x86-64 QEMU guest, partial, aborted at a hung checkpoint | 361 ok, 94 not ok at last check | - | - | Partial, correct `tests/init` |
| 2026-12-02 | `rustrun` | x86-64 QEMU guest, complete, after the fixes above (cgroupfs manager) | 540 | **0** | 38 | **Yes** |
| 2026-12-02 | upstream 1.30.1 | x86-64 QEMU guest, complete, same harness | 493 | 47 | 39 | Yes (reference; tests are newer than 1.30.1) |
| 2026-12-02 | `rustrun`, `CGROUP_MANAGER=systemd`: `test_cgroup_setup`, `test_start`, `test_cgroup_resources`, `test_update` | x86-64 QEMU guest | 101 | **0** | 17 | Yes |
| 2026-12-02 | `rustrun`, under a PTY (`script`): `test_terminal`, `test_tty`, `test_exec`, `test_detach` | x86-64 QEMU guest | 38 | 4 | 0 | Yes; the 4 failures are test bugs, see below |

| 2026-12-02 | `rustrun`, rootless leg (user `fedora`, `Delegate=yes`) | x86-64 QEMU guest | 540 | **0** | 230 | Yes |
| 2026-12-02 | `rustrun`, systemd leg incl. `test_resources.py` and force-cgroup-v1 | x86-64 QEMU guest | 115 | **0** | 19 | Yes |
| 2026-12-02 | `rustrun`, selinux leg (`unconfined_t`): `process-selinux-label` | x86-64 QEMU guest | 1 | **0** | 0 | Yes (a real pass, not a skip) |
| 2026-12-02 | `rustrun`, cgroup v1 (hybrid) root leg | x86-64 QEMU guest | 537 | 3 | 68 | Yes; the 3 failures also fail on the oracle (`cgroup-cpu-realtime`: kernel without `RT_GROUP_SCHED`; `mount-ro-cgroup`: test expects v2; `checkpoint-restore-with-runc-config`: CP.9 flake) |
| 2026-12-02 | `rustrun`, root leg re-run on cgroup v2 after the v1 work | x86-64 QEMU guest | 540 | **0** | 38 | Yes |

Notes: TAP `#SKIP` lines are counted in the `ok` total. The arm64 row is not a
reference comparison (Fedora default crun, not 1.30.1, and not x86).

### Skip audit (the 38 skips of the complete rustrun run)

Every skip is environmental or a defect of the test itself, and the upstream oracle
skips the same tests in the same environment (the oracle skips one more:
`process-selinux-label`, which rustrun runs and passes).

| Skips | Reason | Can they run here? |
|-------|--------|--------------------|
| `memory-disable-oom`, `v1-subsystems`, `v1-exec-cgroup-subpath`, `resources-cpu-quota-minus-one` | need cgroup v1 | Yes on the hybrid guest (v1 leg): all four pass |
| `cgroup-owner-delegation`, `run-rootless-netns-with-userns` | need rootless mode | Yes (rootless leg): pass |
| `cgroup-cpu-realtime` | realtime needs cgroup v1 **and** a kernel with `CONFIG_RT_GROUP_SCHED`; Fedora's kernel has none (fails on the oracle in the v1 leg too) | No, not without a custom kernel |
| `sd-notify-proxy`, `annotation-systemd-subgroup`, `annotation-delegate-cgroup[-dotdot]`, `annotation-systemd-force-cgroup-v1` | need `CGROUP_MANAGER=systemd` (the last also a v1 `name=systemd` mount) | Yes (systemd leg): all pass |
| 18 TTY tests (`terminal-*`, `console-socket`, `test-*-tty`, `exec-test-uid-tty`) | need a TTY on stdout | Yes under `script`: all pass except 4, which fail on the oracle too |
| `process-apparmor-profile*` (3) | AppArmor not available (Fedora's kernel is built without it) | Yes in the Ubuntu 24.04 guest (item 30): all three pass |
| `sysctl-kernel-hostname`, `sysctl-multiple` | the test skips on any error mentioning "sysctl"; crun and rustrun both reject `kernel.hostname` with the same message ``the sysctl `kernel.hostname` conflicts with OCI field `hostname` `` | No: the test cannot reach its assertion on any runtime |
| `annotation-pidfd-receiver` | the test calls `tests/init check-feature pidfd`, which `init.c` does not implement ("unknown feature") | No: a defect of the suite, skipped on every runtime |
| `setgroups-deny`, `additional-gids-setgroups-deny` | only meaningful for non-root | Yes (rootless leg): pass |
| `mount-propagation-shared` | skipped by the test: known upstream issue 2392 | No |

The 4 failures under a PTY (`terminal-allocation`, `terminal-detach`, `terminal-exec`,
`terminal-exec-no-tty`) are defects of the tests and fail identically on the oracle:
`test_terminal_allocation` runs `/init isatty` without the fd argument `init` requires,
and the other three use `--detach` with a terminal and no `--console-socket`, which
crun rejects by design.

## Open items

- Fixed: the `test_checkpoint_restore.py` flake (CP.9). The tests start the container
  with `run --detach` without waiting for it, poll `state` until `running`, then read
  `/proc/<pid>/cmdline`. `start` unlinked `exec.fifo` (which makes `state` say
  `running`) before the init had even woken up, and inside `execve` the kernel tears
  down the forked runtime's address space, which is far larger than C crun's and takes
  milliseconds under TCG. The cmdline read then saw the runtime's argv or an empty one.
  `start` now writes the fifo, waits until the init drops its `O_CLOEXEC` end (`POLLERR`
  on the write end) and the new cmdline is in place, and only then unlinks. Measured
  with item 31: 3/1500 before, 1500/1500 after (oracle 0/1500). The earlier
  `runc-dump.log not found` reports were the same race seen through another test.
- Fixed: `rustrun --version | head -1` panicked on `EPIPE`, and `> /dev/full` panicked
  on `ENOSPC`. The Rust runtime ignores `SIGPIPE`; rustrun now restores `SIG_DFL` at
  startup (also for every child it spawns) and its CLI output ignores write errors like
  C `printf`. Both now match the oracle (exit 141, exit 0).
- Not reproduced (CP.13): leaked `/init memhog 10` processes after failed CRIU tests.
  With `ENOSPC` injected into the pre-dump test at several tmpfs sizes, neither rustrun
  nor the oracle left a process or a container behind, and 3 full CRIU file runs left
  none. The earlier leaks were from manually killed runs and a full `/tmp` (item 25).
- The TTY, systemd, selinux, rootless and v1 legs are all part of `guest-run.sh` now.
- Tests that cannot pass on any runtime as written (test defects, reported rather than
  edited): `sysctl-kernel-hostname` and `sysctl-multiple` (skip on the always-rejected
  `kernel.hostname`), `annotation-pidfd-receiver` (`init` has no `check-feature
  pidfd`), and `terminal-allocation`, `terminal-detach`, `terminal-exec`,
  `terminal-exec-no-tty` (fail under a PTY on the oracle as well).
- `process-apparmor-profile*` run in the Ubuntu guest (item 30), not in the Fedora
  guest. `cgroup-cpu-realtime` needs a kernel with `CONFIG_RT_GROUP_SCHED` (neither
  Fedora's nor Ubuntu's stock kernel has it).