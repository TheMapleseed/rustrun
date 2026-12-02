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
| `configure.ac` `AC_CONFIG_SRCDIR` set to `crates/rustrun` | Makes `./configure` work again |

## Results recorded (binary-level suite, `--all`)

| Date | Binary | Environment | ok | not ok | #SKIP | Valid? |
|------|--------|-------------|----|--------|-------|--------|
| 2026-12-02 | `rustrun` | amd64 container, emulated kernel, arm64 `tests/init` | 468 | 57 | 76 | No |
| 2026-12-02 | upstream 1.30.1 | amd64 container, emulated kernel | 450 | 75 | 72 | No |
| 2026-12-02 | `rustrun` | arm64 native | 529 | 11 | 73 | Not the pinned oracle, Fedora defaults |
| 2026-12-02 | `rustrun` | x86-64 QEMU guest, partial, aborted at a hung checkpoint | 361 ok, 94 not ok at last check | - | - | Partial, correct `tests/init` |

Notes: TAP `#SKIP` lines are counted in the `ok` total. The arm64 row is not a
reference comparison (Fedora default crun, not 1.30.1, and not x86). The guest row
is the first run with the correct `tests/init`. It was stopped and restarted, so the
final numbers come from the restarted run (see the status file in the guest).

## Still required for an identical-behavior run

- A complete `rustrun` run and a complete upstream 1.30.1 run in the guest, with
  the same harness and no manual kills.
- GPG verification of the upstream binary against the repo's `crun.keyring`.
- Triage of the Rust-only failures (mount-flag EINVAL on file bind mounts and
  remounts, device-cgroup `allow-access` / `deny-devices`) against the upstream
  result in the same VM.
- The PTY/terminal failures (`test-stdin/stdout/stderr-tty`, `terminal-detach`,
  `terminal-exec`, `exec-test-uid-tty`, `exec-getpgrp`) under `CRUN_TEST_PTY=1`.
- Whether upstream 1.30.1 also hangs in `test_checkpoint_restore.py` under TCG.
- Audit of each `#SKIP` (NUMA, AppArmor, SELinux, cgroup v1, nested userns, nullb,
  hugepages, idmapped, systemd not PID 1, ...) to decide which can be made to run in
  the guest.
