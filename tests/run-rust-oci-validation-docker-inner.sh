#!/usr/bin/env bash
# Inner half of run-rust-oci-validation-docker.sh (runs inside Linux).
set -euo pipefail

FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd}"

echo "==> installing packages"
dnf -y install \
  gcc gcc-c++ make automake autoconf libtool pkgconf-pkg-config \
  python3 git curl rsync util-linux golang \
  libseccomp-devel libcap-devel yajl-devel systemd-devel \
  json-c-devel glibc-static perl-Test2-Harness \
  >/tmp/dnf.log 2>&1 || {
  tail -80 /tmp/dnf.log
  exit 1
}

if ! command -v rustup >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  echo "==> installing rustup (stable)"
  saved_cargo_home="${CARGO_HOME-}"
  unset CARGO_HOME
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --default-toolchain stable --profile minimal
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
  if [[ -n "$saved_cargo_home" ]]; then
    export CARGO_HOME="$saved_cargo_home"
  fi
fi
# shellcheck disable=SC1091
[[ -f "$HOME/.cargo/env" ]] && source "$HOME/.cargo/env"
export PATH="${HOME}/.cargo/bin:${PATH}"
if [[ -f rust-toolchain.toml ]]; then
  rustup show >/dev/null
fi

if findmnt -T /src 2>/dev/null | grep -Eiq 'virtiofs|fuse|9p|osxfs|grpcfuse'; then
  echo "==> copying tree to /work (shared FS is unsafe for mount ns)"
  rm -rf /work
  mkdir -p /work
  rsync -a \
    --exclude '.git/' \
    --exclude 'target/' \
    --exclude 'target-linux/' \
    --exclude '.cargo-docker/' \
    --exclude '.testsuite-run-*/' \
    /src/ /work/
  if [[ -d /src/.cargo-docker ]]; then
    export CARGO_HOME=/src/.cargo-docker
  fi
  # Keep caller CARGO_TARGET_DIR when set (amd64 cross-host uses
  # target-linux-amd64); otherwise default under /work.
  if [[ -z "${CARGO_TARGET_DIR:-}" || "$CARGO_TARGET_DIR" == /src/* ]]; then
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR/\/src\//\/work\/}"
  fi
  if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
    export CARGO_TARGET_DIR=/work/target-linux
  fi
  cd /work
fi

echo "==> arch=$(uname -m) goarch probe"
uname -m

echo "==> building rustrun (features=$FEATURES)"
BUILD_ARGS=(-p rustrun)
if [[ -n "$FEATURES" ]]; then
  BUILD_ARGS+=(--features "$FEATURES")
fi
cargo build "${BUILD_ARGS[@]}"

BIN="${CARGO_TARGET_DIR:-target}/debug/rustrun"
if [[ ! -x "$BIN" ]]; then
  BIN="${CARGO_TARGET_DIR:-target}/debug/crun"
fi
if [[ ! -x "$BIN" ]]; then
  echo "error: missing rustrun/crun under ${CARGO_TARGET_DIR:-target}/debug" >&2
  exit 1
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
export RUNTIME="$BIN"
echo "RUNTIME=$RUNTIME"
"$RUNTIME" --version || true

if mount --make-rshared / 2>/dev/null; then
  echo "==> mount --make-rshared /"
fi

WORKDIR="${TMPDIR:-/var/tmp}/crun-oci-validation-$$"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
cd "$WORKDIR"

echo "==> cloning opencontainers/runtime-tools"
git clone --depth=1 https://github.com/opencontainers/runtime-tools
cd runtime-tools

# runtime-tools only vendors rootfs-{amd64,386}.tar.gz. On aarch64, build a
# minimal busybox rootfs so GOARCH=arm64 validation can untar.
GOARCH_PROBE="$(go env GOARCH 2>/dev/null || true)"
if [[ ! -f "rootfs-${GOARCH_PROBE}.tar.gz" ]]; then
  echo "==> synthesizing rootfs-${GOARCH_PROBE}.tar.gz (busybox)"
  dnf -y install busybox >/tmp/dnf-busybox.log 2>&1 || true
  BB="$(command -v busybox || true)"
  if [[ -z "$BB" ]]; then
    echo "error: no rootfs-${GOARCH_PROBE}.tar.gz and busybox not installed" >&2
    exit 1
  fi
  rm -rf /tmp/oci-rootfs-synth
  mkdir -p /tmp/oci-rootfs-synth/{bin,dev,etc,proc,sys,tmp,usr/bin,usr/sbin,sbin,root,run,var/tmp}
[tool_request: Read]
- path: /Users/thempaleseed/Documents/crun/RUST_CONVERSION_TODO.md
- offset: 500
- limit: 15
[tool_request: CallDynamicTool]
- namespace: cursor
- toolName: TodoWrite
- arguments: {"merge":true,"todos":[{"id":"oci-retest","content":"Re-run OCI validation after stdio/seccomp/mount-order fixes","status":"completed"},{"id":"oci-remaining-fails","content":"Fix remaining OCI fails (prop/uid_mappings/ns_nopath/mounts)","status":"in_progress"}]}
  cp -a "$BB" /tmp/oci-rootfs-synth/bin/busybox
  # Install every applet busybox knows (runtimetest expects a fuller userland
  # than a hand-picked symlink list).
  chroot /tmp/oci-rootfs-synth /bin/busybox --install -s /bin 2>/dev/null \
    || /tmp/oci-rootfs-synth/bin/busybox --install -s /tmp/oci-rootfs-synth/bin
  printf 'root:x:0:0:root:/root:/bin/sh\n' >/tmp/oci-rootfs-synth/etc/passwd
  printf 'root:x:0:\n' >/tmp/oci-rootfs-synth/etc/group
  : >/tmp/oci-rootfs-synth/etc/resolv.conf
  tar -C /tmp/oci-rootfs-synth -czf "rootfs-${GOARCH_PROBE}.tar.gz" .
  rm -rf /tmp/oci-rootfs-synth
fi
export GOCACHE="${TMPDIR:-/var/tmp}/gocache"
export TMPDIR="${TMPDIR:-/var/tmp}"
export XDG_RUNTIME_DIR=/run

# Same skip list as tests/oci-validation/run-tests.sh (C CI).
VALIDATION_TESTS=$(make print-validation-tests | tr ' ' '\n' | grep -Ev \
  "(hooks_stdin|misc_props|start|cgroup|readonly_paths|kill|masked_paths|seccomp|process|pidfile|hostname|delete)" \
  | tr '\n' ' ')
export VALIDATION_TESTS
export TAPTOOL=yath

echo "==> building runtime-tools validation binaries"
make -j"$(nproc)" runtimetest validation-executables

echo "==> running localvalidation"
echo "VALIDATION_TESTS=$VALIDATION_TESTS"
make localvalidation
