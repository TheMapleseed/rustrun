#!/usr/bin/env bash
# Inner half of run-rust-containerd-docker.sh (runs inside the containerd image).
#
# Builds crun, installs it as /usr/bin/runc (containerd RUNC_FLAVOR=crun),
# then runs containerd integration tests.
set -euo pipefail

FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd}"

if [[ "$(id -u)" != 0 ]]; then
  echo "error: run as root" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "==> installing curl"
  apt-get update -qq
  apt-get install -y -qq curl >/tmp/apt-curl.log 2>&1 || {
    tail -40 /tmp/apt-curl.log
    exit 1
  }
fi

WORKDIR=/crun
cd "$WORKDIR"

if ! command -v rustc >/dev/null 2>&1; then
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

if [[ -f "$WORKDIR/rust-toolchain.toml" ]]; then
  (cd "$WORKDIR" && rustup show >/dev/null)
fi

echo "==> building crun (features=$FEATURES)"
BUILD_ARGS=(-p rustrun)
if [[ -n "$FEATURES" ]]; then
  BUILD_ARGS+=(--features "$FEATURES")
fi
(cd "$WORKDIR" && cargo build --release "${BUILD_ARGS[@]}")
RS_BIN="${CARGO_TARGET_DIR:-$WORKDIR/target}/release/rustrun"
if [[ ! -x "$RS_BIN" ]]; then
  RS_BIN="${CARGO_TARGET_DIR:-$WORKDIR/target}/release/crun"
fi
RS_BIN="$(cd "$(dirname "$RS_BIN")" && pwd)/$(basename "$RS_BIN")"
if [[ ! -x "$RS_BIN" ]]; then
  echo "error: missing $RS_BIN" >&2
  exit 1
fi

# C tests/containerd/run-tests.sh: `cp crun /usr/bin/runc`.
install -m 0755 "$RS_BIN" /usr/bin/runc
install -m 0755 "$RS_BIN" /usr/local/bin/runc
# Also as crun for any path that looks up the binary by name.
install -m 0755 "$RS_BIN" /usr/bin/crun
install -m 0755 "$RS_BIN" /usr/local/bin/crun
echo "runc=$(command -v runc)"
runc --version || true

mount --make-rshared / 2>/dev/null || true
ulimit -u unlimited || true
export PATH="${PATH}:${PWD}/bin"

cd /root/go/src/github.com/containerd/containerd

TESTFLAGS_BASE="-timeout 120m -no-criu -test.v"
if [[ -n "${CONTAINERD_TESTFLAGS-}" ]]; then
  TESTFLAGS_BASE="$TESTFLAGS_BASE $CONTAINERD_TESTFLAGS"
fi

if [[ "${1:-}" == "--smoke" ]]; then
  echo "==> containerd integration smoke"
  # Narrow focus: core runtime create/start/exec style cases.
  make RUNC_FLAVOR=crun TEST_RUNTIME=io.containerd.runc.v2 \
    TESTFLAGS="$TESTFLAGS_BASE -test.run 'TestContainer(List|New|Start|Exec)|TestTask(List|New|Start|Kill)'" \
    integration
  exit $?
fi

echo "==> containerd integration full suite"
make RUNC_FLAVOR=crun TEST_RUNTIME=io.containerd.runc.v2 \
  TESTFLAGS="$TESTFLAGS_BASE" \
  integration
