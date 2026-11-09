#!/usr/bin/env bash
# Inner half of run-rust-tests-docker.sh (runs inside Linux).
set -euo pipefail

FEATURES="${CRUN_RS_FEATURES:-seccomp}"

echo "==> installing packages"
dnf -y install \
  gcc gcc-c++ make automake autoconf libtool pkgconf-pkg-config \
  python3 git curl \
  libseccomp-devel libcap-devel yajl-devel systemd-devel \
  rust cargo \
  >/tmp/dnf.log 2>&1 || {
  tail -80 /tmp/dnf.log
  exit 1
}

rustc --version
cargo --version

echo "==> building tests/init"
if [[ ! -x tests/init ]]; then
  if [[ ! -f Makefile ]]; then
    ./autogen.sh >/tmp/autogen.log 2>&1 || {
      tail -40 /tmp/autogen.log
      exit 1
    }
    ./configure >/tmp/configure.log 2>&1 || {
      tail -40 /tmp/configure.log
      exit 1
    }
  fi
  make -j"$(nproc)" tests/init >/tmp/make-init.log 2>&1 || {
    tail -40 /tmp/make-init.log
    exit 1
  }
fi

echo "==> building crun-rs (features=$FEATURES)"
BUILD_ARGS=(-p crun)
if [[ -n "$FEATURES" ]]; then
  BUILD_ARGS+=(--features "$FEATURES")
fi
cargo build "${BUILD_ARGS[@]}"

BIN="${CARGO_TARGET_DIR:-target}/debug/crun-rs"
if [[ ! -x "$BIN" ]]; then
  echo "error: missing $BIN" >&2
  exit 1
fi
# Prefer absolute path for OCI_RUNTIME.
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
export OCI_RUNTIME="$BIN"
echo "OCI_RUNTIME=$OCI_RUNTIME"
"$OCI_RUNTIME" --version || true

run_one() {
  local name="$1"
  local path="$name"
  if [[ "$name" != /* && "$name" != tests/* ]]; then
    path="tests/$name"
  fi
  echo "=== $path ==="
  python3 "$path"
}

if [[ $# -eq 0 ]]; then
  echo "Built. Re-run with a test file, --smoke, or --all"
  exit 0
fi

if [[ "$1" == "--smoke" ]]; then
  fail=0
  for t in test_commands.py test_start.py test_create.py; do
    if ! run_one "$t"; then
      fail=1
    fi
  done
  exit "$fail"
fi

if [[ "$1" == "--all" ]]; then
  fail=0
  for t in tests/test_*.py; do
    if ! run_one "$t"; then
      fail=1
    fi
  done
  exit "$fail"
fi

for t in "$@"; do
  run_one "$t"
done
