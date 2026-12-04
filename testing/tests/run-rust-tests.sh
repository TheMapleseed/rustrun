#!/usr/bin/env bash
# Run the frozen Python suite against the Rust product binary.
#
# Usage:
#   ./testing/tests/run-rust-tests.sh                  # build + print OCI_RUNTIME
#   ./testing/tests/run-rust-tests.sh test_commands.py # build + run one file
#   ./testing/tests/run-rust-tests.sh --all            # build + every tests/test_*.py
#
# Extra cargo features (e.g. seccomp,systemd) via CRUN_RS_FEATURES.
# Requires a Linux host for create/start/run/exec paths.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# The Python suite runs from testing/, where tests/ and tests/init live.
TESTING="$ROOT/testing"
cd "$TESTING"

FEATURES="${CRUN_RS_FEATURES:-}"
BUILD_ARGS=(-p rustrun)
if [[ -n "$FEATURES" ]]; then
  BUILD_ARGS+=(--features "$FEATURES")
fi

cargo build "${BUILD_ARGS[@]}"

BIN="$ROOT/target/debug/rustrun"
if [[ ! -x "$BIN" ]]; then
  BIN="$ROOT/target/release/rustrun"
fi
if [[ ! -x "$BIN" ]]; then
  echo "error: rustrun binary not found under target/" >&2
  exit 1
fi

export OCI_RUNTIME="$BIN"
echo "OCI_RUNTIME=$OCI_RUNTIME"
"$OCI_RUNTIME" --version || true

if [[ $# -eq 0 ]]; then
  echo "Built. Re-run with a test file or --all, e.g.:"
  echo "  $0 test_commands.py"
  echo "  $0 --all"
  exit 0
fi

if [[ ! -x "$TESTING/tests/init" ]]; then
  if [[ -f "$TESTING/Makefile" ]]; then
    make -C "$TESTING" tests/init
  else
    echo "warning: tests/init missing; build the C test helper on Linux before expecting full passes" >&2
  fi
fi

run_one() {
  local name="$1"
  local path="$name"
  if [[ "$name" != /* && "$name" != tests/* ]]; then
    path="tests/$name"
  fi
  echo "=== $path ==="
  python3 "$path"
}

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
