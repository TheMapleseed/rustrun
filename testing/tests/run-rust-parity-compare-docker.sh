#!/usr/bin/env bash
# Same-bundle C vs Rust parity compare inside a privileged Linux container
# (OrbStack / Docker). Host can be macOS.
#
# Usage:
#   ./testing/tests/run-rust-parity-compare-docker.sh
#
# Env:
#   CRUN_RS_FEATURES   cargo features (default: seccomp,systemd)
#   CRUN_DOCKER_IMAGE  image (default: fedora:41)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${CRUN_DOCKER_IMAGE:-fedora:41}"
FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd}"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker not found (install OrbStack or Docker Desktop)" >&2
  exit 1
fi

chmod +x "$ROOT/testing/tests/run-rust-parity-compare-docker-inner.sh"

docker run --rm --privileged \
  --cgroupns=host \
  -v "$ROOT:/src:rw" \
  -w /src \
  -e "CRUN_RS_FEATURES=$FEATURES" \
  -e "CARGO_HOME=/src/.cargo-docker" \
  -e "CARGO_TARGET_DIR=/src/target-linux" \
  "$IMAGE" \
  /src/testing/tests/run-rust-parity-compare-docker-inner.sh "$@"
