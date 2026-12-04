#!/usr/bin/env bash
# Smoke-test the engine feature (pull / build / run) inside privileged Linux.
# Copies the tree off virtiofs first (same rationale as run-rust-tests-docker).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${CRUN_DOCKER_IMAGE:-fedora:41}"

chmod +x "$ROOT/testing/tests/run-rust-engine-smoke-docker-inner.sh"

docker run --rm --privileged --cgroupns=host \
  -v "$ROOT:/src:rw" \
  -w /src \
  -e CARGO_HOME=/src/.cargo-docker \
  -e CARGO_TARGET_DIR=/src/target-linux \
  "$IMAGE" \
  /src/testing/tests/run-rust-engine-smoke-docker-inner.sh
