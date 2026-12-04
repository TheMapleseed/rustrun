#!/usr/bin/env bash
# Run opencontainers/runtime-tools validation against crun inside a
# privileged Linux container (OrbStack / Docker). Host can be macOS.
#
# Usage:
#   ./testing/tests/run-rust-oci-validation-docker.sh
#
# Env:
#   CRUN_RS_FEATURES   cargo features (default: seccomp,systemd)
#   CRUN_DOCKER_IMAGE  image (default: fedora:41)
#   CRUN_DOCKER_PLATFORM  docker --platform (default: linux/amd64 —
#     runtime-tools only ships rootfs-amd64/386 tarballs)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${CRUN_DOCKER_IMAGE:-fedora:41}"
FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd}"
PLATFORM="${CRUN_DOCKER_PLATFORM:-linux/amd64}"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker not found (install OrbStack or Docker Desktop)" >&2
  exit 1
fi

chmod +x "$ROOT/testing/tests/run-rust-oci-validation-docker-inner.sh"

# Separate target dir from native aarch64 builds so the amd64 binary
# is not mixed with host-arch artifacts.
TARGET_DIR="${CARGO_TARGET_DIR:-/src/target-linux-amd64}"

docker run --rm --privileged \
  --platform "$PLATFORM" \
  --cgroupns=host \
  -v "$ROOT:/src:rw" \
  -w /src \
  -e "CRUN_RS_FEATURES=$FEATURES" \
  -e "CARGO_HOME=/src/.cargo-docker" \
  -e "CARGO_TARGET_DIR=$TARGET_DIR" \
  "$IMAGE" \
  /src/testing/tests/run-rust-oci-validation-docker-inner.sh "$@"