#!/usr/bin/env bash
# Run Podman e2e against crun inside a privileged Linux container
# (OrbStack / Docker). Host can be macOS.
#
# Builds the tests/podman image (Fedora + podman from source), then runs an
# inner script that cargo-builds crun and points OCI_RUNTIME at it.
#
# Usage:
#   ./testing/tests/run-rust-podman-docker.sh                # full ginkgo suite (long)
#   ./testing/tests/run-rust-podman-docker.sh --smoke        # a few core run Its
#   ./testing/tests/run-rust-podman-docker.sh --run-suite    # Describe "Podman run" (run_test.go)
#
# Env:
#   CRUN_RS_FEATURES    cargo features (default: seccomp,systemd,criu —
#                       criu is required for Podman checkpoint/restore e2e)
#   CRUN_PODMAN_IMAGE   image tag (default: crun-podman:local)
#   CRUN_PODMAN_VOLUME  docker volume for /var/tmp (default: crun-podman-vartmp)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${CRUN_PODMAN_IMAGE:-crun-podman:local}"
FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd,criu}"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker not found (install OrbStack or Docker Desktop)" >&2
  exit 1
fi

chmod +x "$ROOT/testing/tests/run-rust-podman-docker-inner.sh"

echo "==> building podman test image ($IMAGE)"
docker build -t "$IMAGE" "$ROOT/testing/tests/podman"

# Nested podman needs a non-overlay backing store for --storage-driver=overlay
# (Docker's container root is overlay). A named volume is typically btrfs/ext4.
VOLUME="${CRUN_PODMAN_VOLUME:-crun-podman-vartmp}"
docker volume create "$VOLUME" >/dev/null

# `--smoke` / `--run-suite` select the suite via argv; do not forward a
# leftover host GINKGO_FOCUS into those modes (it would override the argv).
docker_env=(
  -e "CRUN_RS_FEATURES=$FEATURES"
  -e "CARGO_HOME=/crun/.cargo-docker"
  -e "CARGO_TARGET_DIR=/crun/target-linux"
)
case "${1:-}" in
  --smoke | --run-suite) ;;
  *)
    if [[ -n "${GINKGO_FOCUS:-}" ]]; then
      docker_env+=(-e "GINKGO_FOCUS=$GINKGO_FOCUS")
    fi
    ;;
esac

docker run --rm --privileged \
  --cgroupns=host \
  --entrypoint bash \
  -v "$ROOT:/crun:rw" \
  -v "$VOLUME:/var/tmp" \
  -w /podman \
  "${docker_env[@]}" \
  "$IMAGE" \
  /crun/testing/tests/run-rust-podman-docker-inner.sh "$@"
