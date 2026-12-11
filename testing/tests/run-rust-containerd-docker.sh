#!/usr/bin/env bash
# Run containerd integration against crun inside a privileged Linux
# container (OrbStack / Docker). Host can be macOS.
#
# Builds the tests/containerd image (Ubuntu + containerd from source), then
# runs an inner script that cargo-builds crun and installs it as `runc`
# (same RUNC_FLAVOR=crun path as tests/containerd/run-tests.sh).
#
# Usage:
#   ./testing/tests/run-rust-containerd-docker.sh              # full integration (long)
#   ./testing/tests/run-rust-containerd-docker.sh --smoke       # a few core Test* names
#
# Env:
#   CRUN_RS_FEATURES       cargo features (default: seccomp,systemd)
#   CRUN_CONTAINERD_IMAGE  image tag (default: crun-containerd:local)
#   CRUN_CONTAINERD_VOLUME docker volume for /var/lib (default: crun-containerd-varlib)
#   CONTAINERD_TESTFLAGS   extra go test flags (appended)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${CRUN_CONTAINERD_IMAGE:-crun-containerd:local}"
FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd}"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker not found (install OrbStack or Docker Desktop)" >&2
  exit 1
fi

chmod +x "$ROOT/testing/tests/run-rust-containerd-docker-inner.sh"

echo "==> building containerd test image ($IMAGE)"
docker build -t "$IMAGE" "$ROOT/testing/tests/containerd"

# Nested containerd needs a non-overlay / non-virtiofs store for content,
# snapshotters, and the many integration cases that put roots under /tmp
# (DaemonRuntimeRoot, RestartMonitor, SnapshotterClient/Chown, …). Binding
# the host /tmp (OrbStack virtiofs) breaks overlay+chown; use a volume.
VOLUME="${CRUN_CONTAINERD_VOLUME:-crun-containerd-varlib}"
TMPVOL="${CRUN_CONTAINERD_TMP_VOLUME:-crun-containerd-tmp}"
docker volume create "$VOLUME" >/dev/null
docker volume create "$TMPVOL" >/dev/null

# Match tests/ci.sh containerd: privileged + host cgroupns + /sys rslave.
docker run --rm --privileged \
  --cgroupns=host \
  --net=host \
  --entrypoint bash \
  -v "$ROOT:/crun:rw" \
  -v "$VOLUME:/var/lib" \
  -v "$TMPVOL:/tmp" \
  -v /sys:/sys:rw,rslave \
  -w /root/go/src/github.com/containerd/containerd \
  -e "CRUN_RS_FEATURES=$FEATURES" \
  -e "CARGO_HOME=/crun/.cargo-docker" \
  -e "CARGO_TARGET_DIR=/crun/target-linux" \
  -e "CONTAINERD_TESTFLAGS=${CONTAINERD_TESTFLAGS-}" \
  "$IMAGE" \
  /crun/testing/tests/run-rust-containerd-docker-inner.sh "$@"
