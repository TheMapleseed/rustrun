#!/usr/bin/env bash
# Run the frozen Python suite against crun inside a privileged Linux
# container (OrbStack / Docker). Host can be macOS.
#
# Usage:
#   ./testing/tests/run-rust-tests-docker.sh                  # build only
#   ./testing/tests/run-rust-tests-docker.sh test_commands.py
#   ./testing/tests/run-rust-tests-docker.sh --smoke
#   ./testing/tests/run-rust-tests-docker.sh --all
#
# Env:
#   CRUN_RS_FEATURES   cargo features (default: seccomp,systemd,criu)
#   CRUN_DOCKER_IMAGE  image (default: fedora:41)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${CRUN_DOCKER_IMAGE:-fedora:41}"
# Default: seccomp + systemd (Rust zbus). CRIU is opt-in (`CRUN_RS_FEATURES=…,criu`)
# because nested OrbStack/Docker dumps fail even when `criu check` looks good.
FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd,criu}"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker not found (install OrbStack or Docker Desktop)" >&2
  exit 1
fi

chmod +x "$ROOT/testing/tests/run-rust-tests-docker-inner.sh"

# Do not force `-t` here: under redirected CI logs a docker PTY makes
# `os.isatty(1)` true without a usable console-socket, and TTY cases hard-fail.
# Opt in with `CRUN_TEST_TTY=1` for interactive terminal coverage.
tty_args=()
if [[ "${CRUN_TEST_TTY:-}" == "1" && -t 1 ]]; then
  tty_args=(-t)
fi
oracle_args=()
if [[ "${CRUN_ORACLE:-}" == "1" ]]; then
  ORACLE_BIN="${CRUN_ORACLE_BIN:-$ROOT/.oracle/crun-1.30.1-linux-amd64}"
  ORACLE_VERSION="${CRUN_ORACLE_VERSION:-1.30.1}"
  if [[ ! -x "$ORACLE_BIN" ]]; then
    echo "error: oracle binary not found: $ORACLE_BIN" >&2
    exit 1
  fi
  oracle_dir="$(cd "$(dirname "$ORACLE_BIN")" && pwd)"
  oracle_args=(
    -v "$oracle_dir:/oracle:ro"
    -e "CRUN_ORACLE_BIN=/oracle/$(basename "$ORACLE_BIN")"
    -e "CRUN_ORACLE_VERSION=$ORACLE_VERSION"
  )
fi
PLATFORM="${CRUN_DOCKER_PLATFORM:-linux/amd64}"
docker run --rm --privileged --platform "$PLATFORM" ${tty_args[@]+"${tty_args[@]}"} ${oracle_args[@]+"${oracle_args[@]}"} \
  --cgroupns=host \
  -v "$ROOT:/src:rw" \
  -w /src \
  -e "CRUN_RS_FEATURES=$FEATURES" \
  -e "CRUN_TEST_PTY=${CRUN_TEST_PTY:-}" \
  -e "CRUN_ORACLE=${CRUN_ORACLE:-}" \
  -e "CRUN_PREBUILT_RUSTRUN=${CRUN_PREBUILT_RUSTRUN:-}" \
  -e "CARGO_HOME=/src/.cargo-docker" \
  -e "CARGO_TARGET_DIR=/src/target-linux-amd64" \
  "$IMAGE" \
  /src/testing/tests/run-rust-tests-docker-inner.sh "$@"
