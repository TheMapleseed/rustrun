#!/usr/bin/env bash
# Run the frozen Python suite against crun inside a privileged Linux
# container (OrbStack / Docker). Host can be macOS.
#
# Usage:
#   ./tests/run-rust-tests-docker.sh                  # build only
#   ./tests/run-rust-tests-docker.sh test_commands.py
#   ./tests/run-rust-tests-docker.sh --smoke
#   ./tests/run-rust-tests-docker.sh --all
#
# Env:
#   CRUN_RS_FEATURES   cargo features (default: seccomp,systemd,criu)
#   CRUN_DOCKER_IMAGE  image (default: fedora:41)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${CRUN_DOCKER_IMAGE:-fedora:41}"
# Default: seccomp + systemd (Rust zbus). CRIU is opt-in (`CRUN_RS_FEATURES=…,criu`)
# because nested OrbStack/Docker dumps fail even when `criu check` looks good.
FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd}"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker not found (install OrbStack or Docker Desktop)" >&2
  exit 1
fi

chmod +x "$ROOT/tests/run-rust-tests-docker-inner.sh"

# Do not force `-t` here: under redirected CI logs a docker PTY makes
# `os.isatty(1)` true without a usable console-socket, and TTY cases hard-fail.
# Opt in with `CRUN_TEST_TTY=1` for interactive terminal coverage.
tty_args=()
if [[ "${CRUN_TEST_TTY:-}" == "1" && -t 1 ]]; then
  tty_args=(-t)
fi
docker run --rm --privileged ${tty_args[@]+"${tty_args[@]}"} \
  --cgroupns=host \
  -v "$ROOT:/src:rw" \
  -w /src \
  -e "CRUN_RS_FEATURES=$FEATURES" \
  -e "CARGO_HOME=/src/.cargo-docker" \
  -e "CARGO_TARGET_DIR=/src/target-linux" \
  "$IMAGE" \
  /src/tests/run-rust-tests-docker-inner.sh "$@"
