#!/usr/bin/env bash
set -euo pipefail
# testing/tests/engine → repository root is three levels up.
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
IMAGE="${CRUN_DOCKER_IMAGE:-fedora:41}"

docker run --rm --privileged --cgroupns=host \
  -v "$ROOT:/src:rw" \
  -w /src \
  -e CARGO_HOME=/src/.cargo-docker \
  -e CARGO_TARGET_DIR=/src/target-linux \
  "$IMAGE" \
  bash -lc '
set -euo pipefail
dnf install -y -q gcc make pkgconf-pkg-config libseccomp-devel systemd-devel git curl iproute nftables rsync 2>/dev/null || true
if [[ -f "${CARGO_HOME:-}/env" ]]; then
  # shellcheck disable=SC1091
  source "${CARGO_HOME}/env"
elif [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:${PATH}"
if ! command -v cargo >/dev/null; then
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi
# Nested virtiofs → copy like other harnesses
rm -rf /work
mkdir -p /work
rsync -a --exclude ".git/" --exclude "target/" --exclude "target-linux/" --exclude ".cargo-docker/" /src/ /work/
cd /work
export CARGO_HOME="${CARGO_HOME:-/src/.cargo-docker}"
export CARGO_TARGET_DIR=/work/target-linux
export RUSTRUN_STORE=/var/lib/rustrun-corpus
rm -rf "$RUSTRUN_STORE"
cargo build -p rustrun --features seccomp,systemd
export BIN=/work/target-linux/debug/rustrun
if [[ ! -x "$BIN" ]]; then
  BIN=$(find /work -path "*/debug/rustrun" -type f | head -1)
fi
export PATH="$(dirname "$BIN"):$PATH"
ENGINE_DIR=/work/testing/tests/engine
chmod +x "$ENGINE_DIR"/*.sh
for s in "$ENGINE_DIR"/[0-9]*.sh; do
  echo "==> $(basename "$s")"
  bash "$s"
done
echo "==> engine corpus OK"
'