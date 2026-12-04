#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${CRUN_DOCKER_IMAGE:-fedora:41}"

docker run --rm --privileged --cgroupns=host \
  -v "$ROOT:/src:rw" \
  -w /src \
  -e CARGO_HOME=/src/.cargo-docker \
  -e CARGO_TARGET_DIR=/src/target-linux \
  "$IMAGE" \
  bash -lc '
set -euo pipefail
dnf install -y -q gcc make pkgconf-pkg-config libseccomp-devel systemd-devel git curl iproute nftables 2>/dev/null || true
[[ -f "$HOME/.cargo/env" ]] && source "$HOME/.cargo/env"
[[ -f "$CARGO_HOME/env" ]] && source "$CARGO_HOME/env"
if ! command -v cargo >/dev/null; then
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
  source "$HOME/.cargo/env"
fi
# Nested virtiofs → copy like other harnesses
rm -rf /work
mkdir -p /work
cp -a /src/. /work/ 2>/dev/null || rsync -a /src/ /work/
cd /work
export RUSTRUN_STORE=/var/lib/rustrun-corpus
rm -rf "$RUSTRUN_STORE"
cargo build -p rustrun --features seccomp,systemd
export BIN=/work/target-linux/debug/rustrun
# Prefer the cargo target under /work if remapped
if [[ ! -x "$BIN" ]]; then
  BIN=$(find /work -path "*/debug/rustrun" -type f | head -1)
fi
chmod +x /work/tests/engine/*.sh
for s in /work/tests/engine/[0-9]*.sh; do
  echo "==> $(basename "$s")"
  bash "$s"
done
echo "==> engine corpus OK"
'
