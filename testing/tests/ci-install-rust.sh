#!/bin/sh
# Install a rustup toolchain for Automake CI images that still run `make`
# (all-local → rust-crun). Idempotent; safe to source or execute.
set -e
if command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1; then
  return 0 2>/dev/null || exit 0
fi
echo "==> installing rustup (stable) for CI build"
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
  | sh -s -- -y --default-toolchain stable --profile minimal
# shellcheck disable=SC1091
. "$HOME/.cargo/env"
export PATH="$HOME/.cargo/bin:$PATH"
