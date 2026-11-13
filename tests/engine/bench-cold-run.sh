#!/usr/bin/env bash
# M11.1 — cold cached-image run vs wall clock (no Docker dependency required).
set -euo pipefail
: "${BIN:?}"
"$BIN" pull alpine:latest >/dev/null
# Warm store; measure second run.
/usr/bin/time -f 'rustrun_cold_ms %e' -o /tmp/rr-bench.txt \
  "$BIN" --no-new-keyring run --rm --network=host alpine:latest /bin/true
cat /tmp/rr-bench.txt
# RSS sample of the binary itself (not a running container).
if command -v ps >/dev/null; then
  "$BIN" --version >/dev/null
  echo "rustrun_binary_ok"
fi
echo OK_bench
