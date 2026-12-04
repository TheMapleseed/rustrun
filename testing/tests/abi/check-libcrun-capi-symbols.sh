#!/usr/bin/env bash
# Verify crates/libcrun-capi staticlib exports every public function in libcrun.h.
# Usage: check-libcrun-capi-symbols.sh [path/to/libcrun.a]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ARCHIVE="${1:-${CARGO_TARGET_DIR:-$ROOT/target}/release/libcrun.a}"
HEADER="$ROOT/tests/libcrun/libcrun.h"

if [[ ! -f "$ARCHIVE" ]]; then
  echo "error: missing $ARCHIVE (build libcrun-capi first)" >&2
  exit 1
fi

WANT=()
while IFS= read -r sym; do
  [[ -n "$sym" ]] || continue
  WANT+=("$sym")
done < <(
  # Function declarations: leading type then name before '('.
  sed -nE 's/^[[:space:]]*(int|void|bool|char \*\*|const char \*|libcrun_[a-z_]+ \*|pid_t|unsigned int)[[:space:]]+(libcrun_[a-z0-9_]+|crun_rs_[a-z0-9_]+)[[:space:]]*\(.*/\2/p' \
    "$HEADER" | sort -u
)

MISSING=0
DEFINED="$(nm -g --defined-only "$ARCHIVE" 2>/dev/null | awk '{print $3}' | sort -u)"
for sym in "${WANT[@]}"; do
  if ! grep -qx "$sym" <<<"$DEFINED"; then
    echo "MISSING $sym"
    MISSING=$((MISSING + 1))
  fi
done

if [[ "$MISSING" -ne 0 ]]; then
  echo "error: $MISSING symbol(s) missing from $ARCHIVE" >&2
  exit 1
fi
echo "ok: ${#WANT[@]} libcrun.h symbols present in $(basename "$ARCHIVE")"
