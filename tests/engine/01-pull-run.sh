#!/usr/bin/env bash
# pull → run --rm
set -euo pipefail
: "${BIN:?}"
"$BIN" pull alpine:latest
"$BIN" --no-new-keyring run --rm --network=host alpine:latest /bin/true
echo OK_pull_run
