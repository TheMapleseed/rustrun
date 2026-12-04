#!/usr/bin/env bash
# -d → ps → logs → stop → rename → rm
set -euo pipefail
: "${BIN:?}"
"$BIN" --no-new-keyring run -d --name eng-life --network=host alpine:latest \
  /bin/sh -c 'echo life; sleep 60'
"$BIN" ps | grep -q eng-life
"$BIN" logs eng-life | grep -q life
"$BIN" rename eng-life eng-life2
"$BIN" stop eng-life2
"$BIN" rm eng-life2
echo OK_lifecycle
