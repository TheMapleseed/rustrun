#!/usr/bin/env bash
# YAML → KDL convert + compose up/down
set -euo pipefail
: "${BIN:?}"
cat >/tmp/rr-compose.yml <<'EOF'
services:
  a:
    image: alpine:latest
    command: ["/bin/sleep", "20"]
    network_mode: host
  b:
    image: alpine:latest
    command: ["/bin/sleep", "20"]
    network_mode: host
EOF
"$BIN" compose -f /tmp/rr-compose.yml convert >/tmp/rr-compose.kdl
grep -q 'service "a"' /tmp/rr-compose.kdl
( cd /tmp && "$BIN" --no-new-keyring compose -f /tmp/rr-compose.kdl up )
"$BIN" compose -f /tmp/rr-compose.kdl down
echo OK_compose_yaml
