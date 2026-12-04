#!/bin/sh
# Runs inside the x86_64 guest as the unprivileged `fedora` user (started by
# guest-run.sh through `systemd-run --uid=fedora -p Delegate=yes`, so the unit's
# cgroup is delegated and owned by that user). Runs every test file against the
# runtime in $OCI_RUNTIME. Prints TAP; the caller redirects it to a log.
set -u
export HOME=/home/fedora
cd "${REPO:-/home/fedora/crun}/testing" || exit 1
for f in tests/test_*.py; do
  echo "=== $f"
  timeout -k 30 "${CRUN_TEST_TIMEOUT:-1200}" python3 "$f"
done
