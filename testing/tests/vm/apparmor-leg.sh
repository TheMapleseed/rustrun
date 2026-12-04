#!/bin/sh
# AppArmor leg: runs inside the Ubuntu 24.04 guest (SSH localhost:2223 in the
# `crun-vm` container). Usage: apparmor-leg.sh <runtime-binary>
# The three AppArmor tests need an AppArmor kernel; the Fedora guest has none.
set -u
RT="${1:?usage: apparmor-leg.sh <runtime-binary>}"
cd "$HOME/crun/testing" || exit 1
sudo env HOME=/root OCI_RUNTIME="$RT" \
  RUN_TESTS="process-apparmor-profile process-apparmor-profile-not-loaded process-apparmor-profile-userns" \
  timeout 600 python3 tests/test_linux_features.py
