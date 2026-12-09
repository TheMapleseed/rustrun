#!/bin/bash

set -e

# Build crun with libkrun support.  Running a krun container needs libkrun,
# KVM and passt, none of which are available here, so this only makes sure the
# krun handler keeps compiling and ends up in the binary.
cd /crun/testing

# Product binary is Rust; Automake all-local runs rust-crun.
if [ -f /crun/testing/tests/ci-install-rust.sh ]; then
  # shellcheck disable=SC1091
  . /crun/testing/tests/ci-install-rust.sh
elif [ -f tests/ci-install-rust.sh ]; then
  # shellcheck disable=SC1091
  . tests/ci-install-rust.sh
fi

git config --global --add safe.directory /crun
git clean -fdx
./autogen.sh
./configure --enable-embedded-blake3 --enable-werror --with-libkrun
# Ensure the Rust krun feature is on even if a prior env overrode defaults.
export CRUN_CARGO_FEATURES="${CRUN_CARGO_FEATURES:-seccomp,systemd,criu},krun"
make -j "$(nproc)"

if ! ./rustrun --version 2>/dev/null | grep -q LIBKRUN && ! ./crun --version | grep -q LIBKRUN; then
    echo "the krun handler is missing from the built rustrun/crun"
    ./rustrun --version 2>/dev/null || ./crun --version
    exit 1
fi
