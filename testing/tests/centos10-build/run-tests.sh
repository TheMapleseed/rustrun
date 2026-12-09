#!/bin/sh

set -e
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
./configure --enable-embedded-blake3 --enable-werror
make -j "$(nproc)"

make -j "$(nproc)" distcheck DISTCHECK_CONFIGURE_FLAGS="--enable-embedded-blake3"

git clean -fdx
./autogen.sh
./configure --enable-embedded-blake3 --enable-werror --disable-systemd
make -j "$(nproc)"

make -j "$(nproc)" distcheck
