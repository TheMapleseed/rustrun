#!/bin/bash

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
./configure --enable-embedded-blake3 --enable-werror CC=clang
intercept-build make

echo -e "\n\n----------------------------- clang-check -------------------------------\n\n"

# Historic C lives under tests/libcrun/ (frozen suite); product `src/` is gone.
git ls-files tests/libcrun | grep -E "\\.[c]$" |
    grep -v "chroot_realpath.c\|cloned_binary.c\|signals.c" |
    xargs -r clang-check --analyze
