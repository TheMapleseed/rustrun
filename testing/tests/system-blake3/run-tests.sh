#!/bin/sh

set -e
cd /crun/testing
git config --global --add safe.directory /crun
./autogen.sh
./configure
make -j "$(nproc)"
