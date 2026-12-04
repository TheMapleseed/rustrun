#!/bin/sh
# Build the conversion static library (libcrun_rs.a) for the automake hybrid link.
# Usage: build-rust.sh <srcdir> <cargo-target-dir> [debug|release]
set -eu

srcdir=${1:?srcdir required}
target_dir=${2:?cargo target dir required}
profile=${3:-release}

cd "$srcdir"

# Forward CRUN_LIBDIR into rustc so option_env!("CRUN_LIBDIR") works (handlers path).
if test -n "${CRUN_LIBDIR:-}"; then
	export CRUN_LIBDIR
fi

case $profile in
debug)
	cargo build -p libcrun --target-dir "$target_dir"
	;;
release)
	cargo build -p libcrun --release --target-dir "$target_dir"
	;;
*)
	echo "unknown profile: $profile" >&2
	exit 1
	;;
esac

archive="$target_dir/$profile/libcrun_rs.a"
if test ! -f "$archive"; then
	echo "missing $archive" >&2
	exit 1
fi

exit 0
