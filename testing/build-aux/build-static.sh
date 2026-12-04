#!/bin/sh
# Build a fully static rustrun for one release architecture with Cargo.
#
# The binary targets musl, is linked by rust-lld (no C compiler or C linker is
# involved) and carries no PT_INTERP, so it runs on any Linux system and in a
# scratch container image.
#
# Usage: build-static.sh <amd64|arm64|ppc64le|riscv64> <output-file> [systemd|no-systemd]
#
# The default variant enables systemd cgroup support; "no-systemd" builds the
# same binary without it. CRIU support is built for amd64 only.
set -eu

arch=${1:?architecture required (amd64, arm64, ppc64le, riscv64)}
out=${2:?output file required}
variant=${3:-systemd}

case $arch in
amd64)
	target=x86_64-unknown-linux-musl
	criu=,criu
	;;
arm64)
	target=aarch64-unknown-linux-musl
	criu=
	;;
ppc64le)
	target=powerpc64le-unknown-linux-musl
	criu=
	;;
riscv64)
	target=riscv64gc-unknown-linux-musl
	criu=
	;;
*)
	echo "unsupported architecture: $arch" >&2
	exit 1
	;;
esac

case $variant in
systemd) features=seccomp,systemd$criu ;;
no-systemd) features=seccomp$criu ;;
*)
	echo "unknown variant: $variant (expected systemd or no-systemd)" >&2
	exit 1
	;;
esac

repo_dir=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo_dir"

if command -v rustup >/dev/null 2>&1; then
	rustup target add "$target"
fi

# Cargo reads target settings from CARGO_TARGET_<TRIPLE>_*, with the triple in
# upper case and dashes replaced by underscores.
triple_env=$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')
export "CARGO_TARGET_${triple_env}_LINKER=rust-lld"
# Some targets (riscv64gc) default to dynamic linking against musl.
export "CARGO_TARGET_${triple_env}_RUSTFLAGS=-C target-feature=+crt-static"
export CARGO_PROFILE_RELEASE_STRIP=symbols
# Embedded in `rustrun --version` and `features` through option_env!.
if test -z "${CRUN_GIT_VERSION:-}" && command -v git >/dev/null 2>&1; then
	CRUN_GIT_VERSION=$(git rev-parse HEAD 2>/dev/null || true)
fi
if test -n "${CRUN_GIT_VERSION:-}"; then
	export CRUN_GIT_VERSION
else
	unset CRUN_GIT_VERSION
fi

cargo build --release --locked -p rustrun --target "$target" --features "$features"

built="${CARGO_TARGET_DIR:-$repo_dir/target}/$target/release/rustrun"
if test ! -f "$built"; then
	echo "missing $built" >&2
	exit 1
fi

if command -v readelf >/dev/null 2>&1 && readelf -lW "$built" | grep -q INTERP; then
	echo "$built has a dynamic interpreter; the release binary must be static" >&2
	exit 1
fi

cp "$built" "$out"
