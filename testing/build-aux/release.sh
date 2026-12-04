#!/bin/bash

set -xeuo pipefail

# The autotools rig lives in testing/; the Cargo workspace and the git
# repository are one level up.  Relative OUTDIR values are resolved against
# the caller's directory, so they keep meaning the same thing after the cd
# below.
start_dir=$PWD
rig_dir=$(cd "$(dirname "$0")/.." && pwd)
repo_dir=$(cd "$rig_dir/.." && pwd)

SKIP_GPG=${SKIP_GPG:-}
SKIP_CHECKS=${SKIP_CHECKS:-}
# Set to skip building the source tarballs.
SKIP_DIST=${SKIP_DIST:-}

# Space-separated list of architectures to build static binaries for
# (can be empty to only build the source tarballs).  s390x is not built:
# Rust has no musl standard library for it on stable.
read -r -a ARCHES <<<"${ARCHES-amd64 arm64 ppc64le riscv64}"

# Fail fast if a required tool is missing, before the long build starts.
REQUIRED_TOOLS=(git make)
if test ${#ARCHES[@]} -gt 0; then
    REQUIRED_TOOLS+=(cargo)
fi
if test "$SKIP_GPG" = ""; then
    REQUIRED_TOOLS+=(gpg2)
fi
for tool in "${REQUIRED_TOOLS[@]}"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "required tool not found: $tool" >&2
        exit 1
    fi
done

# Make sure the release is going to be signed with one of the keys listed in
# rustrun.keyring (repository root), so that users can verify the signatures
# against it.
check_signing_key() {
    local tmpdir rc=0
    if ! test -f "$repo_dir/rustrun.keyring"; then
        echo "no rustrun.keyring in the repository root: list the release signing keys there" >&2
        return 1
    fi
    tmpdir="$(mktemp -d --tmpdir rustrun-release-keyring.XXXXXX)"
    gpg2 --homedir "$tmpdir" --batch --quiet --import "$repo_dir/rustrun.keyring" || rc=1
    if test "$rc" = 0; then
        gpg2 --clear-sign <<<"rustrun release signing key check $(date --rfc-email)" |
            gpg2 --homedir "$tmpdir" --batch --verify || rc=1
    fi
    gpgconf --homedir "$tmpdir" --kill all >/dev/null 2>&1 || true
    rm -rf "$tmpdir"
    return "$rc"
}
if test "$SKIP_GPG" = ""; then
    if ! check_signing_key; then
        echo "the default GPG signing key is not listed in rustrun.keyring" >&2
        exit 1
    fi
fi

cd "$rig_dir"

if test "$SKIP_DIST" = ""; then
    test -e Makefile && make distclean

    ./autogen.sh

    ./configure --enable-embedded-blake3

    make -j "$(nproc)"
fi

VERSION="$("$rig_dir/build-aux/git-version-gen" --prefix "" .)"
if test "$SKIP_CHECKS" = ""; then
    if ! grep -Fqx -- "* rustrun-$VERSION" "$repo_dir/NEWS"; then
        echo "no '* rustrun-$VERSION' entry found in NEWS" >&2
        echo "(add the release notes, or commit a tag if the version is '-dirty')" >&2
        exit 1
    fi
fi

OUTDIR=${OUTDIR:-release-$VERSION}
case "$OUTDIR" in
/*) ;;
*) OUTDIR="$start_dir/$OUTDIR" ;;
esac
if test -e "$OUTDIR"; then
    echo "the directory $OUTDIR already exists" >&2
    exit 1
fi

mkdir -p "$OUTDIR"

if test "$SKIP_DIST" = ""; then
    rm -f rustrun-*.tar*

    make dist-gzip
    make ZSTD_OPT="--ultra -c22" dist-zstd

    mv rustrun-*.tar.gz "$OUTDIR"
    mv rustrun-*.tar.zst "$OUTDIR"
fi

test -e Makefile && make distclean

# The Cargo workspace lives at the repository root.
cd "$repo_dir"

for ARCH in "${ARCHES[@]}"; do
    "$rig_dir/build-aux/build-static.sh" "$ARCH" "$OUTDIR/rustrun-$VERSION-linux-${ARCH}" systemd
    "$rig_dir/build-aux/build-static.sh" "$ARCH" "$OUTDIR/rustrun-$VERSION-linux-${ARCH}-disable-systemd" no-systemd
done

if test "$SKIP_GPG" = ""; then
    for i in "$OUTDIR"/*; do
        gpg2 -b --armour "$i"
    done
fi
