#!/usr/bin/env bash
# Inner half of run-rust-tests-docker.sh (runs inside Linux).
set -euo pipefail

FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd,criu}"

echo "==> installing packages"
PKGS=(
  gcc gcc-c++ make automake autoconf libtool pkgconf-pkg-config
  python3 python3-libmount git curl rsync util-linux iproute
  libseccomp-devel libcap-devel yajl-devel systemd-devel
  json-c-devel glibc-static
)
# Host `criu` binary is required when the Rust binary is built with `criu`.
case ",${FEATURES}," in
  *,criu,*) PKGS+=(criu protobuf-c) ;;
esac
dnf -y install "${PKGS[@]}" \
  >/tmp/dnf.log 2>&1 || {
  tail -80 /tmp/dnf.log
  exit 1
}
python3 -c 'import libmount' >/dev/null
command -v ip >/dev/null
if [[ ",${FEATURES}," == *,criu,* ]]; then
  echo "==> criu $(command -v criu || echo MISSING)"
  criu --version 2>/dev/null || true
fi
# Best-effort: null-block device for device allow tests; hugepages for hugetlb.
modprobe null_blk nr_devices=1 2>/dev/null || true
mkdir -p /sys/kernel/mm/hugepages/hugepages-2048kB 2>/dev/null || true
if [[ -w /proc/sys/vm/nr_hugepages ]]; then
  echo 64 >/proc/sys/vm/nr_hugepages 2>/dev/null || true
fi
echo "==> tty: stdout_isatty=$(python3 -c 'import os; print(int(os.isatty(1)))')"

# Workspace MSRV is 1.97+ (Wasmtime 50 / Wasmer 7). Prefer rustup over
# distro rust packages, which lag too far behind on Fedora. Install the
# toolchain into $HOME/.cargo even when CARGO_HOME points at a shared cache.
if ! command -v rustup >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  echo "==> installing rustup (stable)"
  saved_cargo_home="${CARGO_HOME-}"
  unset CARGO_HOME
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --default-toolchain stable --profile minimal
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
  if [[ -n "$saved_cargo_home" ]]; then
    export CARGO_HOME="$saved_cargo_home"
  fi
fi
# shellcheck disable=SC1091
[[ -f "$HOME/.cargo/env" ]] && source "$HOME/.cargo/env"
export PATH="${HOME}/.cargo/bin:${PATH}"
if [[ -f rust-toolchain.toml ]]; then
  rustup show >/dev/null
fi


# OrbStack/Docker Desktop share the Mac tree via virtiofs/9p. Bind-mounts of
# those paths inside a new mount namespace often fail with ENOENT. Copy onto
# a Linux-local filesystem before building/testing when the workdir looks shared.
if findmnt -T /src 2>/dev/null | grep -Eiq 'virtiofs|fuse|9p|osxfs|grpcfuse'; then
  echo "==> copying tree to /work (shared FS is unsafe for mount ns)"
  rm -rf /work
  mkdir -p /work
  rsync -a \
    --exclude '.git/' \
    --exclude 'target/' \
    --exclude 'target-linux/' \
    --exclude '.cargo-docker/' \
    --exclude '.testsuite-run-*/' \
    /src/ /work/
  if [[ -d /src/.cargo-docker ]]; then
    export CARGO_HOME=/src/.cargo-docker
  fi
  export CARGO_TARGET_DIR=/work/target-linux
  cd /work
fi

rustc --version
cargo --version

echo "==> building tests/init"
if [[ ! -x tests/init ]]; then
  # Always regenerates with the container's autoconf/automake so host-edited
  # configure.ac / Makefile.am do not demand a mismatched aclocal version.
  ./autogen.sh >/tmp/autogen.log 2>&1 || {
    tail -40 /tmp/autogen.log
    exit 1
  }
  ./configure >/tmp/configure.log 2>&1 || {
    tail -40 /tmp/configure.log
    exit 1
  }
  make -j"$(nproc)" tests/init >/tmp/make-init.log 2>&1 || {
    tail -40 /tmp/make-init.log
    exit 1
  }
fi

echo "==> building rustrun (features=$FEATURES)"
BUILD_ARGS=(-p rustrun)
if [[ -n "$FEATURES" ]]; then
  BUILD_ARGS+=(--features "$FEATURES")
fi
cargo build "${BUILD_ARGS[@]}"

# Prefer the primary binary; fall back to the `crun` OCI alias.
BIN="${CARGO_TARGET_DIR:-target}/debug/rustrun"
if [[ ! -x "$BIN" ]]; then
  BIN="${CARGO_TARGET_DIR:-target}/debug/crun"
fi
if [[ ! -x "$BIN" ]]; then
  echo "error: missing rustrun/crun under ${CARGO_TARGET_DIR:-target}/debug" >&2
  exit 1
fi
# Prefer absolute path for OCI_RUNTIME.
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
export OCI_RUNTIME="$BIN"
echo "OCI_RUNTIME=$OCI_RUNTIME"
"$OCI_RUNTIME" --version || true

# Propagation tests (`mount-propagation-slave` / `mount-propagation-shared`)
# need a shared peer group on the host. Docker's overlay root is typically
# private; make it recursively shared so rslave can record `master:` and
# rshared can keep `shared:N` (same class of host setup as bare-metal CI).
if mount --make-rshared / 2>/dev/null; then
  echo "==> mount --make-rshared /"
else
  echo "==> warning: could not make / rshared (propagation tests may fail)" >&2
fi

run_one() {
  local name="$1"
  local path="$name"
  if [[ "$name" != /* && "$name" != tests/* ]]; then
    path="tests/$name"
  fi
  echo "=== $path ==="
  # Prefer a real host TTY (CRUN_TEST_TTY=1 + docker -t). Otherwise keep
  # stdout as a pipe so TTY-gated cases #SKIP instead of hard-failing.
  if [[ -t 1 ]] && command -v script >/dev/null 2>&1; then
    script -q -e -c "python3 '$path'" /dev/null
  else
    python3 "$path"
  fi
}

if [[ $# -eq 0 ]]; then
  echo "Built. Re-run with a test file, --smoke, or --all"
  exit 0
fi

if [[ "$1" == "--smoke" ]]; then
  fail=0
  for t in test_commands.py test_start.py test_create.py; do
    if ! run_one "$t"; then
      fail=1
    fi
  done
  exit "$fail"
fi

if [[ "$1" == "--all" ]]; then
  fail=0
  for t in tests/test_*.py; do
    if ! run_one "$t"; then
      fail=1
    fi
  done
  exit "$fail"
fi

for t in "$@"; do
  run_one "$t"
done
