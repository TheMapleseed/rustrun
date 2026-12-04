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
  REPO=/work
else
  REPO=/src
fi
# The autotools rig and the Python suite run from testing/; cargo still uses
# the workspace at the repository root.
cd "$REPO/testing"

rustc --version
cargo --version

echo "==> building tests/init"
# tests/init is the container init the Python suite uses. A copy built on another
# architecture (e.g. an arm64 macOS checkout) runs through binfmt emulation and
# silently changes behavior, so rebuild unless the ELF machine matches this host.
init_machine="$(od -An -tx1 -j18 -N1 tests/init 2>/dev/null | tr -d ' ' || true)"
case "$(uname -m)" in
  x86_64) want_machine=3e ;;
  aarch64) want_machine=b7 ;;
  *) want_machine="" ;;
esac
if [[ ! -x tests/init || -z "$want_machine" || "$init_machine" != "$want_machine" ]]; then
  echo "==> rebuilding tests/init for $(uname -m) (have e_machine=${init_machine:-none})"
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
# CRUN_PREBUILT_RUSTRUN=<path> uses a binary built elsewhere with the same
# features (e.g. in the amd64 build container) instead of compiling it in this
# environment, which can be far slower under software emulation.
if [[ -n "${CRUN_PREBUILT_RUSTRUN:-}" ]]; then
  echo "==> using prebuilt rustrun: $CRUN_PREBUILT_RUSTRUN"
  BIN="$CRUN_PREBUILT_RUSTRUN"
else
  cargo build "${BUILD_ARGS[@]}"
  BIN="${CARGO_TARGET_DIR:-$REPO/target}/debug/rustrun"
fi
if [[ ! -x "$BIN" ]]; then
  echo "error: missing rustrun under ${CARGO_TARGET_DIR:-$REPO/target}/debug" >&2
  exit 1
fi
# Prefer absolute path for OCI_RUNTIME.
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
export OCI_RUNTIME="$BIN"
echo "OCI_RUNTIME=$OCI_RUNTIME"
"$OCI_RUNTIME" --version || true

# Reference oracle: the upstream C crun release binary that matches this repo
# (see CRUN_ORACLE_BIN / CRUN_ORACLE_VERSION). No gcc build and no distro
# package: the same suite runs against that binary so the Rust binary's
# behavior can be compared test-for-test.
if [[ "${CRUN_ORACLE:-}" == "1" ]]; then
  : "${CRUN_ORACLE_BIN:?CRUN_ORACLE=1 needs CRUN_ORACLE_BIN}"
  : "${CRUN_ORACLE_VERSION:?CRUN_ORACLE=1 needs CRUN_ORACLE_VERSION}"
  if [[ ! -x "$CRUN_ORACLE_BIN" ]]; then
    echo "error: oracle binary not executable: $CRUN_ORACLE_BIN" >&2
    exit 1
  fi
  export OCI_RUNTIME="$CRUN_ORACLE_BIN"
  oracle_ver="$("$OCI_RUNTIME" --version | head -1)"
  echo "OCI_RUNTIME=$OCI_RUNTIME (oracle: $oracle_ver)"
  case "$oracle_ver" in
    "crun version $CRUN_ORACLE_VERSION") ;;
    *)
      echo "error: oracle version mismatch: want $CRUN_ORACLE_VERSION, got '$oracle_ver'" >&2
      exit 1
      ;;
  esac
fi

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
  # CRUN_TEST_PTY=1 forces a PTY via `script` even without docker -t.
  # The Python runner always exits 0 (TAP reports failures as `not ok`
  # lines), so the harness must check the TAP output itself.
  local out rc
  out="$(mktemp)"
  set +e
  # `timeout` runs the test in its own process group, so on expiry it also
  # stops the rustrun/criu children a hung test leaves behind (rc 124 = timed out).
  local limit="${CRUN_TEST_TIMEOUT:-1200}"
  if { [[ -t 1 ]] || [[ "${CRUN_TEST_PTY:-}" == "1" ]]; } && command -v script >/dev/null 2>&1; then
    script -q -e -c "timeout -k 60 '$limit' python3 '$path'" /dev/null 2>&1 | tee "$out"
    rc=${PIPESTATUS[0]}
  else
    timeout -k 60 "$limit" python3 "$path" 2>&1 | tee "$out"
    rc=${PIPESTATUS[0]}
  fi
  if [[ "$rc" == 124 || "$rc" == 137 ]]; then
    echo "# TIMED OUT after ${limit}s: $path" >&2
    printf 'not ok 0 - %s (timed out after %ss)\n' "$path" "$limit" >>"$out"
  fi
  set -e
  if grep -q '^not ok ' "$out"; then
    echo "# FAILED TAP cases in $path: $(grep -c '^not ok ' "$out")" >&2
    rc=1
  fi
  rm -f "$out"
  return "$rc"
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
