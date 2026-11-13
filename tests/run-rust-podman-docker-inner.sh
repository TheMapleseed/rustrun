#!/usr/bin/env bash
# Inner half of run-rust-podman-docker.sh (runs inside the podman test image).
#
# Builds crun, installs it as the OCI runtime, then runs Podman e2e
# (same skip list as tests/podman/run-tests.sh).
set -euo pipefail

FEATURES="${CRUN_RS_FEATURES:-seccomp,systemd}"

if [[ "$(id -u)" != 0 ]]; then
  echo "error: run as root" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "==> installing curl"
  dnf -y install curl >/tmp/dnf-extra.log 2>&1 || { tail -40 /tmp/dnf-extra.log; exit 1; }
fi

# Build from the mount; cargo does not need a private mount ns. Keep
# CARGO_TARGET_DIR on the volume so release rebuilds stay cached.
WORKDIR=/crun
cd "$WORKDIR"

# rustup if missing (image may only have golang toolchain).
if ! command -v rustc >/dev/null 2>&1; then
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

if [[ -f "$WORKDIR/rust-toolchain.toml" ]]; then
  (cd "$WORKDIR" && rustup show >/dev/null)
fi

echo "==> building crun (features=$FEATURES)"
BUILD_ARGS=(-p rustrun)
if [[ -n "$FEATURES" ]]; then
  BUILD_ARGS+=(--features "$FEATURES")
fi
(cd "$WORKDIR" && cargo build --release "${BUILD_ARGS[@]}")
RS_BIN="${CARGO_TARGET_DIR:-$WORKDIR/target}/release/rustrun"
if [[ ! -x "$RS_BIN" ]]; then
  RS_BIN="${CARGO_TARGET_DIR:-$WORKDIR/target}/release/crun"
fi
RS_BIN="$(cd "$(dirname "$RS_BIN")" && pwd)/$(basename "$RS_BIN")"
if [[ ! -x "$RS_BIN" ]]; then
  echo "error: missing $RS_BIN" >&2
  exit 1
fi

install -m 0755 "$RS_BIN" /usr/bin/crun
install -m 0755 "$RS_BIN" /usr/local/bin/crun
export OCI_RUNTIME=/usr/bin/crun
echo "OCI_RUNTIME=$OCI_RUNTIME"
"$OCI_RUNTIME" --version || true

mount --make-rshared / 2>/dev/null || true
export CGROUP_MANAGER=cgroupfs
export STORAGE_OPTIONS="--storage-driver=overlay"
export STORAGE_FS="overlay"
ulimit -u unlimited || true
export TMPDIR=/var/tmp
export XDG_RUNTIME_DIR=/run

# Same skip list as tests/podman/run-tests.sh (env / GH Actions limitations).
SKIP_TESTS=(
  'generate'
  'image list filter'
  'import'
  'inherit host devices'
  'inspect'
  'logs'
  'mounted rw'
  'podman images filter'
  'privileged CapEff'
  'prune unused images'
  'pull from docker'
  'search'
  'trust'
  'selinux'
  'notify_socket'
  'systemd'
  'Podman run with specified static IPv6 has correct IP'
  'capabilities'
  'device-cgroup-rule'
  'failed to start'
  'network'
  'overlay volume flag'
  'podman run exit 12'
  'podman run exit code on failure to exec'
  'prune removes a pod with a stopped container'
  '--add-host'
  '--pull'
  'Podman kube play'
  'artifact'
  'authenticated push'
  'cached images'
  'cgroups=disabled'
  'child images'
  'create --pull'
  'enforces DiffID matching'
  'flag with multiple mounts'
  'image tree'
  'image_copy_tmp_dir'
  'local registry with authorization'
  'login and logout'
  'overlay and used as workdir'
  'play kube'
  'pod create --share-parent'
  'podman kill paused container'
  'podman ps json format'
  'podman pull and run on split imagestore'
  'podman top on privileged container'
  'podman update container all options v2'
  'push test'
  'push with --add-compression'
  'push with authorization'
  'removes a pod with a container'
  'shared layers'
  'uidmapping and gidmapping'
  'using journald for container'
  'podman build and remove basic alpine with TMPDIR as relative'
  '--tls-details'

  # OrbStack/Docker nested: volume :shared yields findmnt "shared,slave"
  # (C crun fails the same way here); /dev/mem absent on this host;
  # /sys/power/disk absent so mask=/sys/power/disk cannot bind /dev/null
  # (cat → ENOENT; C skips missing maskedPaths the same way).
  'findmnt shared'
  'podman run --device and --privileged'
  'mask and unmask path test'
)
SKIP_REGEX=$(
  IFS='|'
  echo "${SKIP_TESTS[*]}"
)

cd /podman

# Optional: GINKGO_FOCUS overrides the suite selection below.
if [[ -n "${GINKGO_FOCUS:-}" ]]; then
  echo "==> podman e2e (GINKGO_FOCUS=$GINKGO_FOCUS)"
  ginkgo --focus="$GINKGO_FOCUS" \
    --skip="$SKIP_REGEX" \
    -v --show-node-events --trace \
    -tags "seccomp ostree selinux" \
    -timeout=30m -flake-attempts 2 -no-color test/e2e/.
  exit $?
fi

if [[ "${1:-}" == "--smoke" ]]; then
  echo "==> podman e2e smoke (core run Its)"
  # ginkgo needs the package dir; select a few local-image Its from run_test.go.
  ginkgo --focus='podman run a container based on local image$|podman run check /run/\.containerenv$|podman run with cidfile$|podman run sysctl test$|podman run a container with --init$' \
    --skip="$SKIP_REGEX" \
    -v --show-node-events --trace \
    -tags "seccomp ostree selinux" \
    -timeout=20m -flake-attempts 2 -no-color test/e2e/.
  exit $?
fi

if [[ "${1:-}" == "--run-suite" ]]; then
  echo "==> podman e2e (Describe Podman run + It podman run …)"
  # Full text is "Podman run podman run …" (^ anchoring does not match in ginkgo).
  # Excludes Describe names like "Podman run exit" / "Podman run networking".
  ginkgo --focus='Podman run podman run' \
    --skip="$SKIP_REGEX" \
    -v --show-node-events --trace \
    -tags "seccomp ostree selinux" \
    -timeout=50m -flake-attempts 2 -no-color test/e2e/.
  exit $?
fi

echo "==> podman e2e full suite"
ginkgo --focus='.*' --skip="$SKIP_REGEX" \
  -v --show-node-events --trace \
  -tags "seccomp ostree selinux" \
  -timeout=50m -flake-attempts 3 -no-color -p test/e2e/.
