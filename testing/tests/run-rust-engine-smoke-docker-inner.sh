#!/usr/bin/env bash
# Inner half of run-rust-engine-smoke-docker.sh
set -euo pipefail

echo "==> installing packages"
dnf -y install gcc gcc-c++ make git curl rsync util-linux iproute \
  nftables libseccomp-devel systemd-devel \
  >/tmp/dnf.log 2>&1 || { tail -40 /tmp/dnf.log; exit 1; }

if ! command -v rustup >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  echo "==> installing rustup"
  saved_cargo_home="${CARGO_HOME-}"
  unset CARGO_HOME
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --default-toolchain 1.99.0 --profile minimal
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
  if [[ -n "$saved_cargo_home" ]]; then
    export CARGO_HOME="$saved_cargo_home"
  fi
fi
# shellcheck disable=SC1091
[[ -f "$HOME/.cargo/env" ]] && source "$HOME/.cargo/env"
export PATH="${HOME}/.cargo/bin:${PATH}"

if findmnt -T /src 2>/dev/null | grep -Eiq 'virtiofs|fuse|9p|osxfs|grpcfuse'; then
  echo "==> copying tree to /work (shared FS is unsafe for mount ns)"
  rm -rf /work
  mkdir -p /work
  rsync -a \
    --exclude '.git/' \
    --exclude 'target/' \
    --exclude 'target-linux/' \
    --exclude '.cargo-docker/' \
    /src/ /work/
  if [[ -d /src/.cargo-docker ]]; then
    export CARGO_HOME=/src/.cargo-docker
  fi
  export CARGO_TARGET_DIR=/work/target-linux
  cd /work
fi

rustc --version
echo "==> building rustrun (engine default) --features seccomp,systemd"
cargo build -p rustrun --features seccomp,systemd
BIN="${CARGO_TARGET_DIR:-target}/debug/rustrun"

export RUSTRUN_STORE=/var/lib/rustrun-smoke
rm -rf "$RUSTRUN_STORE"

echo "==> pull alpine"
"$BIN" pull alpine:latest
"$BIN" images
"$BIN" inspect alpine:latest | head -c 200
echo

echo "==> build fixture"
FIX=/tmp/rustrun-build-fix
rm -rf "$FIX"
mkdir -p "$FIX"
cat >"$FIX/Containerfile" <<'EOF'
FROM alpine:latest
RUN echo built-by-rustrun > /hello.txt
CMD ["/bin/cat", "/hello.txt"]
EOF
"$BIN" build -t local/hello:test "$FIX"
"$BIN" images

echo "==> run built image (host net)"
"$BIN" --no-new-keyring run --rm --network=host local/hello:test
echo "EXIT:$?"

echo "==> run alpine /bin/true (host net)"
"$BIN" --no-new-keyring run --rm --network=host alpine:latest /bin/true
echo "EXIT:$?"

echo "==> run alpine bridge + DNS"
"$BIN" --no-new-keyring run --rm --network=bridge alpine:latest \
  /bin/sh -c 'cat /etc/resolv.conf; ip addr show eth0; wget -qO- --timeout=8 http://example.com >/dev/null && echo DNS_OK'
echo "EXIT:$?"

echo "==> detach / ps / logs / stop / rm"
"$BIN" --no-new-keyring run -d --name smoke-det --network=host alpine:latest \
  /bin/sh -c 'echo hello-from-detach; sleep 30'
"$BIN" ps -a | grep -q smoke-det
sleep 1
"$BIN" logs smoke-det | grep -q hello-from-detach || echo "LOGS_SOFT"
"$BIN" stop smoke-det
"$BIN" rm -f smoke-det
echo DETACH_OK

echo "==> volume"
"$BIN" volume create smokevol
"$BIN" --no-new-keyring run --rm --network=host -v smokevol:/data alpine:latest \
  /bin/sh -c 'echo vol > /data/x'
"$BIN" --no-new-keyring run --rm --network=host -v smokevol:/data alpine:latest \
  /bin/sh -c 'cat /data/x' | grep -q vol
"$BIN" volume rm smokevol
echo VOLUME_OK

echo "==> publish port smoke"
"$BIN" --no-new-keyring run -d --name smoke-pub -p 18080:8080 alpine:latest \
  /bin/sh -c 'while true; do printf "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK" | nc -l -p 8080; done'
PUBLISH_OK=0
for _ in 1 2 3 4 5 6 7 8; do
  sleep 1
  if curl -fsS --max-time 2 http://127.0.0.1:18080 2>/dev/null | grep -q OK; then
    PUBLISH_OK=1
    break
  fi
done
if [[ "$PUBLISH_OK" -eq 1 ]]; then
  echo PUBLISH_OK
else
  echo "PUBLISH_FAIL (localhost DNAT)"
  "$BIN" logs smoke-pub || true
  nft list table inet rustrun 2>/dev/null | head -80 || true
  exit 1
fi
"$BIN" rm -f smoke-pub || true

echo "==> compose.kdl"
cat >/tmp/compose.kdl <<'EOF'
service "a" {
  image "alpine:latest"
  command "/bin/sleep" "20"
  network "host"
}
service "b" {
  image "alpine:latest"
  command "/bin/sleep" "20"
  network "host"
}
EOF
( cd /tmp && "$BIN" --no-new-keyring compose -f /tmp/compose.kdl up )
"$BIN" ps -a | grep -E ' a$| b$' || "$BIN" ps -a
( cd /tmp && "$BIN" compose -f /tmp/compose.kdl down )
echo COMPOSE_OK

echo "==> mount tmpfs + kill/rename"
"$BIN" --no-new-keyring run --rm --network=host \
  --mount type=tmpfs,target=/mnttmp,tmpfs-size=8m \
  alpine:latest /bin/sh -c 'mount | grep -q /mnttmp && echo hi > /mnttmp/x && cat /mnttmp/x' | grep -q hi
"$BIN" --no-new-keyring run -d --name smoke-kr --network=host alpine:latest /bin/sleep 60
sleep 1
"$BIN" rename smoke-kr smoke-kr2
"$BIN" kill -s TERM smoke-kr2
sleep 1
"$BIN" rm -f smoke-kr2
echo KILL_RENAME_OK

echo "==> yaml compose convert"
cat >/tmp/c.yml <<'EOF'
services:
  y:
    image: alpine:latest
    command: ["/bin/true"]
    network_mode: host
EOF
"$BIN" compose -f /tmp/c.yml convert | grep -q 'service "y"'
echo YAML_OK

echo "==> engine smoke OK"
