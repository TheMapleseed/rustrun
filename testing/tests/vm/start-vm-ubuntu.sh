#!/bin/sh
# Boots the Ubuntu 24.04 x86-64 cloud image (AppArmor kernel) under QEMU (TCG)
# for the AppArmor leg. Runs inside the same arm64 Fedora container as
# start-vm.sh, with the repository mounted at $REPO (default /work).
# Guest SSH is forwarded to localhost:2223 inside that container.
#
# Setup and the reasons for each step: docs/TEST-ENVIRONMENT.rst.
set -eu

REPO=${REPO:-/work}
ORACLE_DIR=${ORACLE_DIR:-$REPO/.oracle}
VMDIR=${VMDIR:-$ORACLE_DIR/vm}
BASE=${BASE:-$ORACLE_DIR/noble-server-cloudimg-amd64.img}
TEMPLATES=${TEMPLATES:-$REPO/tests/vm/cloud-init}

mkdir -p "$VMDIR"
cd "$VMDIR"

if [ ! -f id_ed25519.pub ]; then
  echo "start-vm-ubuntu: $VMDIR/id_ed25519.pub is missing; create the key first" >&2
  exit 1
fi
SSH_PUBKEY=$(cat id_ed25519.pub)

# Idempotent: a no-op when start-vm.sh already installed these.
dnf -y -q install qemu-system-x86-core qemu-img genisoimage \
  >/tmp/dnf-vm-ubuntu.log 2>&1 || { tail -40 /tmp/dnf-vm-ubuntu.log; exit 1; }

if [ ! -f disk-ubuntu.qcow2 ]; then
  qemu-img create -f qcow2 -F qcow2 -b "$BASE" disk-ubuntu.qcow2
  qemu-img resize disk-ubuntu.qcow2 20G
fi

sed -e "s|@GUEST_USER@|ubuntu|g" -e "s|@SSH_PUBKEY@|$SSH_PUBKEY|g" \
  "$TEMPLATES/user-data.in" > ud-ubuntu
sed -e "s|@INSTANCE_ID@|crun-ubuntu-1|g" -e "s|@HOSTNAME@|crun-ubuntu|g" \
  "$TEMPLATES/meta-data.in" > md-ubuntu
genisoimage -quiet -output seed-ubuntu.iso -volid cidata -joliet -rock \
  -graft-points user-data=ud-ubuntu meta-data=md-ubuntu

echo "starting Ubuntu VM; console -> $VMDIR/console-ubuntu.log"
exec qemu-system-x86_64 \
  -machine pc \
  -cpu max \
  -accel tcg,thread=multi \
  -smp 2 \
  -m 3072 \
  -drive file=disk-ubuntu.qcow2,if=virtio,format=qcow2 \
  -drive file=seed-ubuntu.iso,if=virtio,format=raw,media=cdrom,readonly=on \
  -netdev user,id=n0,hostfwd=tcp::2223-:22 \
  -device virtio-net-pci,netdev=n0 \
  -display none \
  -monitor none \
  -serial "file:$VMDIR/console-ubuntu.log"
