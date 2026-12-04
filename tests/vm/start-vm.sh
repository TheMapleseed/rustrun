#!/bin/sh
# Boots the Fedora 41 x86-64 cloud image under QEMU (TCG, no KVM) for the
# binary-level test legs. Runs inside a native arm64 Fedora container, with the
# repository mounted at $REPO (default /work). Guest SSH is forwarded to
# localhost:2222 inside that container.
#
# Setup and the reasons for each step: docs/TEST-ENVIRONMENT.rst.
set -eu

REPO=${REPO:-/work}
ORACLE_DIR=${ORACLE_DIR:-$REPO/.oracle}
VMDIR=${VMDIR:-$ORACLE_DIR/vm}
BASE=${BASE:-$ORACLE_DIR/Fedora-Cloud-Base-Generic-41-1.4.x86_64.qcow2}
TEMPLATES=${TEMPLATES:-$REPO/tests/vm/cloud-init}

mkdir -p "$VMDIR"
cd "$VMDIR"

if [ ! -f id_ed25519.pub ]; then
  echo "start-vm: $VMDIR/id_ed25519.pub is missing; create the key first" >&2
  exit 1
fi
SSH_PUBKEY=$(cat id_ed25519.pub)

dnf -y -q install qemu-system-x86-core qemu-img genisoimage openssh-clients \
  >/tmp/dnf-vm.log 2>&1 || { tail -40 /tmp/dnf-vm.log; exit 1; }

if [ ! -f disk.qcow2 ]; then
  qemu-img create -f qcow2 -F qcow2 -b "$BASE" disk.qcow2
  qemu-img resize disk.qcow2 40G
fi

sed -e "s|@GUEST_USER@|fedora|g" -e "s|@SSH_PUBKEY@|$SSH_PUBKEY|g" \
  "$TEMPLATES/user-data.in" > user-data
sed -e "s|@INSTANCE_ID@|crun-test-vm-1|g" -e "s|@HOSTNAME@|crun-test-vm|g" \
  "$TEMPLATES/meta-data.in" > meta-data

genisoimage -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data

echo "starting VM; console -> $VMDIR/console.log"
exec qemu-system-x86_64 \
  -machine pc \
  -cpu max \
  -accel tcg,thread=multi \
  -smp 4 \
  -m 4096 \
  -drive file=disk.qcow2,if=virtio,format=qcow2 \
  -drive file=seed.iso,if=virtio,format=raw,media=cdrom,readonly=on \
  -netdev user,id=n0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=n0 \
  -display none \
  -monitor none \
  -serial "file:$VMDIR/console.log"
