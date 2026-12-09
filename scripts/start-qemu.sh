#!/bin/bash
# Boot a QNX 8.0 x86_64 image (made with mkqnximage --type=qemu) with a
# virtio-crypto device. Usage: scripts/start-qemu.sh <image-dir> [extra qemu args]
# The image dir contains output/ifs.bin and output/disk-qemu.vmdk.
set -e
IMG=${1:?usage: $0 <mkqnximage dir> [qemu args]}; shift
ACCEL=tcg; [ -w /dev/kvm ] && ACCEL=kvm
cd "$IMG"
exec qemu-system-x86_64 -accel $ACCEL -cpu max -smp 2 -m 1G \
  -kernel output/ifs.bin -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:${QNX_SSH_PORT:-2222}-:22 \
  -device virtio-net-pci,netdev=net0 \
  -object rng-builtin,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -object cryptodev-backend-builtin,id=cryp0 \
  -device virtio-crypto-pci,id=crypto0,cryptodev=cryp0 \
  -display none -serial mon:stdio "$@"
