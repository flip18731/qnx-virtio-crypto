#!/bin/sh
# Runs from the IFS start-up script of the AArch64 QEMU "virt" image (see docs/AARCH64.md).
# The stock SDP 8.0 has no aarch64 devb-virtio, so the image has no disk: this puts a
# RAM disk at /data (so /tmp/vc exists exactly as on x86_64) and copies the project
# binaries from the IFS into /tmp/vc. Nothing here touches the driver itself.
# Started in the background from the IFS script: wait until the logger is up, devb-ram
# does not survive being started before it.
waitfor /dev/slog 30
pipe &
random -t &
devb-ram ram capacity=262144 &          # 128 MiB
waitfor /dev/hd0 10
mkqnx6fs -q /dev/hd0 >/dev/null
# devb-ram has no cache flush, which fs-qnx6 refuses unless told to skip syncs
mount -o sync=ignore -t qnx6 /dev/hd0 /data
mkdir -p /data/var/tmp/vc /data/var/etc /data/home/root
cd /proc/boot
cp devc-vcrypto vctest vcadv vccombo vcfuzz vcdemo vcota vcsecoc vcguard vcabuse qcrypto-vcrypto.so vcrypto-supervise.sh /tmp/vc/
cp vcrypto-qcrypto.conf /tmp/vc/qcrypto.conf
waitfor /dev/random 5
echo "vcrypto-qnx: /tmp/vc ready (RAM disk)"
