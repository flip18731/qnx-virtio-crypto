#!/bin/sh
# Minimal restart supervisor for devc-vcrypto (runs on the QNX target).
# The driver is an ordinary user-space process: if it crashes, the kernel
# reclaims its resources, pci-server releases the device, and we start it again.
DIR=$(dirname "$0")
echo $$ > "$DIR/supervise.pid"
n=0
while :; do
    "$DIR/devc-vcrypto" -d "$@"
    rc=$?
    n=$((n + 1))
    echo "vcrypto-supervise: devc-vcrypto exited (status $rc), restart #$n" >&2
    sleep 0.2
done
