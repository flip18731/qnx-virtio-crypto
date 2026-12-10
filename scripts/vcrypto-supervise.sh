#!/bin/sh
# Minimal restart supervisor for devc-vcrypto (runs on the QNX target).
# The driver is an ordinary user-space process: if it crashes, the kernel
# reclaims its resources, pci-server releases the device, and we start it
# again (the new instance resets the device and reclaims stale sessions).
# A driver that keeps failing right away is restarted with growing delays.
# For production use QNX SLM (see README); this script is for the demo.
#   vcrypto-supervise.sh [driver options]       (AArch64 QEMU virt: -M qemu-virt)
# VCRYPTO_RUNDIR: where supervise.pid goes (default: next to this script)
DIR=$(dirname "$0")
RUN=${VCRYPTO_RUNDIR:-$DIR}
echo $$ > "$RUN/supervise.pid"
child=
# stopping the supervisor stops the driver too (SIGTERM: orderly shutdown)
trap '[ -n "$child" ] && kill $child 2>/dev/null; rm -f "$RUN/supervise.pid"; exit 0' TERM INT HUP
n=0
delay=0
while :; do
    t0=$(date +%s)
    "$DIR/devc-vcrypto" -d "$@" &
    child=$!
    wait $child
    rc=$?
    child=
    n=$((n + 1))
    if [ $(( $(date +%s) - t0 )) -ge 5 ]; then delay=0          # it ran fine for a while
    elif [ $delay -eq 0 ]; then delay=1
    elif [ $delay -lt 30 ]; then delay=$((delay * 2))
    fi
    echo "vcrypto-supervise: devc-vcrypto exited (status $rc), restart #$n" >&2
    [ $delay -gt 1 ] && sleep $((delay - 1))
    sleep 0.2
done
