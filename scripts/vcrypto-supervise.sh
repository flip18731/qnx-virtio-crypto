#!/bin/sh
# Minimal restart supervisor for devc-vcrypto (runs on the QNX target).
# The driver is an ordinary user-space process: if it crashes, the kernel
# reclaims its resources, pci-server releases the device, and we start it
# again (the new instance resets the device and reclaims stale sessions).
# A driver that keeps failing right away is restarted with growing delays.
# For production use QNX SLM (see README); this script is for the demo.
#   vcrypto-supervise.sh [--pair|--checked-pair] [driver options]
# --pair requires two equivalent devices and a trusted run directory. Rotate
# the device index on each restart. No live device probe or key transfer.
# --checked-pair also requires -K on every start. Skip a refused index until
# operator restart. Exit 78 if neither device qualifies. This is a startup
# check only. An ordinary process crash alone does not blacklist a device.
# VCRYPTO_RUNDIR: where supervise.pid goes (default: next to this script)
DIR=$(dirname "$0")
RUN=${VCRYPTO_RUNDIR:-$DIR}
pair=0
checked=0
skip0=0
skip1=0
index=0
if [ "${1:-}" = --pair ] || [ "${1:-}" = --checked-pair ]; then
    pair=1
    if [ "$1" = --checked-pair ]; then checked=1; fi
    shift
    for arg in "$@"; do
        case "$arg" in -i*|--) echo "pair mode selects the index, omit -i and --" >&2; exit 2;; esac
    done
    if [ "$checked" -eq 1 ]; then set -- -K "$@"; fi
fi
echo $$ > "$RUN/supervise.pid" || exit 1
child=
# stopping the supervisor stops the driver too (SIGTERM: orderly shutdown)
stop_supervisor() {
    trap '' TERM INT HUP
    if [ -n "$child" ]; then
        kill "$child" 2>/dev/null
        # A pair test checks orderly removal before its VM shuts down.
        # Preserve the original non-waiting stop for single-device callers.
        if [ "$pair" -eq 1 ]; then wait "$child" 2>/dev/null; fi
    fi
    rm -f "$RUN/supervise.pid"
    exit 0
}
trap stop_supervisor TERM INT HUP
n=0
delay=0
while :; do
    t0=$(date +%s)
    if [ "$pair" -eq 1 ]; then
        "$DIR/devc-vcrypto" -d "$@" -i "$index" &
        child=$!
        echo "vcrypto-pair: index=$index pid=$child" >&2
    else
        "$DIR/devc-vcrypto" -d "$@" &
        child=$!
    fi
    wait "$child"
    rc=$?
    child=
    if [ "$pair" -eq 1 ]; then
        if [ "$checked" -eq 1 ] && [ "$rc" -eq 78 ]; then
            echo "vcrypto-pair: quarantined index=$index before registration" >&2
            if [ "$index" -eq 0 ]; then skip0=1; else skip1=1; fi
            if [ "$skip0" -eq 1 ] && [ "$skip1" -eq 1 ]; then
                echo "vcrypto-pair: no qualified device" >&2
                rm -f "$RUN/supervise.pid"
                exit 78
            fi
            # There is at most one other candidate. Try it without sleeping
            # to preserve the plugin's reconnect window.
            index=$((1 - index))
            continue
        fi
        if [ "$skip0" -eq 1 ]; then index=1
        elif [ "$skip1" -eq 1 ]; then index=0
        else index=$((1 - index))
        fi
    fi
    n=$((n + 1))
    if [ $(( $(date +%s) - t0 )) -ge 5 ]; then delay=0          # it ran fine for a while
    elif [ $delay -eq 0 ]; then delay=1
    elif [ $delay -lt 30 ]; then delay=$((delay * 2))
    fi
    echo "vcrypto-supervise: devc-vcrypto exited (status $rc), restart #$n" >&2
    [ $delay -gt 1 ] && sleep $((delay - 1))
    sleep 0.2
done
