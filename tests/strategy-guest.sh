#!/bin/ksh
# SPDX-License-Identifier: Apache-2.0
# Only run in a disposable two-device Arm guest under demo-pair.cjs --strategy.
# The same sealed 1 MiB update is installed under nine fault cases with each of
# four strategies (VCOTA2_STRATEGY = single, standby, adaptive, dual). Cost is counted in
# device requests, never in time.
set -u
fail() { echo "STRATEGY FAIL $*"; exit 1; }
[ "$#" -eq 1 ] && [ "$1" = --isolated-ram-guest ] || fail runner
uname -a | grep 'QEMU_virt aarch64le' || fail platform
[ ! -e /dev/vcrypto-a ] && [ ! -e /dev/vcrypto-b ] && [ ! -e /dev/vcrypto ] || fail occupied
umask 077
mkdir /tmp/vc/strategy && cd /tmp/vc/strategy || fail fresh
export LD_LIBRARY_PATH="/tmp/vc:$LD_LIBRARY_PATH" QCRYPTO_CONF=/tmp/vc/qcrypto.conf PATH="/tmp/vc:$PATH"
a=
b=
OPTS="-K -d -U 100:100 -M qemu-virt"
stop_all() {
    [ -n "$a" ] && kill -TERM "$a" 2>/dev/null
    [ -n "$b" ] && kill -TERM "$b" 2>/dev/null
    slay -f devc-vcrypto >/dev/null 2>&1
    slay -f vc-fault >/dev/null 2>&1
    [ -n "$a" ] && wait "$a" 2>/dev/null
    [ -n "$b" ] && wait "$b" 2>/dev/null
    a=
    b=
    left=100
    while [ -e /dev/vcrypto-a ] || [ -e /dev/vcrypto-b ]; do
        left=$((left-1)); [ "$left" -gt 0 ] || fail "stop"; sleep 0.05
    done
}
trap stop_all EXIT
ready() {
    left=100
    until [ -e "$1" ] && grep -a 'startup AES-CBC: PASS' "$1" >/dev/null 2>&1; do
        left=$((left-1)); [ "$left" -gt 0 ] || fail "start $1"; sleep 0.05
    done
}
# A faulty instance on device A; if it exits (status 77), a regular driver takes its place,
# the way a supervisor would restart it.
start_a() {
    if [ "$1" = gone ]; then
        # A's driver exits before request 2 and is NOT restarted: device A is gone.
        VC_LAB_CASE=ota-exit-at VC_LAB_INDEX=2 /proc/boot/vc-fault $OPTS -i 0 -p /dev/vcrypto-a >>trace 2>&1 &
    elif [ "$1" = regular ]; then
        /tmp/vc/devc-vcrypto $OPTS -i 0 -p /dev/vcrypto-a >>trace 2>&1 &
    else
        ( VC_LAB_CASE="$1" VC_LAB_INDEX="${2:-2}" /proc/boot/vc-fault $OPTS -i 0 -p /dev/vcrypto-a
          /tmp/vc/devc-vcrypto $OPTS -i 0 -p /dev/vcrypto-a ) >>trace 2>&1 &
    fi
    a=$!
}
start_b() {
    if [ "$1" = regular ]; then
        /tmp/vc/devc-vcrypto $OPTS -i 1 -p /dev/vcrypto-b >>trace 2>&1 &
    else
        VC_LAB_CASE="$1" VC_LAB_INDEX=2 /proc/boot/vc-fault $OPTS -i 1 -p /dev/vcrypto-b >>trace 2>&1 &
    fi
    b=$!
}
no_part() { for f in out.img.part.*; do [ ! -e "$f" ] || fail staging; done; }
echo "CASE prepare"
vcota keygen demo.keys >/dev/null || fail keys
dd if=/dev/urandom of=source.img bs=1048576 count=1 2>/dev/null || fail source
want=$(vcota sha256 source.img) || fail digest
want=${want%% *}
vcota seal2 demo.keys source.img update.bin >/dev/null || fail seal
echo "SOURCE $want"
for fault in healthy exit-before exit-after error-status wrong-a wrong-b wrong-both latent-spare a-gone; do
    ia=2
    case $fault in
        healthy)      fa=regular;         fb=regular ;;
        exit-before)  fa=ota-exit-before; fb=regular ;;
        exit-after)   fa=ota-exit;        fb=regular ;;
        error-status) fa=ota-error;       fb=regular ;;
        wrong-a)      fa=ota-flip;        fb=regular ;;
        wrong-b)      fa=regular;         fb=ota-flip ;;
        wrong-both)   fa=ota-flip;        fb=ota-flip ;;
        latent-spare) fa=ota-exit-at;     fb=ota-flip-all; ia=5 ;;
        a-gone)       fa=gone;            fb=regular ;;
    esac
    for strategy in single standby adaptive dual; do
        # latent-spare: A must fail at the same chunk (5) in every strategy. dual spends
        # one extra request on A to repair chunk 1, so its fault index is one higher.
        if [ "$fault" = latent-spare ] && [ "$strategy" = dual ]; then ia=6; fi
        : > trace
        start_a "$fa" "$ia"
        start_b "$fb"
        ready /dev/vcrypto-a
        ready /dev/vcrypto-b
        dd if=/dev/urandom of=out.img bs=4096 count=1 2>/dev/null || fail prior
        old=$(vcota sha256 out.img) || fail prior
        VCOTA2_STRATEGY=$strategy vcota install2 demo.keys update.bin out.img >install.log 2>&1
        code=$?
        grep -a -e '^COST ' -e '^TAKEOVER' -e '^ISOLATE' -e '^REPAIR' -e '^RECOVER' -e '^REFUSE' -e '^VERIFIED' install.log
        grep -a '^LAB ' trace
        no_part
        now=$(vcota sha256 out.img) || fail digest
        if [ "$code" -eq 0 ]; then
            [ "${now%% *}" = "$want" ] || fail "wrong image $fault $strategy"
            echo "RESULT fault=$fault strategy=$strategy outcome=installed image=matches-source"
        else
            [ "$now" = "$old" ] || fail "previous image replaced $fault $strategy"
            echo "RESULT fault=$fault strategy=$strategy outcome=refused image=previous-kept"
        fi
        stop_all
    done
done
echo "STRATEGY COMPLETE"
