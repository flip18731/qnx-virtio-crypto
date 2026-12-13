#!/bin/ksh
# SPDX-License-Identifier: Apache-2.0
# Only run in a disposable two-device Arm guest under demo-pair.cjs --hang.
# Device hang (docs/SAFETY.md D3). A test-only driver build suppresses the doorbell
# for one request, so the device never sees it and never completes it. The driver's
# own timeout (-t, default 5000 ms, unchanged code) must detect this, mark the
# device broken and exit. This simulates a missing completion; it is not a
# physical hardware hang.
set -u
fail() { echo "HANG FAIL $*"; exit 1; }
[ "$#" -eq 1 ] && [ "$1" = --isolated-ram-guest ] || fail runner
uname -a | grep 'QEMU_virt aarch64le' || fail platform
[ ! -e /dev/vcrypto-a ] && [ ! -e /dev/vcrypto-b ] && [ ! -e /dev/vcrypto ] || fail occupied
umask 077
mkdir /tmp/vc/hang && cd /tmp/vc/hang || fail fresh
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
# Device A hangs at request 3. With "restart", a regular driver takes its place after
# the lab driver exits, as a supervisor would do; the exit status is logged.
start_a() {
    ( VC_LAB_CASE=hang VC_LAB_INDEX=3 /proc/boot/vc-fault $OPTS -i 0 -p /dev/vcrypto-a
      echo "DRIVER A exit=$?"
      if [ "$1" = restart ]; then
          /tmp/vc/devc-vcrypto $OPTS -i 0 -p /dev/vcrypto-a
      fi ) >>trace 2>&1 &
    a=$!
}
start_b() {
    /tmp/vc/devc-vcrypto $OPTS -i 1 -p /dev/vcrypto-b >>trace 2>&1 &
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
for case in recover takeover no-restart; do
    case $case in
        recover)    strategy=single;   restart=restart ;;
        takeover)   strategy=adaptive; restart=restart ;;
        no-restart) strategy=single;   restart=none ;;
    esac
    echo "CASE $case strategy=$strategy"
    : > trace
    start_a "$restart"
    start_b
    ready /dev/vcrypto-a
    ready /dev/vcrypto-b
    dd if=/dev/urandom of=out.img bs=4096 count=1 2>/dev/null || fail prior
    old=$(vcota sha256 out.img) || fail prior
    old=${old%% *}
    echo "PREVIOUS $old"
    VCOTA2_STRATEGY=$strategy vcota install2 demo.keys update.bin out.img >install.log 2>&1 &
    installer=$!
    echo "CLIENT pid=$installer"
    wait "$installer"
    code=$?
    grep -a -e '^TIMEOUT' -e '^RECOVER' -e '^TAKEOVER' -e '^ISOLATE' -e '^REFUSE' -e '^VERIFIED' -e '^INSTALLED2' -e '^COST' install.log
    grep -a -e '^LAB ' -e 'device timeout' -e 'exiting after device failure' -e '^DRIVER A exit=' trace
    no_part
    if [ -e /dev/vcrypto-a ]; then
        echo "SNAP a"
        cat /dev/vcrypto-a | grep -e '^requests ' -e '^errors ' -e '^startup AES-CBC'
    else
        echo "SNAP a absent"
    fi
    now=$(vcota sha256 out.img) || fail digest
    now=${now%% *}
    if [ "$code" -eq 0 ]; then
        [ "$now" = "$want" ] || fail "wrong image $case"
        echo "RESULT case=$case outcome=installed image=$now"
    else
        [ "$now" = "$old" ] || fail "previous image replaced $case"
        echo "RESULT case=$case outcome=refused image=$now"
    fi
    stop_all
done
echo "HANG COMPLETE"
