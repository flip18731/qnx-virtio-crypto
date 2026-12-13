#!/bin/ksh
# SPDX-License-Identifier: Apache-2.0
# Only run in a disposable two-device Arm guest under demo-pair.cjs.
set -u
fail() { echo "RESILIENCE FAIL $*"; exit 1; }
[ "$#" -eq 1 ] && [ "$1" = --isolated-ram-guest ] || fail runner
uname -a | grep 'QEMU_virt aarch64le' || fail platform
[ ! -e /dev/vcrypto-a ] && [ ! -e /dev/vcrypto-b ] && [ ! -e /dev/vcrypto ] || fail occupied
umask 077
mkdir /tmp/vc/resilience && cd /tmp/vc/resilience || fail fresh
export LD_LIBRARY_PATH="/tmp/vc:$LD_LIBRARY_PATH" QCRYPTO_CONF=/tmp/vc/qcrypto.conf PATH="/tmp/vc:$PATH"
a=
b=
installer=
stop_pair() {
    if [ -n "$a" ]; then kill -TERM "$a" 2>/dev/null; wait "$a" 2>/dev/null; a=; fi
    if [ -n "$b" ]; then kill -TERM "$b" 2>/dev/null; wait "$b" 2>/dev/null; b=; fi
}
cleanup() {
    if [ -n "$installer" ]; then kill -TERM "$installer" 2>/dev/null; fi
    stop_pair
}
trap cleanup EXIT
ready() {
    left=100
    until [ -e "$1" ] && grep -a 'startup AES-CBC: PASS' "$1" >/dev/null 2>&1; do
        left=$((left-1))
        [ "$left" -gt 0 ] || { cat trace; fail "start $1"; }
        sleep 0.05
    done
}
start_a() {
    exe=/tmp/vc/devc-vcrypto
    [ "$1" = regular ] || exe=/proc/boot/vc-fault
    VC_LAB_CASE="$1" VC_LAB_INDEX=2 "$exe" -K -d -U 100:100 -M qemu-virt -i 0 -p /dev/vcrypto-a >>trace 2>&1 &
    a=$!
}
start_b() {
    exe=/tmp/vc/devc-vcrypto
    [ "$1" = regular ] || exe=/proc/boot/vc-fault
    VC_LAB_CASE="$1" VC_LAB_INDEX="$2" "$exe" -K -d -U 100:100 -M qemu-virt -i 1 -p /dev/vcrypto-b >>trace 2>&1 &
    b=$!
}
pair() {
    : > trace
    start_a "$1"
    start_b "$2" "$3"
    ready /dev/vcrypto-a
    ready /dev/vcrypto-b
}
no_part() {
    for f in current.img.part.*; do [ ! -e "$f" ] || fail staging; done
}
snapshot() {
    for side in a b; do
        echo "SNAP $side"
        cat "/dev/vcrypto-$side" | grep -e '^virtio-mmio ' -e '^sessions open' -e '^requests ' -e '^bytes ' -e '^errors ' -e '^startup AES-CBC'
    done
}
check_old() {
    no_part
    now=$(vcota sha256 current.img) || fail digest
    [ "$old" = "$now" ] || fail "previous image replaced"
    echo "$now"
}
reject() {
    "$@" && fail "unexpected success"
    check_old
}
echo "CASE prepare"
vcota keygen demo.keys || fail keys
dd if=/dev/urandom of=current.img bs=65536 count=1 2>/dev/null || fail prior
old=$(vcota sha256 current.img) || fail prior
echo "$old"
dd if=/dev/urandom of=source.img bs=1048576 count=4 2>/dev/null || fail source
vcota sha256 source.img || fail digest
vcota seal2 demo.keys source.img update.bin || fail seal
echo "CASE tamper"
cp update.bin altered.bin && echo x >>altered.bin || fail tamper
reject vcota install2 demo.keys altered.bin current.img
echo "CASE unavailable"
reject vcota install2 demo.keys update.bin current.img
echo "CASE unchecked"
: > trace
/tmp/vc/devc-vcrypto -d -U 100:100 -M qemu-virt -i 0 -p /dev/vcrypto-a >>trace 2>&1 &
a=$!
start_b regular 0
ready /dev/vcrypto-b
waitfor /dev/vcrypto-a 5 || fail unchecked
grep -a '^startup AES-CBC: disabled' /dev/vcrypto-a || fail "expected unchecked driver"
reject vcota install2 demo.keys update.bin current.img
stop_pair
echo "CASE identical-error"
pair ota-flip ota-flip 2
reject vcota install2 demo.keys update.bin current.img
snapshot
stop_pair
cat trace
echo "CASE failed-repair"
pair ota-flip ota-flip 3
reject vcota install2 demo.keys update.bin current.img
snapshot
stop_pair
cat trace
echo "CASE readback"
pair regular regular 0
reject /proc/boot/vc-stage-fault install2 demo.keys update.bin current.img
snapshot
echo "CASE boundaries"
for size in 0 1 15 16 17 32767 32768 32769; do
    if [ "$size" -eq 0 ]; then : > small; else
        dd if=/dev/urandom of=small bs="$size" count=1 2>/dev/null || fail small
    fi
    vcota seal2 demo.keys small sample.bin >/dev/null || fail "seal $size"
    vcota install2 demo.keys sample.bin copy >/dev/null || fail "install $size"
    src=$(vcota sha256 small) || fail src
    dst=$(vcota sha256 copy) || fail dst
    [ "${src%% *}" = "${dst%% *}" ] || fail "compare $size"
    echo "MATCH size=$size"
done
stop_pair
echo "CASE reverse"
pair ota-flip regular 0
vcota install2 demo.keys update.bin reverse.img || fail reverse
vcota sha256 reverse.img || fail digest
snapshot
stop_pair
cat trace
echo "CASE stress"
pair ota-exit ota-flip 105
vcota install2 demo.keys update.bin current.img >install.log 2>&1 &
installer=$!
echo "CLIENT pid=$installer"
count=0
while [ "$count" -lt 100 ]; do
    wait "$a"
    code=$?
    a=
    [ "$code" -eq 77 ] || { cat trace install.log; fail "driver exit $code"; }
    count=$((count+1))
    if [ "$count" -lt 100 ]; then start_a ota-exit; else start_a regular; fi
done
wait "$installer"
code=$?
installer=
cat install.log
cat trace
[ "$code" -eq 0 ] || fail "install $code"
snapshot
stop_pair
no_part
vcota sha256 current.img || fail digest
[ ! -e /dev/vcrypto-a ] && [ ! -e /dev/vcrypto-b ] || fail stop
echo "RESILIENCE COMPLETE"
