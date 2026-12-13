#!/bin/ksh
# SPDX-License-Identifier: Apache-2.0
# Run only through the dedicated disposable Arm test image.
set -u
fail() { echo "LAB FAIL $*"; exit 1; }
[ "$#" -eq 2 ] && [ "$1" = "--isolated-ram-guest" ] || fail "use the host runner"
export SCENARIO="$2"
case "$SCENARIO" in healthy|wrong|missing|none) ;; *) fail "invalid case";; esac
uname -a | grep 'QEMU_virt aarch64le' || fail "wrong guest"
[ ! -e /dev/vcrypto ] || fail "driver already running"
umask 077
mkdir /tmp/vc/admission && cd /tmp/vc/admission || fail "fresh directory required"
export LD_LIBRARY_PATH="/tmp/vc:$LD_LIBRARY_PATH" QCRYPTO_CONF=/tmp/vc/qcrypto.conf
export VCRYPTO_RUNDIR="$PWD" VCRYPTO_REQUIRE_DEVICE=1
cp /proc/boot/admission-launch.sh devc-vcrypto || fail "missing launcher"
cp /tmp/vc/vcrypto-supervise.sh . || fail "missing supervisor"
super=
cleanup() {
    [ -z "$super" ] || kill -TERM "$super" 2>/dev/null
}
trap cleanup EXIT
ready() {
    left=130
    until [ -e /dev/vcrypto ] && grep -a 'startup AES-CBC: PASS' /dev/vcrypto >/dev/null 2>&1; do
        left=$((left-1))
        [ "$left" -gt 0 ] || { cat trace; fail "startup"; }
        sleep 0.1
    done
}
snapshot() {
    echo "SNAP $1"
    cat /dev/vcrypto | grep -e 'virtio-mmio ' -e '^sessions open' -e '^requests ' -e '^bytes ' -e '^errors ' -e '^startup AES-CBC'
}
echo "CASE $SCENARIO"
if [ "$SCENARIO" = healthy ]; then
    echo "CONTROL without supervisor"
    VC_LAB_CASE=lost-reply /proc/boot/vc-fault -d -K -U 100:100 -M qemu-virt > trace 2>&1 &
    direct=$!
    ready
    /proc/boot/vc-stream
    [ "$?" -eq 2 ] || fail "expected an I/O error on block two"
    wait "$direct"
    [ "$?" -eq 77 ] || fail "wrong exit"
    cat trace
    [ ! -e /dev/vcrypto ] || fail "driver remains"
    echo "END CONTROL"
fi
./vcrypto-supervise.sh --checked-pair -U 100:100 -M qemu-virt > trace 2>&1 &
super=$!
if [ "$SCENARIO" = none ]; then
    wait "$super"
    rc=$?
    super=
    cat trace
    [ "$rc" -eq 78 ] && [ ! -e supervise.pid ] && [ ! -e /dev/vcrypto ] || fail "expected closed service"
    echo "NO DEVICE exit=78 path=absent"
else
    ready
    snapshot initial
    /proc/boot/vc-stream || { cat trace; fail "stream"; }
    snapshot recovered
    # Another genuine driver exit checks that a refused index stays skipped.
    last=$(grep -a '^vcrypto-pair: index=' trace | tail -1)
    pid=${last##*pid=}
    case "$pid" in ''|*[!0-9]*) fail "driver pid";; esac
    [ "$pid" -gt 1 ] && kill -KILL "$pid" || fail "second stop"
    left=130
    until grep -a 'restart #2' trace >/dev/null; do
        left=$((left-1))
        [ "$left" -gt 0 ] || { cat trace; fail "no restart"; }
        sleep 0.1
    done
    ready
    snapshot next
    /proc/boot/vc-stream || fail "next stream"
    snapshot final
    kill -TERM "$super" || fail "stop"
    wait "$super" || fail "supervisor exit"
    super=
    cat trace
    [ ! -e supervise.pid ] && [ ! -e /dev/vcrypto ] || fail "shutdown"
fi
echo "ADMISSION COMPLETE"
