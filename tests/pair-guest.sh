#!/bin/ksh
# SPDX-License-Identifier: Apache-2.0
# Integration test for scripts/demo-pair.cjs. Run once in a new QEMU Arm RAM guest.
# The only processes stopped are this test's own driver and supervisor.
set -u
fail() { echo "PAIR FAIL $*"; exit 1; }
[ "$#" -ge 1 ] && [ "$1" = "--isolated-ram-guest" ] || fail "use scripts/demo-pair.cjs"
mode=--pair
if [ "$#" -ne 1 ]; then
    [ "$#" -eq 2 ] && [ "$2" = "--checked" ] || fail "unknown mode"
    mode=--checked-pair
fi
uname -a | grep 'QEMU_virt aarch64le' || fail "unexpected platform"
[ ! -e /dev/vcrypto ] || fail "driver already active"
D=/tmp/vc
umask 077
mkdir "$D/pair-case" && cd "$D/pair-case" || fail "fresh directory required"
export LD_LIBRARY_PATH="$D:$LD_LIBRARY_PATH" QCRYPTO_CONF="$D/qcrypto.conf" VCRYPTO_RUNDIR="$PWD"
export PATH="$D:$PATH"
drv=
super=
cleanup() {
    [ -z "$super" ] || kill -TERM "$super" 2>/dev/null
    [ -z "$drv" ] || kill -TERM "$drv" 2>/dev/null
    rm -f demo.keys
}
trap cleanup EXIT
wait_line() {
    tries=0
    until grep -a "$1" "$2" >/dev/null 2>&1; do
        tries=$((tries+1))
        [ "$tries" -lt 400 ] || { cat "$2"; fail "missing $1"; }
        sleep 0.1
    done
}
ready() {
    tries=0
    until [ -e /dev/vcrypto ] && grep -a 'device status *: ready' /dev/vcrypto >/dev/null 2>&1; do
        tries=$((tries+1))
        [ "$tries" -lt 120 ] || fail "device not ready"
        sleep 0.1
    done
}
snapshot() {
    echo "SNAP $1"
    cat /dev/vcrypto | head -10
    if [ "$mode" = --checked-pair ] && [ "$1" != ONLINE ] && [ "$1" != CLEAN ]; then
        grep -a '^startup AES-CBC: PASS' /dev/vcrypto || fail "missing startup checks"
    fi
    echo "END SNAP"
}
preserved() {
    [ ! -e current.img.part ] || fail "partial file remains"
    vcota sha256 current.img || fail "old file missing"
    echo "No temporary image"
}
rotate() {
    # Only use the child PID published by this test's own private supervisor.
    record=$(grep -a '^vcrypto-pair: index=' supervisor.log | tail -1)
    pid=${record##*pid=}
    case "$pid" in ''|*[!0-9]*) fail "missing driver pid";; esac
    [ "$pid" -gt 1 ] || fail "invalid driver pid"
    echo "STOP $record"
    kill -KILL "$pid" || fail "stop driver"
    wait_line "restart #$1" supervisor.log
    ready
}
echo "CASE prepare"
dd if=/dev/urandom of=previous.img bs=1048576 count=1 2>/dev/null || fail "old image"
dd if=/dev/urandom of=source.img bs=1048576 count=6 2>/dev/null || fail "new image"
vcota keygen demo.keys || fail "keygen"
vcota seal demo.keys previous.img old.sealed || fail "seal old"
vcota seal demo.keys source.img update.sealed || fail "seal new"
echo "SEALED $(wc -c < update.sealed)"
vcota sha256 previous.img && vcota sha256 source.img || fail "source digests"
echo "CASE fallback"
vcota install demo.keys update.sealed fallback.img || fail "compatibility mode"
vcota sha256 fallback.img || fail "fallback output"
export VCRYPTO_REQUIRE_DEVICE=1
echo "CASE refused"
if vcota install demo.keys update.sealed current.img; then fail "unexpected fallback"; fi
[ ! -e current.img ] && [ ! -e current.img.part ] || fail "strict mode wrote a file"
if vcsecoc selftest 1; then fail "unexpected CMAC fallback"; fi
if vcdemo loop 1; then fail "unexpected round trip fallback"; fi
if VCRYPTO_REQUIRE_DEVICE=yes vcota install demo.keys update.sealed current.img; then fail "invalid mode accepted"; fi
[ ! -e current.img ] && [ ! -e current.img.part ] || fail "invalid mode wrote a file"
echo "No output"
devc-vcrypto -d -U 100:100 -G 101 -M qemu-virt -i 0 > direct.log 2>&1 &
drv=$!
ready
echo "CASE misrouted"
snapshot ONLINE
echo 'openssl-3 tags=*' > software.conf
if QCRYPTO_CONF="$PWD/software.conf" vcota install demo.keys update.sealed current.img; then fail "unexpected software AES"; fi
[ ! -e current.img ] && [ ! -e current.img.part ] || fail "wrong provider wrote a file"
echo "No output"
echo "CASE provisioned"
vcota install demo.keys old.sealed current.img || fail "old install"
preserved
vcsecoc selftest 1000 || fail "device CMAC"
echo "CASE interrupted"
VCOTA_FLASH_MS=1500 vcota install demo.keys update.sealed current.img > abort.log 2>&1 &
job=$!
wait_line '2 MiB decrypted' abort.log
kill -KILL "$drv" || fail "stop standalone driver"
wait "$drv" 2>/dev/null
drv=
if wait "$job"; then fail "expected an I/O failure"; fi
cat abort.log
preserved
echo "CASE switched"
"$D/vcrypto-supervise.sh" "$mode" -U 100:100 -G 101 -M qemu-virt > supervisor.log 2>&1 &
super=$!
ready
VCOTA_FLASH_MS=1500 vcota install demo.keys update.sealed current.img > migrate.log 2>&1 &
job=$!
echo "Installer pid=$job"
wait_line '2 MiB decrypted' migrate.log
snapshot A
rotate 1
wait_line '4 MiB decrypted' migrate.log
snapshot B
rotate 2
wait "$job" || { cat migrate.log; fail "migrated install"; }
cat migrate.log
snapshot A2
preserved
echo "CASE before"
vcadv prio || fail "priority inheritance before"
echo "CASE concurrent"
VCDEMO_PACE_MS=40 vcdemo loop 250 > round.log 2>&1 &
peer=$!
wait_line 'round trip *50: ok' round.log
VCOTA_FLASH_MS=1500 vcota install demo.keys update.sealed concurrent.img > two.log 2>&1 &
job=$!
wait_line '2 MiB decrypted' two.log
echo "Clients installer=$job roundtrip=$peer"
kill -0 "$job" && kill -0 "$peer" || fail "client gone before switch"
snapshot BOTH
rotate 3
kill -0 "$job" && kill -0 "$peer" || fail "client gone after switch"
wait "$job" || { cat two.log; fail "concurrent install"; }
wait "$peer" || { cat round.log; fail "round trips"; }
cat two.log
cat round.log
vcota sha256 concurrent.img || fail "concurrent output"
snapshot B2
echo "CASE after"
vcadv prio || fail "priority inheritance after"
cat supervisor.log
kill -TERM "$super" || fail "stop supervisor"
wait "$super" || fail "supervisor shutdown"
super=
[ ! -e /dev/vcrypto ] && [ ! -e supervise.pid ] || fail "shutdown incomplete"
echo "CASE cleanup"
# The last restart moved from A to B. Reattach A once so that its startup
# reclaim runs too. These counters describe only the newly attached driver.
devc-vcrypto -d -U 100:100 -G 101 -M qemu-virt -i 0 > cleanup.log 2>&1 &
drv=$!
ready
snapshot CLEAN
kill -TERM "$drv" || fail "stop cleanup driver"
wait "$drv" || fail "cleanup driver shutdown"
drv=
[ ! -e /dev/vcrypto ] || fail "cleanup incomplete"
echo "PAIR COMPLETE"
