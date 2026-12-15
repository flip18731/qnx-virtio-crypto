#!/bin/bash
# The SecOC measurement series (docs/SECOC.md): two ECUs on one bus, every frame
# authenticated with AES-CMAC on each ECU's own virtio-crypto device, and every
# verdict of the receiver scored against the sender's and the attacker's own
# records of what they put on the bus (tools/vcsecoc.c: bench-send, bench-recv,
# campaign, score).
# Run after scripts/start-ecu-pair.ps1 and scripts/demo-ecu.sh setup:
#   bash scripts/secoc-series.sh > secoc-series.log 2>&1
#   node tests/check-secoc.cjs secoc-series.log
# 1. the device's CMAC on both ECUs: RFC 4493 vectors and 10 000 random messages vs OpenSSL
# 2. the send period from 20 ms down to 0.5 ms, 2000 frames each
# 3. an attack campaign: 2000 attack frames of six kinds (a bit flip at every
#    position of a recorded frame in turn) among 4000 genuine frames
# 4. faults with traffic and attacks: the drivers on both ECUs killed eight
#    times, then the receiver's driver kept down for 5 s. The kills are 6.5 s
#    apart: the supervisor delays the restart of a driver that ran for less
#    than 5 s (1, 2, 4 ... s, against a crash loop), which is not measured here.
# 5. the receiver at priority 10 and at 30 while four clients load its device
#    with 64 KiB requests, the driver one request at a time and with -q 4
# Demo, not AUTOSAR SecOC: UDP between two QEMU guests plays the bus, the key is
# a file in each guest (no HSM). See the comment at the top of tools/vcsecoc.c.
cd "$(dirname "$0")/.."
A=${ECU_A_PORT:-2222}
B=${ECU_B_PORT:-2224}
BUS_B=10.77.0.2
QEMU=${QEMU:-"/c/Program Files/qemu/qemu-system-x86_64.exe"}
on() { QNX_SSH_PORT=$1 bash scripts/dev.sh run "export NO_COLOR=1; $2"; }
banner() { printf '\n=== %s ===\n' "$*"; }
fail() { echo "FAIL $*"; exit 1; }

# a fresh supervisor and driver, with a fresh log of driver exits
supervise() {
  on $1 "pidin -f aA | grep vcrypto-supervise | grep -v grep | while read q x; do kill -9 \$q; done
    slay -f devc-vcrypto >/dev/null 2>&1; sleep 1; rm -f sup.log
    ./vcrypto-supervise.sh -v -U 100:100 -G 101 $2 >> sup.log 2>&1 &
    n=50; while [ ! -e /dev/vcrypto ] && [ \$n -gt 0 ]; do sleep 0.2; n=\$((n - 1)); done
    grep -e '^pci' -e '^in flight' /dev/vcrypto || echo 'no /dev/vcrypto'"
}

# exp NAME COUNT PERIOD_US [attacks=N] [attack_ms=MS] [rxprio=P] [load=SECONDS] [faults=1]
exp() {
  local name=$1 count=$2 period=$3 attacks=0 attack_ms=10 rxprio=10 load=0 faults=0 kv
  shift 3
  for kv in "$@"; do
    case "$kv" in
      attacks=*|attack_ms=*|rxprio=*|load=*|faults=*) local "${kv%%=*}=${kv#*=}" ;;
      *) fail "unknown setting $kv" ;;
    esac
  done
  banner "secoc: $name"
  echo "plan: $count frames, one every $period us; $attacks attack frames, one every $attack_ms ms; receiver at priority $rxprio; load $load s; faults $faults"
  on $B "slay -f vcsecoc >/dev/null 2>&1; slay -f vcbench >/dev/null 2>&1; rm -f v.bin rx.log load.log
    on -p $rxprio ./vcsecoc bench-recv ecu.key 5600 3 v.bin > rx.log 2>&1" &
  local rx=$! lp= fa= fb=
  sleep 3
  kill -0 $rx 2>/dev/null || fail "$name: the receiver on ECU B did not start"
  if [ "$load" -gt 0 ]; then
    on $B "./vcbench rate $load 4 65536 > load.log 2>&1" &
    lp=$!
    sleep 1
  fi
  if [ "$faults" = 1 ]; then
    # ECU B, the receiver: five crashes 6.5 s apart, then the driver kept down for 5 s
    on $B "sleep 4; for s in KILL SEGV KILL SEGV KILL; do slay -s \$s devc-vcrypto; sleep 6.5; done
      pidin -f aA | grep vcrypto-supervise | grep -v grep | while read q x; do kill -9 \$q; done
      slay -s KILL devc-vcrypto; sleep 5
      ./vcrypto-supervise.sh -v -U 100:100 -G 101 >> sup.log 2>&1 & sleep 1" > /dev/null &
    fb=$!
    # ECU A, the sender: three kills 8 s apart
    on $A "sleep 6; for s in KILL KILL KILL; do slay -s \$s devc-vcrypto; sleep 8; done" > /dev/null &
    fa=$!
  fi
  on $A "slay -f vcsecoc >/dev/null 2>&1; rm -f bus.tap tx.log atk.log /tmp/atk.bin
    if [ $attacks -gt 0 ]; then
      (sleep 0.5; on -u 200:200 ./vcsecoc campaign $BUS_B 5600 bus.tap $attack_ms $attacks /tmp/atk.bin > atk.log 2>&1) &
    fi
    ./vcsecoc bench-send ecu.key $BUS_B 5600 $count $period bus.tap > tx.log 2>&1; wait" ||
    fail "$name: the sender on ECU A failed"
  [ -n "$fa" ] && wait $fa
  [ -n "$fb" ] && wait $fb
  wait $rx || fail "$name: the receiver on ECU B failed"
  [ -n "$lp" ] && wait $lp
  # the records: the sender's (bus.tap) and the attacker's (atk.bin), copied to ECU B for the score
  ( . scripts/env.sh
    QNX_SSH_PORT=$A qscp "root@$QNX_SSH_HOST:$TARGET_DIR/bus.tap" build/sent.tap || exit 1
    if [ "$attacks" -gt 0 ]; then QNX_SSH_PORT=$A qscp "root@$QNX_SSH_HOST:/tmp/atk.bin" build/atk.bin || exit 1
    else : > build/atk.bin; fi
    QNX_SSH_PORT=$B qscp build/sent.tap build/atk.bin "root@$QNX_SSH_HOST:$TARGET_DIR/" ) >/dev/null 2>&1 ||
    fail "$name: copying the records failed"
  rm -f build/sent.tap build/atk.bin
  on $A "cat tx.log; if [ -f atk.log ]; then cat atk.log; fi"
  on $B "cat rx.log; if [ -f load.log ]; then cat load.log; fi; ./vcsecoc score sent.tap v.bin atk.bin"
  if [ "$faults" = 1 ]; then
    on $A "printf 'ECU A: driver exits in this run: %s, running now as pid %s\n' \$(grep -a -c exited sup.log) \$(pidin -p devc-vcrypto -f a | tail -1)"
    on $B "printf 'ECU B: driver exits in this run: %s, running now as pid %s\n' \$(grep -a -c exited sup.log) \$(pidin -p devc-vcrypto -f a | tail -1)"
  fi
}

banner "secoc series: setup"
date -u '+host clock %Y-%m-%d %H:%M:%S UTC'
"$QEMU" --version | head -1
for p in $A $B; do
  on $p "uname -a; grep -e '^pci' /dev/vcrypto; ifconfig vtnet1 | grep 'inet 10.77'"
done
ka=$(on $A "cksum < ecu.key"); kb=$(on $B "cksum < ecu.key")
[ -n "$ka" ] && [ "$ka" = "$kb" ] || fail "the key on ECU B differs from ECU A"
echo "the same key on both ECUs (checksums compared, key not shown)"
on $A "on -u 200:200 ksh -c '[ -f ecu.key ] && [ ! -r ecu.key ]'" || fail "uid 200 can read ecu.key"
echo "the attacker runs as uid 200 and cannot read ecu.key"
supervise $A
supervise $B

banner "secoc: 1. the device's CMAC on both ECUs"
on $A "echo 'ECU A:'; ./vcsecoc selftest 10000" || fail "selftest on ECU A"
on $B "echo 'ECU B:'; ./vcsecoc selftest 10000" || fail "selftest on ECU B"

for us in 20000 10000 5000 2000 1000 500; do
  exp "2. period $us us" 2000 $us
done

exp "3. attack campaign" 4000 5000 attacks=2000 attack_ms=10

supervise $A
supervise $B
exp "4. faults with traffic and attacks" 5000 10000 attacks=500 attack_ms=100 faults=1

supervise $B
exp "5. load, receiver at priority 10, -q 1" 2000 5000 rxprio=10 load=16
exp "5. load, receiver at priority 30, -q 1" 2000 5000 rxprio=30 load=16
supervise $B "-q 4"
exp "5. load, receiver at priority 30, -q 4" 2000 5000 rxprio=30 load=16
supervise $B

banner "secoc series: the drivers afterwards"
for p in $A $B; do
  on $p "grep -e '^errors' -e '^completions' /dev/vcrypto"
done
echo "secoc series: finished"
