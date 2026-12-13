#!/bin/bash
# Scene 10: two ECUs on one bus, SecOC-style messages authenticated with
# AES-CMAC on each ECU's own virtio-crypto device (tools/vcsecoc.c).
# Run after scripts/start-ecu-pair.ps1 (two QEMU guests):
#   scripts/demo-ecu.sh setup    build once, then deploy to both ECUs, bus addresses,
#                                the same demo key on both (checked)
#   scripts/demo-ecu.sh run      the scene: sender on ECU A, receiver on ECU B, an
#                                attacker without the key, drivers killed on both ECUs,
#                                ECU B's driver down for a few seconds; then the
#                                receiver's verdicts are scored against the sender's record
# Demo, not AUTOSAR SecOC: UDP between two QEMU guests plays the bus, the key is
# a file in each guest (no HSM). See the comment at the top of tools/vcsecoc.c.
# Each step waits for the sender's progress (lines in tx.log), not for a fixed time.
cd "$(dirname "$0")/.."
A=${ECU_A_PORT:-2222}
B=${ECU_B_PORT:-2224}
BUS_B=10.77.0.2
COUNT=${ECU_FRAMES:-300}
MS=150
on() { QNX_SSH_PORT=$1 bash scripts/dev.sh run "$2"; }
banner() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }
note() { printf '\033[1;33m>>> %s\033[0m\n' "$*"; }
fail() { printf '\033[1;31m%s\033[0m\n' "$*"; exit 1; }

# a fresh supervisor and driver with a fresh log (opened for append)
supervise() {
  on $1 "pidin -f aA | grep vcrypto-supervise | grep -v grep | while read q x; do kill -9 \$q; done
    slay -f devc-vcrypto >/dev/null 2>&1; sleep 0.5; rm -f sup.log
    ./vcrypto-supervise.sh -v -U 100:100 -G 101 >> sup.log 2>&1 & sleep 2; ls /dev/vcrypto >/dev/null || echo 'no /dev/vcrypto'"
}

setup() {
  bash scripts/dev.sh build >/dev/null || exit 1
  for p in $A $B; do
    QNX_SSH_PORT=$p bash scripts/dev.sh deploy >/dev/null || exit 1
    if [ "$p" = "$A" ]; then ip=10.77.0.1; else ip=$BUS_B; fi
    on $p "ifconfig vtnet1 | grep -q 'inet $ip ' || ifconfig vtnet1 alias $ip/24"
    supervise $p
  done
  # key provisioning for the demo: one AES-128 key, generated on ECU A, copied to ECU B
  ( . scripts/env.sh
    QNX_SSH_PORT=$A qssh "cd $TARGET_DIR && ./vcsecoc keygen ecu.key >/dev/null && cat ecu.key" > build/ecu.key
    QNX_SSH_PORT=$B qscp build/ecu.key "root@$QNX_SSH_HOST:$TARGET_DIR/ecu.key"
    rm -f build/ecu.key ) 2>&1 | grep -v -i cygwin
  ka=$(on $A "cksum < ecu.key"); kb=$(on $B "chmod 600 ecu.key; cksum < ecu.key")
  [ -n "$ka" ] && [ "$ka" = "$kb" ] || fail "the key on ECU B differs from ECU A"
  on $A "ping -c 2 $BUS_B | tail -1"
  echo "setup done: same key on both ECUs, bus 10.77.0.1 <-> $BUS_B"
}

# frames the sender has sent so far (tx.log: one header line, then one line per frame)
sent() { n=$(on $A "wc -l < tx.log 2>/dev/null" | tr -dc 0-9); echo $(( ${n:-1} - 1 )); }
wait_sent() {
  for i in $(seq 1 120); do [ "$(sent)" -ge "$1" ] && return 0; kill -0 $tx 2>/dev/null || return 1; done
  return 1
}
# the attacker runs on ECU A's side of the bus as uid 200: no access to ecu.key (mode 0600)
attack() { note "$2"; on $A "on -u 200:200 ./vcsecoc attack $BUS_B 5600 bus.tap 0 $1 >/dev/null"; }
status() {
  on $1 "printf '%s: driver restarts in this run: %s, running now as pid %s\n' '$2' \$(grep -a -c exited sup.log) \$(pidin -p devc-vcrypto -f a | tail -1)"
}

run() {
  [[ "$COUNT" =~ ^[1-9][0-9]{0,3}$ ]] && [ "$COUNT" -le 4096 ] || fail "ECU_FRAMES must be in 1..4096"
  banner "10. Two ECUs, one bus: every frame authenticated on each ECU's own virtio-crypto device"
  on $A "slay -f vcsecoc >/dev/null 2>&1; echo 'ECU A (sender):'; grep -e pci -e status /dev/vcrypto; ifconfig vtnet1 | grep 'inet 10.77'"
  on $B "slay -f vcsecoc >/dev/null 2>&1; echo 'ECU B (receiver):'; grep -e pci -e status /dev/vcrypto; ifconfig vtnet1 | grep 'inet 10.77'; ./vcsecoc selftest 1000" || fail "receiver selftest failed"
  supervise $A
  supervise $B
  on $B "rm -f verdicts.bin; ./vcsecoc recv ecu.key 5600 4 10 verdicts.bin" &
  rx=$!
  sleep 3
  kill -0 $rx 2>/dev/null || fail "the receiver on ECU B did not start"
  on $A "rm -f bus.tap tx.log; ./vcsecoc send ecu.key $BUS_B 5600 $COUNT $MS bus.tap > tx.log 2>&1" &
  tx=$!
  wait_sent 3 || fail "the sender on ECU A did not start"
  on $A "sed -n 2,4p tx.log"
  wait_sent 30 || fail "sender stopped"
  note "attacker on the bus: reads every frame, runs as uid 200 and cannot read the key"
  # Verify the permission boundary without printing key bytes on a bad setup.
  on "$A" "on -u 200:200 ksh -c '[ -f ecu.key ] && [ ! -r ecu.key ]'" ||
    fail "could not confirm that uid 200 cannot read ecu.key"
  echo "Permission denied: ecu.key is not readable by uid 200"
  attack forge    "attack: forged frame, 250 km/h, guessed MAC"
  attack wrongkey "attack: 250 km/h with a correct CMAC under the attacker's own key"
  wait_sent 60 || fail "sender stopped"
  note "ECU B: slay -s SEGV devc-vcrypto   (the receiver's driver crashes)"
  on $B "slay -s SEGV devc-vcrypto; sleep 1.5; grep -a exited sup.log | tail -1"
  wait_sent 80 || fail "sender stopped"
  attack bitflip  "attack: a recorded frame with one payload bit flipped"
  attack replay   "attack: the first recorded frame sent again (replay)"
  wait_sent 100 || fail "sender stopped"
  note "ECU A: slay -s KILL devc-vcrypto   (the sender's driver is killed)"
  on $A "slay -s KILL devc-vcrypto; sleep 1.5; grep -a exited sup.log | tail -1"
  wait_sent 120 || fail "sender stopped"
  note "ECU B: driver stopped and kept down for 5 s: frames cannot be verified"
  on $B "pidin -f aA | grep vcrypto-supervise | grep -v grep | while read q x; do kill -9 \$q; done; slay -s KILL devc-vcrypto"
  attack forge    "attack: forged frame while ECU B's driver is down"
  sleep 4
  note "ECU B: driver started again"
  on $B "./vcrypto-supervise.sh -v -U 100:100 -G 101 >> sup.log 2>&1 & sleep 1"
  left=$(( COUNT - $(sent) ))
  [ $left -ge 20 ] || fail "only $left frames were left after the last fault: the run proves too little"
  wait "$tx" || fail "sender failed"
  wait "$rx" || fail "receiver failed"
  on $A "tail -1 tx.log"
  # score: the receiver's verdicts against the sender's own record of what it sent
  ( . scripts/env.sh
    trap 'rm -f build/sent.tap' EXIT
    QNX_SSH_PORT=$A qscp "root@$QNX_SSH_HOST:$TARGET_DIR/bus.tap" build/sent.tap &&
    QNX_SSH_PORT=$B qscp build/sent.tap "root@$QNX_SSH_HOST:$TARGET_DIR/sent.tap" ) 2>&1 | grep -v -i cygwin
  [ "${PIPESTATUS[0]}" -eq 0 ] || fail "sender record transfer failed"
  out=$(on $B "./vcsecoc score sent.tap verdicts.bin")
  rc=$?
  printf '%s\n' "$out"
  printf '%s\n' "$out" | awk -v expected="$COUNT" -f scripts/check-ecu-score.awk || rc=1
  status $A "ECU A" || rc=1
  status $B "ECU B" || rc=1
  [ "$rc" -eq 0 ] || fail "incomplete or inconsistent ECU scenario"
  return $rc
}

case "$1" in
  setup) setup ;;
  run|"") run ;;
  *) echo "usage: $0 setup|run"; exit 2 ;;
esac
