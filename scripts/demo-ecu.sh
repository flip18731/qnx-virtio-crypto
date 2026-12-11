#!/bin/bash
# Scene 10: two ECUs on one bus, SecOC-style messages authenticated with
# AES-CMAC on each ECU's own virtio-crypto device (tools/vcsecoc.c).
# Run after scripts/start-ecu-pair.ps1 (two QEMU guests):
#   scripts/demo-ecu.sh setup    build once, then deploy to both ECUs, bus addresses,
#                                driver + supervisor, the same demo key on both
#   scripts/demo-ecu.sh run      the scene: sender on ECU A, receiver on ECU B,
#                                an attacker without the key on the bus, and the
#                                driver is killed on both ECUs while frames flow
# Demo, not AUTOSAR SecOC: UDP between two QEMU guests plays the bus, the key is
# a file in each guest (no HSM). See the comment at the top of tools/vcsecoc.c.
cd "$(dirname "$0")/.."
A=${ECU_A_PORT:-2222}
B=${ECU_B_PORT:-2224}
BUS_B=10.77.0.2
on() { QNX_SSH_PORT=$1 bash scripts/dev.sh run "$2"; }
banner() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }
note() { printf '\033[1;33m>>> %s\033[0m\n' "$*"; }

setup() {
  bash scripts/dev.sh build >/dev/null || exit 1
  for p in $A $B; do
    QNX_SSH_PORT=$p bash scripts/dev.sh deploy >/dev/null || exit 1
    if [ "$p" = "$A" ]; then ip=10.77.0.1; else ip=$BUS_B; fi
    on $p "ifconfig vtnet1 | grep -q 'inet $ip ' || ifconfig vtnet1 alias $ip/24
      pidin -f aA | grep vcrypto-supervise | grep -v grep | while read q x; do kill -9 \$q; done; slay -f devc-vcrypto >/dev/null 2>&1; sleep 0.5
      ./vcrypto-supervise.sh -v -U 100:100 -G 101 > sup.log 2>&1 & sleep 2; ls /dev/vcrypto"
  done
  # key provisioning for the demo: one AES-128 key, generated on ECU A, copied to ECU B
  ( . scripts/env.sh
    QNX_SSH_PORT=$A qssh "cd $TARGET_DIR && ./vcsecoc keygen ecu.key >/dev/null && cat ecu.key" > build/ecu.key
    QNX_SSH_PORT=$B qscp build/ecu.key "root@$QNX_SSH_HOST:$TARGET_DIR/ecu.key"
    rm -f build/ecu.key ) 2>&1 | grep -v -i cygwin
  on $A "ping -c 2 $BUS_B | tail -2"
}

run() {
  banner "10. Two ECUs, one bus: every frame authenticated on each ECU's own virtio-crypto device"
  on $A "echo 'ECU A (sender):'; grep -e pci -e status /dev/vcrypto; ifconfig vtnet1 | grep 'inet '"
  on $B "echo 'ECU B (receiver):'; grep -e pci -e status /dev/vcrypto; ifconfig vtnet1 | grep 'inet '; ./vcsecoc selftest 1000; : > sup.log"
  on $A ": > sup.log"
  on $B "./vcsecoc recv ecu.key 5600 4" &
  rx=$!
  sleep 2
  on $A "rm -f bus.tap; ./vcsecoc send ecu.key $BUS_B 5600 120 150 bus.tap > tx.log 2>&1" &
  tx=$!
  sleep 6
  note "attacker on the bus (reads the bus, has no key)"
  on $A "./vcsecoc attack $BUS_B 5600 bus.tap 400 forge wrongkey"
  note "ECU B: slay -s SEGV devc-vcrypto   (receiver's driver crashes)"
  on $B "slay -s SEGV devc-vcrypto"
  sleep 3
  on $A "./vcsecoc attack $BUS_B 5600 bus.tap 400 bitflip replay"
  note "ECU A: slay -s KILL devc-vcrypto   (sender's driver killed)"
  on $A "slay -s KILL devc-vcrypto"
  sleep 2
  note "ECU B: slay -s KILL devc-vcrypto"
  on $B "slay -s KILL devc-vcrypto"
  wait $tx
  wait $rx
  rc=$?
  on $A "echo 'ECU A:'; tail -1 tx.log; grep -a -e exited sup.log"
  on $B "echo 'ECU B:'; grep -a -e exited sup.log; pidin -p devc-vcrypto -f an"
  return $rc
}

case "$1" in
  setup) setup ;;
  run|"") run ;;
  *) echo "usage: $0 setup|run"; exit 2 ;;
esac
