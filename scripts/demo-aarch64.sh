#!/bin/bash
# The demo scenes of scripts/demo.sh on the AArch64 QEMU "virt" image, driven over its
# serial console (the image has no disk and therefore no sshd; see docs/AARCH64.md).
#   scripts/demo-aarch64.sh            all scenes (1-7)
#   scripts/demo-aarch64.sh 4          one scene
# VCRYPTO_SERIAL=host:port selects the console (default 127.0.0.1:4555).
# Scene 8 (SLM) needs slm from the SDP's /system and is x86_64 only for now.
IFS=: read -r host port <<< "${VCRYPTO_SERIAL:-127.0.0.1:4555}"
exec 3<>"/dev/tcp/$host/$port" || { echo "cannot connect to the serial console at $host:$port"; exit 1; }
n=0
# run one command line on the target and print its output (without the echoed command)
t() {
    n=$((n + 1))
    printf '%s; echo END_OF_"STEP_%d"\r\n' "$1" "$n" >&3
    local line
    while IFS= read -r -t 900 line <&3; do
        line=${line//$'\r'/}
        case $line in
            "END_OF_STEP_$n") return 0 ;;
            *'END_OF_"'*) ;;                       # the console echoing our command
            *) printf '%s\n' "$line" ;;
        esac
    done
    echo "!! no answer from the target"; return 1
}
banner() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }
printf '\r\n' >&3; while IFS= read -r -t 1 _ <&3; do :; done      # drain the boot log
t "cd /tmp/vc; export LD_LIBRARY_PATH=/tmp/vc:\$LD_LIBRARY_PATH QCRYPTO_CONF=/tmp/vc/qcrypto.conf; true"
scene1() { banner "1. QNX 8.0 on AArch64: the virtio-crypto device on virtio-mmio, driver attaches (least privilege)"
  t "[ -f supervise.pid ] && kill \$(cat supervise.pid) 2>/dev/null; slay -f devc-vcrypto >/dev/null 2>&1; sleep 0.5; true"
  t "uname -a"
  t "./vcrypto-supervise.sh -v -U 100:100 -G 101 -M qemu-virt > sup.log 2>&1 & sleep 3; true"
  t "ls -l /dev/vcrypto; pidin -p devc-vcrypto -f anU; cat /dev/vcrypto"; }
scene2() { banner "2. Correctness: NIST SP 800-38A vectors + device == OpenSSL"
  t "./vctest kat; ./vctest cross 25"; }
scene3() { banner "3. qcrypto apps, routed to the device or to software by qcrypto.conf tags"
  t "cat qcrypto.conf; ./vcdemo check"; }
scene4() { banner "4. Driver crashes twice under load - the app never notices"
  t "(sleep 2; echo '>>> slay -s SEGV devc-vcrypto'; slay -s SEGV devc-vcrypto; sleep 2; echo '>>> slay -s KILL devc-vcrypto'; slay -s KILL devc-vcrypto) & ./vcdemo loop 200; sleep 0.5; echo; grep -e exited -e reclaimed sup.log; pidin -p devc-vcrypto -f an"; }
scene5() { banner "5. Real time: interrupt-driven completions, priority inheritance through message passing"
  t "./vctest cross 5 >/dev/null; cat /dev/vcrypto; ./vcadv prio"; }
scene6() { banner "6. Hostile clients: malformed requests, session abuse, combine messages, concurrency, fuzzing"
  t "./vcadv malformed | tail -1; ./vcadv session | grep -e S7 -e summary; ./vcadv io | tail -1; ./vccombo 16 65536 | tail -1; ./vccombo 4000 65536 | tail -1; ./vcadv conc 6 150 | tail -3; ./vcadv kill 10 | tail -1"
  t "./vcfuzz 25000 | grep -a -e killed -e PASS -e FAIL -e summary; cat /dev/vcrypto | grep -e sessions -e errors; pidin -p devc-vcrypto -f an"; }
scene7() { banner "7. Use case: OTA update - authenticate, decrypt on the device, survive two driver crashes, reject tampering"
  t ": > sup.log; dd if=/dev/urandom of=update.img bs=1048576 count=12 2>/dev/null; ./vcota keygen ota.keys >/dev/null; ./vcota seal ota.keys update.img update.sealed"
  t "VCOTA_FLASH_MS=1500 ./vcota install ota.keys update.sealed installed.img | while read l; do echo \"\$l\"; case \"\$l\" in '4 MiB'*) echo '>>> slay -s SEGV devc-vcrypto'; slay -s SEGV devc-vcrypto;; '8 MiB'*) echo '>>> slay -s KILL devc-vcrypto'; slay -s KILL devc-vcrypto;; esac; done"
  t "grep -a -e exited -e reclaimed sup.log | tail -4; ./vcota sha256 update.img; ./vcota sha256 installed.img"
  t "echo '>>> flip one byte of the sealed image'; printf X | dd of=update.sealed bs=1 seek=5000000 conv=notrunc 2>/dev/null; ./vcota install ota.keys update.sealed tampered.img; ls tampered.img* 2>&1"
  t "rm -f update.img update.sealed installed.img ota.keys"; }
if [ -n "$1" ]; then
  # every scene after 1 needs the driver: start it if it is not running yet
  [ "$1" != 1 ] && t "[ -e /dev/vcrypto ] || { ./vcrypto-supervise.sh -v -U 100:100 -G 101 -M qemu-virt > sup.log 2>&1 & sleep 3; }; true"
  "scene$1"
else
  scene1; scene2; scene3; scene4; scene5; scene6; scene7
fi
