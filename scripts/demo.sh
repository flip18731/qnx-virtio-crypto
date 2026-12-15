#!/bin/bash
# The 3-minute demo, scripted. Run after scripts/dev.sh deploy.
#   scripts/demo.sh            all scenes
#   scripts/demo.sh 3          one scene (1-9, 11)
# Scene 9 needs a trained, sealed model on the target: scripts/guard.sh data, train, ship.
# Scene 10 is the two-ECU demo, which needs two guests: scripts/demo-ecu.sh.
# Scene 11 copies QNX's devcrypto service and OpenSSL engine from your SDP to the target.
# The same system live in one terminal, with the driver's dashboard: scripts/live.sh
cd "$(dirname "$0")/.."
r() { bash scripts/dev.sh run "$1"; }
banner() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }
scene1() { banner "1. QNX 8.0 finds the virtio-crypto PCI device, driver attaches (least privilege)"
  r "pidin -f aA | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 \$p; done; slay -f devc-vcrypto >/dev/null 2>&1; slay -f devc-vcrypto >/dev/null 2>&1; sleep 0.5
     uname -a; pci-tool -v 2>/dev/null | grep -i -B1 -A2 1054 | head -8
     ./vcrypto-supervise.sh -v -U 100:100 -G 101 > sup.log 2>&1 & sleep 2
     ls -l /dev/vcrypto; pidin -p devc-vcrypto -f anU; cat /dev/vcrypto"; }
scene2() { banner "2. Correctness: NIST SP 800-38A vectors + device == OpenSSL"
  r "./vctest kat; ./vctest cross 25"; }
scene3() { banner "3. qcrypto apps, routed to the device or to software by qcrypto.conf tags"
  r "cat qcrypto.conf; ./vcdemo check"; }
scene4() { banner "4. Driver crashes twice under load - the app never notices"
  r "(sleep 2; echo '>>> slay -s SEGV devc-vcrypto'; slay -s SEGV devc-vcrypto; sleep 2; echo '>>> slay -s KILL devc-vcrypto'; slay -s KILL devc-vcrypto) &
     ./vcdemo loop 200; sleep 0.5; echo; grep -e exited -e reclaimed sup.log; pidin -p devc-vcrypto -f an"; }
scene5() { banner "5. Real time: interrupt-driven completions, priority inheritance through message passing"
  r "./vctest cross 5 >/dev/null; cat /dev/vcrypto; ./vcadv prio"; }
scene6() { banner "6. Hostile clients: malformed requests, session abuse, combine messages, concurrency, fuzzing"
  r "./vcadv malformed | tail -1; ./vcadv session | grep -e S7 -e summary; ./vcadv io | tail -1; ./vccombo 16 65536 | tail -1; ./vccombo 4000 65536 | tail -1; ./vcadv conc 6 150 | tail -3; ./vcadv kill 10 | tail -1; ./vcfuzz 25000 | grep -a -e killed -e PASS -e FAIL -e summary; cat /dev/vcrypto | grep -e sessions -e errors; pidin -p devc-vcrypto -f an"; }
scene7() { banner "7. Use case: OTA update - authenticate, decrypt on the device, survive two driver crashes, reject tampering"
  r "[ -f supervise.pid ] || { ./vcrypto-supervise.sh -v -U 100:100 -G 101 > sup.log 2>&1 & sleep 2; }; : > sup.log
     dd if=/dev/urandom of=update.img bs=1048576 count=12 2>/dev/null
     ./vcota keygen ota.keys >/dev/null; ./vcota seal ota.keys update.img update.sealed
     VCOTA_FLASH_MS=1500 ./vcota install ota.keys update.sealed installed.img | while read l; do echo \"\$l\"; case \"\$l\" in '4 MiB'*) echo '>>> slay -s SEGV devc-vcrypto'; slay -s SEGV devc-vcrypto;; '8 MiB'*) echo '>>> slay -s KILL devc-vcrypto'; slay -s KILL devc-vcrypto;; esac; done
     grep -a -e exited -e reclaimed sup.log | tail -4; ./vcota sha256 update.img; ./vcota sha256 installed.img; rm -f installed.img; sync
     echo '>>> flip one byte of the sealed image'; printf X | dd of=update.sealed bs=1 seek=5000000 conv=notrunc 2>/dev/null
     ./vcota install ota.keys update.sealed tampered.img; ls tampered.img* 2>&1
     echo '>>> valid image, but one byte is changed after the HMAC check, while it is being decrypted'
     ./vcota seal ota.keys update.img update.sealed >/dev/null
     VCOTA_FLASH_MS=300 ./vcota install ota.keys update.sealed swapped.img | while read l; do echo \"\$l\"; case \"\$l\" in '4 MiB'*) printf X | dd of=update.sealed bs=1 seek=10000000 conv=notrunc 2>/dev/null; echo '>>> byte at 10 MB changed';; esac; done; ls swapped.img* 2>&1
     rm -f update.img update.sealed installed.img ota.keys; sync"; }
scene8() { banner "8. Production start-up: QNX SLM launches, monitors and restarts the driver"
  # slm, slmctl and libexpat come from your QNX SDP (they are not in the stock image or this repo)
  ( . scripts/env.sh; S=$QNX_SDP/target/qnx/x86_64
    sed "s|/usr/sbin/devc-vcrypto|$TARGET_DIR/devc-vcrypto|" config/slm-vcrypto.xml > build/slm-vcrypto.xml
    qssh "mkdir -p $TARGET_DIR/slm"
    qscp "$S/usr/sbin/slm" "$S/bin/slmctl" "$S/usr/lib/libexpat.so.2" build/slm-vcrypto.xml "root@$QNX_SSH_HOST:$TARGET_DIR/slm/" ) >/dev/null 2>&1 || echo "copying slm from the SDP failed"
  r "pidin -f aA | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 \$p; done; slay -f devc-vcrypto >/dev/null 2>&1; rm -f supervise.pid; slay -f devc-vcrypto >/dev/null 2>&1; sleep 1
     chmod +x slm/slm slm/slmctl; export LD_LIBRARY_PATH=\$PWD/slm:\$LD_LIBRARY_PATH
     sed -n '/name=.devc-vcrypto./,/\/SLM:component/p' slm/slm-vcrypto.xml
     slm/slm -V slm/slm-vcrypto.xml > slm.out 2>&1 & sleep 2
     ls -l /dev/vcrypto; pidin -p devc-vcrypto -f anU
     (sleep 2; echo '>>> slay -s SEGV devc-vcrypto'; slay -s SEGV devc-vcrypto; sleep 2; echo '>>> slay -s KILL devc-vcrypto'; slay -s KILL devc-vcrypto) &
     ./vcdemo loop 150; sleep 0.5; cat slm.out
     echo '>>> slmctl stop devc-vcrypto  (orderly: sessions destroyed, device reset)'; slm/slmctl 'stop devc-vcrypto'; sleep 1; ls /dev/vcrypto 2>&1
     slay -f slm >/dev/null 2>&1; sleep 0.5; ./vcrypto-supervise.sh -v -U 100:100 -G 101 > sup.log 2>&1 & sleep 2"; }
scene9() { banner "9. A learned guard: abuse within the limits is contained, a normal client keeps working"
  r "./vcguard selftest guard.model | head -2"
  echo '--- without containment (report only): a new client while 4 hoarders hold the device'
  bash scripts/guard.sh control 2>&1 | grep -a -E '^>>>|KAT'
  echo '--- with containment'
  bash scripts/guard.sh live 2>&1 | grep -a -v -i cygwin | grep -a -v FAST_CWD | grep -a -E '^>>>|KAT|vcabuse|quota for|contained|why: normal|^clients|^---|round trips|vcguard +101'; }
scene11() { banner "11. The third door: QNX /dev/crypto (cryptodev) and stock OpenSSL on the same device"
  bash scripts/dev.sh devcrypto
  r "[ -e /dev/crypto ] && { echo 'a devcrypto service is already running: stop it first'; exit 1; }
     [ -f supervise.pid ] || { ./vcrypto-supervise.sh -v -U 100:100 -G 101 > sup.log 2>&1 & sleep 2; }
     ./devcrypto -o verbose \$PWD/devcrypto-vcrypto.so; sleep 1.5
     ./vcdevcr all
     echo '>>> a driver crash in the middle of a /dev/crypto client: the plugin reconnects and repeats'
     (sleep 2; slay -s KILL devc-vcrypto) & ./vcdevcr loop 150 20 | tail -2
     echo '>>> stock OpenSSL 3 with QNX devcrypto engine: 3 MiB through the device, compared with software'
     export OPENSSL_ENGINES=\$PWD/engines; K=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f; V=000102030405060708090a0b0c0d0e0f
     dd if=/dev/urandom of=fw.bin bs=65536 count=48 2>/dev/null; n0=\$(grep '^requests' /dev/vcrypto | tr -dc 0-9)
     LD_PRELOAD=\$PWD/libdevcr-ioctl.so.1 openssl enc -engine devcrypto -aes-256-cbc -K \$K -iv \$V -in fw.bin -out fw.dev
     n1=\$(grep '^requests' /dev/vcrypto | tr -dc 0-9); openssl enc -aes-256-cbc -K \$K -iv \$V -in fw.bin -out fw.sw
     cmp fw.dev fw.sw && echo \"device requests: \$((n1 - n0)); output identical to OpenSSL in software\"
     pidin -p devcrypto -f aNU; rm -f fw.bin fw.dev fw.sw
     pidin -f aA | grep devcrypto-vcrypto.so | grep -v grep | while read p x; do kill \$p; done"; }
scene10() { echo "scene 10 is the two-ECU demo, with two guests: scripts/demo-ecu.sh setup, then run"; }
if [ -n "$1" ]; then "scene$1"; else scene1; scene2; scene3; scene4; scene5; scene6; scene7; scene8; scene9; scene11; fi
