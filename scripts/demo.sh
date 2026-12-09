#!/bin/bash
# The 3-minute demo, scripted. Run after scripts/dev.sh deploy.
#   scripts/demo.sh            all scenes
#   scripts/demo.sh 3          one scene
cd "$(dirname "$0")/.."
r() { bash scripts/dev.sh run "$1"; }
banner() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }
scene1() { banner "1. QNX 8.0 finds the virtio-crypto PCI device, driver attaches"
  r "slay -f devc-vcrypto >/dev/null 2>&1; uname -a; pci-tool -v 2>/dev/null | grep -i -B1 -A2 1054 | head -8; ./vcrypto-supervise.sh > sup.log 2>&1 & sleep 1.5; pidin -p devc-vcrypto -f an; cat /dev/vcrypto"; }
scene2() { banner "2. Correctness: NIST SP 800-38A vectors + device == OpenSSL"
  r "./vctest kat; ./vctest cross 25 | tail -4"; }
scene3() { banner "3. Unmodified qcrypto apps, routed by /etc/qcrypto.conf tags"
  r "cat qcrypto.conf; ./vcdemo check"; }
scene4() { banner "4. Driver crashes twice under load - the app never notices"
  r "(./vcdemo loop 60 > loop.log 2>&1 &); sleep 1.5; echo '>>> slay -s SEGV devc-vcrypto'; slay -s SEGV devc-vcrypto; sleep 1.5; echo '>>> slay -s KILL devc-vcrypto'; slay -s KILL devc-vcrypto; sleep 4; cat loop.log; echo; cat sup.log; pidin -p devc-vcrypto -f an"; }
scene5() { banner "5. Throughput: device vs software (QEMU TCG, read README)"
  r "./vctest bench; ./vcdemo bench; cat /dev/vcrypto | tail -7"; }
if [ -n "$1" ]; then "scene$1"; else scene1; scene2; scene3; scene4; scene5; fi
