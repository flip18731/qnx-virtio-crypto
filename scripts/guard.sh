#!/bin/bash
# vcguard on the x86_64 QEMU target (after scripts/dev.sh deploy). See docs/AI.md.
#   scripts/guard.sh data      record normal (train) and held-out normal + abusive (test) windows
#   scripts/guard.sh train     train the autoencoder on the target from train.csv -> vcguard.model
#   scripts/guard.sh eval      score test.csv: vcguard, two statistical baselines and a hand-written rule
#   scripts/guard.sh seeds     train + eval with 5 seeds (different init and calibration split)
#   scripts/guard.sh ablate    train + eval without the error features, and without the QNX priority features
#   scripts/guard.sh ship      seal the model with vcota (build server), install it through the device, selftest
#   scripts/guard.sh live      vcguard run: abusive clients contained while vcdemo keeps working
#   scripts/guard.sh fetch     copy recordings, model and logs to evidence/vcguard/
# The guard records at priority 50: a client at a higher priority than the guard
# could otherwise keep it from ever running (its work per window is bounded).
cd "$(dirname "$0")/.."
r() { bash scripts/dev.sh run "$1"; }
# the driver must be running (and nothing else using it) while recording
start='[ -e /dev/vcrypto ] || { ./vcrypto-supervise.sh -v -U 100:100 > sup.log 2>&1 & sleep 2; }'
case "$1" in
data)
  # normal use: the project's qcrypto apps, alone and concurrently, short and long runs
  r "$start; rm -f train.csv test.csv vcguard.state
     on -p 50 ./vcguard record train.csv > /dev/null & G=\$!; sleep 1.5
     for i in 1 2 3 4; do ./vcdemo loop 300 > /dev/null; ./vcdemo check > /dev/null; ./vcdemo check > /dev/null; ./vctest kat > /dev/null; ./vctest cross 60 > /dev/null; done
     for i in 1 2 3 4 5 6 7 8 9 10; do ./vcdemo loop 8 > /dev/null; ./vctest cross 3 > /dev/null; sleep 0.3; done
     dd if=/dev/urandom of=u.img bs=1048576 count=10 2>/dev/null; ./vcota keygen k > /dev/null; ./vcota seal k u.img u.s > /dev/null
     for i in 1 2 3; do ./vcota install k u.s out.img > /dev/null; done
     ./vcdemo loop 400 > /dev/null & ./vctest cross 120 > /dev/null; ./vcota install k u.s out.img > /dev/null; wait \$!
     ./vcdemo loop 200 > /dev/null & A=\$!; ./vcdemo loop 200 > /dev/null & B=\$!; ./vctest cross 80 > /dev/null; wait \$A \$B
     VCOTA_FLASH_MS=300 ./vcota install k u.s out.img > /dev/null
     # legitimate high-priority clients and status readers are normal too
     for i in 1 2 3; do on -p 40 ./vcdemo check > /dev/null; on -p 30 ./vcdemo loop 100 > /dev/null; cat /dev/vcrypto > /dev/null; done
     on -p 25 ./vctest cross 40 > /dev/null; cat /dev/vcrypto > /dev/null
     sleep 1.5; kill \$G; sleep 0.2; wc -l train.csv
     on -p 50 ./vcguard record test.csv > /dev/null & G=\$!; sleep 1.5
     ./vcdemo loop 250 > /dev/null; ./vctest cross 50 > /dev/null; ./vcdemo check > /dev/null; ./vctest kat > /dev/null
     ./vcota install k u.s out.img > /dev/null; ./vcdemo loop 150 > /dev/null & ./vcota install k u.s out.img > /dev/null; wait \$!
     on -p 40 ./vcdemo check > /dev/null; cat /dev/vcrypto > /dev/null; on -p 30 ./vcdemo loop 120 > /dev/null
     for m in churn squat scan fds hoard prio; do cp vcabuse ab-\$m; ./ab-\$m \$m 6 > /dev/null; rm ab-\$m; done
     ./vcfuzz 4000 7 2 > /dev/null; ./vcadv malformed > /dev/null; ./vcadv session > /dev/null; ./vcadv io > /dev/null
     sleep 1.5; kill \$G; wc -l test.csv; rm -f u.img u.s out.img k" ;;
train)
  r "./vcguard train train.csv vcguard.model 1 ${2:-1} && ./vcguard info vcguard.model" ;;
eval)
  r "./vcguard eval vcguard.model test.csv" ;;
seeds)
  r "for s in 1 2 3 4 5; do echo \"=== seed \$s\"; ./vcguard train train.csv m\$s.model 1 \$s | tail -1; ./vcguard eval m\$s.model test.csv | head -16; rm -f m\$s.model; done" ;;
ablate)
  r "echo '=== without the error features (rejected, quota-hits, failed, error-ratio)'
     VCGUARD_MASK=6,7,8,9 ./vcguard train train.csv mask.model 1 > /dev/null && ./vcguard eval mask.model test.csv | head -16
     echo '=== without the QNX features (priority, high-priority-share, threads)'
     VCGUARD_MASK=13,14,15 ./vcguard train train.csv mask.model 1 > /dev/null && ./vcguard eval mask.model test.csv | head -16; rm -f mask.model" ;;
ship)
  # build server: seal the trained model like any update; ECU: authenticate, decrypt
  # on the virtio-crypto device, and only then hand it to the guard (which checks it again)
  r "$start; ./vcota keygen guard.keys > /dev/null && ./vcota seal guard.keys vcguard.model guard.sealed
     ./vcota install guard.keys guard.sealed guard.model && ./vcguard selftest guard.model && ./vcguard info guard.model
     echo '>>> flip one byte of the sealed model'; cp guard.sealed bad.sealed; printf X | dd of=bad.sealed bs=1 seek=900 conv=notrunc 2>/dev/null
     ./vcota install guard.keys bad.sealed bad.model; ls bad.model* 2>&1; rm -f bad.sealed" ;;
live)
  # the guard contains abusive clients while a normal client keeps working
  r "$start; rm -f vcguard.state; on -p 50 ./vcguard run guard.model -k 2 > guard.log 2>&1 & G=\$!; sleep 2
     ./vcdemo loop 300 > demo.log 2>&1 & D=\$!
     cp vcabuse ab-churn; ./ab-churn churn 6; rm ab-churn
     cp vcabuse ab-hoard; ./ab-hoard hoard 6; rm ab-hoard
     wait \$D; grep -E 'clients|monitor|sessions' /dev/vcrypto; kill \$G; sleep 0.3
     echo '--- vcguard'; cat guard.log; echo '--- vcdemo (normal client)'; tail -2 demo.log" ;;
fetch)
  . scripts/env.sh; mkdir -p evidence/vcguard
  qscp "root@$QNX_SSH_HOST:$TARGET_DIR/train.csv" "root@$QNX_SSH_HOST:$TARGET_DIR/test.csv" \
       "root@$QNX_SSH_HOST:$TARGET_DIR/vcguard.model" evidence/vcguard/ ;;
*) echo "usage: $0 data|train|eval|seeds|ablate|ship|live|fetch"; exit 2 ;;
esac
