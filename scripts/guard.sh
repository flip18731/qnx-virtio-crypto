#!/bin/bash
# vcguard on the x86_64 QEMU target (after scripts/dev.sh deploy). See docs/AI.md.
#   scripts/guard.sh data      record normal (train) and held-out normal + abusive (test) windows
#   scripts/guard.sh train     train the autoencoder on the target from train.csv -> vcguard.model
#   scripts/guard.sh eval      score test.csv: vcguard, two statistical baselines and a hand-written rule
#   scripts/guard.sh seeds     train + eval with 5 seeds (different init and calibration split)
#   scripts/guard.sh ablate    train + eval without the error features, and without the QNX priority features
#   scripts/guard.sh unseen    leave one normal application out of training, check it is not contained
#   scripts/guard.sh ship      seal the model with vcota (build server), install it through the device, selftest
#   scripts/guard.sh novel     attacks written after the model was frozen
#   scripts/guard.sh control   live without containment (report only), for comparison
#   scripts/guard.sh level2    level 2: a misbehaving priority-30 client's threads are lowered
#   scripts/guard.sh rollback  an older model version is refused
#   scripts/guard.sh live      vcguard run: abusive clients contained while vcdemo keeps working
#   scripts/guard.sh failsafe  driver -F 2: guard killed -> fail-safe quota, guard back -> lifted
#   scripts/guard.sh novel2    written later, against the guard as built: process rotation, mimicry, and an idle legitimate client
#   scripts/guard.sh rotate    live: a client that forks a new process per burst, next to an idle legitimate one
#   scripts/guard.sh overflow  all client slots taken: further processes share one small quota
#   scripts/guard.sh restart   live: the driver is killed while a client is contained; its limits come back
#   scripts/guard.sh frontier  the largest attack intensity that is never flagged (normal windows of test.csv as cover)
#   scripts/guard.sh profile   learned quotas alone (containment off): 4 hoarders, a new client, vcdemo
#   scripts/guard.sh soak      false-positive soak: containment on, only normal clients, in mixes not recorded for training
# Every live run starts a fresh driver instance, so its status page shows only that run.
#   scripts/guard.sh fetch     copy recordings, model and logs to evidence/vcguard/
# The guard records at priority 50: a client at a higher priority than the guard
# could otherwise keep it from ever running (its work per window is bounded).
cd "$(dirname "$0")/.."
r() { bash scripts/dev.sh run "$1"; }
# split seed of the shipped model: the first of seeds 1-5 whose model passes its own
# canary and input checks on the final recording (seed 1 was refused, see docs/AI.md)
SEED=${VCGUARD_SEED:-2}
# the driver must be running (and nothing else using it) while recording
# the driver runs as uid 100; uid 101 (group 100) may read telemetry and set limits (-G):
# the guard runs as that uid, not as root
start='[ -e /dev/vcrypto ] || { ./vcrypto-supervise.sh -v -U 100:100 -G 101 > sup.log 2>&1 & sleep 2; }'
G='-U 101:100'
# a fresh driver instance (the supervisor of an earlier run is stopped first)
fresh='pidin -f aA | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 $p; done; slay -f devc-vcrypto >/dev/null 2>&1; sleep 1.5
     ./vcrypto-supervise.sh -v -U 100:100 -G 101 > sup.log 2>&1 & sleep 2'
case "$1" in
data)
  # normal use: the project's qcrypto apps, alone and concurrently, short and long runs
  r "$start; rm -f train.csv test.csv
     on -p 50 ./vcguard record train.csv > /dev/null & G=\$!; sleep 1.5
     for i in 1 2 3 4 5 6 7 8; do ./vcdemo loop 900 > /dev/null; ./vcdemo check > /dev/null; ./vcdemo check > /dev/null; ./vctest kat > /dev/null; ./vctest cross 180 > /dev/null; done
     for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do ./vcdemo loop 8 > /dev/null; ./vctest cross 3 > /dev/null; sleep 0.3; done
     dd if=/dev/urandom of=u.img bs=1048576 count=10 2>/dev/null; ./vcota keygen k > /dev/null; ./vcota seal k u.img u.s > /dev/null
     for i in 1 2 3; do ./vcota install k u.s out.img > /dev/null; done
     ./vcdemo loop 1200 > /dev/null & ./vctest cross 360 > /dev/null; ./vcota install k u.s out.img > /dev/null; wait \$!
     ./vcdemo loop 600 > /dev/null & A=\$!; ./vcdemo loop 600 > /dev/null & B=\$!; ./vctest cross 240 > /dev/null; wait \$A \$B
     VCOTA_FLASH_MS=300 ./vcota install k u.s out.img > /dev/null
     # legitimate high-priority clients and status readers are normal too
     for i in 1 2 3; do on -p 40 ./vcdemo check > /dev/null; on -p 30 ./vcdemo loop 300 > /dev/null; cat /dev/vcrypto > /dev/null; done
     on -p 25 ./vctest cross 120 > /dev/null; cat /dev/vcrypto > /dev/null
     # any program that reads the status page (grep, head, a monitoring script) is normal
     for i in 1 2 3; do grep -E 'clients|sessions' /dev/vcrypto > /dev/null; head -3 /dev/vcrypto > /dev/null; ./vcdemo loop 60 > /dev/null; done
     # slow clients: one round trip per second, alone and next to busy ones
     VCDEMO_PACE_MS=1000 ./vcdemo loop 15 > /dev/null & A=\$!; VCDEMO_PACE_MS=700 ./vcdemo loop 15 > /dev/null; ./vcdemo loop 450 > /dev/null; wait \$A
     sleep 1.5; kill \$G; sleep 0.2; wc -l train.csv
     on -p 50 ./vcguard record test.csv > /dev/null & G=\$!; sleep 1.5
     ./vcdemo loop 750 > /dev/null; ./vctest cross 150 > /dev/null; ./vcdemo check > /dev/null; ./vctest kat > /dev/null
     ./vcota install k u.s out.img > /dev/null; ./vcdemo loop 450 > /dev/null & ./vcota install k u.s out.img > /dev/null; wait \$!
     on -p 40 ./vcdemo check > /dev/null; cat /dev/vcrypto > /dev/null; on -p 30 ./vcdemo loop 360 > /dev/null
     grep -c . /dev/vcrypto > /dev/null; tail -2 /dev/vcrypto > /dev/null
     for m in churn squat scan fds hoard prio; do cp vcabuse ab-\$m; ./ab-\$m \$m 6 > /dev/null; rm ab-\$m; done
     ./vcfuzz 4000 7 2 > /dev/null; ./vcadv malformed > /dev/null; ./vcadv session > /dev/null; ./vcadv io > /dev/null
     sleep 1.5; kill \$G; wc -l test.csv; rm -f u.img u.s out.img k" ;;
train)
  r "./vcguard train train.csv vcguard.model 1 ${2:-$SEED} && ./vcguard info vcguard.model" ;;
eval)
  r "cksum vcguard.model; ./vcguard eval vcguard.model test.csv" ;;
seeds2)
  # the attacks of novel2 under 5 seeds
  r "for s in 1 2 3 4 5; do echo \"=== seed \$s\"; ./vcguard train train.csv m\$s.model 1 \$s | tail -1; ./vcguard eval m\$s.model novel2.csv | sed -n '3,9p'; rm -f m\$s.model; done" ;;
seeds)
  r "for s in 1 2 3 4 5; do echo \"=== seed \$s\"; ./vcguard train train.csv m\$s.model 1 \$s | tail -1; ./vcguard eval m\$s.model test.csv | head -16; rm -f m\$s.model; done" ;;
ablate)
  r "echo '=== without the error features (rejected, quota-hits, failed, error-ratio)'
     VCGUARD_MASK=6,7,8,9 ./vcguard train train.csv mask.model 1 $SEED > /dev/null && ./vcguard eval mask.model test.csv | head -16
     echo '=== without the QNX features (priority, high-priority-share, threads)'
     VCGUARD_MASK=13,14,15 ./vcguard train train.csv mask.model 1 $SEED > /dev/null && ./vcguard eval mask.model test.csv | head -16
     echo '=== without the temporal memory (recent-creates, -rejected, -error-ratio, -churn): novel attacks'
     VCGUARD_MASK=16,17,18,19 ./vcguard train train.csv mask.model 1 $SEED > /dev/null && ./vcguard eval mask.model novel.csv | head -9
     echo '=== with it (the shipped model): novel attacks'; ./vcguard eval vcguard.model novel.csv | head -9; rm -f mask.model" ;;
frontier)
  r "cksum vcguard.model; grep -E '^(vcdemo|vctest|vcota|cat|grep|head|tail),' test.csv > normal.csv
     ./vcguard frontier vcguard.model normal.csv; rm -f normal.csv" ;;
profile)
  # containment switched off (-k 1000): only the learned quotas act. Before: 4 hoarders take
  # all 256 device sessions and a new client is refused (scripts/guard.sh control)
  r "$fresh; on -p 50 ./vcguard run guard.model -k 1000 $G > guard.log 2>&1 & G=\$!; sleep 2
     ./vcdemo loop 200 > demo.log 2>&1 & D=\$!
     cp vcabuse ab-hoard; ./ab-hoard hoard 6 & H=\$!; sleep 3
     grep -E 'sessions open|clients' /dev/vcrypto
     echo '>>> a new client starts while the hoarders run'; ./vctest kat | tail -1
     wait \$H; rm ab-hoard; wait \$D; kill \$G; sleep 0.3
     echo '--- vcguard'; cat guard.log; echo '--- vcdemo (normal client)'; tail -2 demo.log" ;;
unseen)
  # leave one normal application out of training: is a new, legitimate application
  # flagged? (its windows in test.csv are then from a program the model never saw)
  r "for app in vcota vctest; do echo \"=== trained without \$app\"; grep -v \"^\$app,\" train.csv > lo.csv
     ./vcguard train lo.csv lo.model 1 $SEED > /dev/null && ./vcguard eval lo.model test.csv | grep -E \"program|^vcdemo|^vctest|^vcota\"; done; rm -f lo.csv lo.model" ;;
ship)
  # build server: seal the trained model like any update; ECU: authenticate, decrypt
  # on the virtio-crypto device, and only then hand it to the guard (which checks it again)
  r "$start; ./vcota keygen guard.keys > /dev/null && ./vcota seal guard.keys vcguard.model guard.sealed
     ./vcota install guard.keys guard.sealed guard.model && ./vcguard selftest guard.model && ./vcguard info guard.model
     echo '>>> flip one byte of the sealed model'; cp guard.sealed bad.sealed; printf X | dd of=bad.sealed bs=1 seek=900 conv=notrunc 2>/dev/null
     ./vcota install guard.keys bad.sealed bad.model; ls bad.model* 2>&1; rm -f bad.sealed" ;;
novel)
  # attacks written after the model was frozen (vcabuse pulse, slowscan, leak), next to
  # fresh normal runs; the model file is the one 'train' wrote, checksum printed first
  r "$start; rm -f novel.csv; cksum vcguard.model; on -p 50 ./vcguard record novel.csv > /dev/null & G=\$!; sleep 1.5
     ./vcdemo loop 150 > /dev/null; ./vctest cross 30 > /dev/null; on -p 40 ./vcdemo check > /dev/null; cat /dev/vcrypto > /dev/null
     for m in pulse slowscan leak; do cp vcabuse ab-\$m; ./ab-\$m \$m 6 > /dev/null; rm ab-\$m; done
     ./vcdemo loop 100 > /dev/null; sleep 1.5; kill \$G; sleep 0.3; ./vcguard eval vcguard.model novel.csv" ;;
control)
  # the same as live, but report-only (-n): what hoarding does to a normal client without the guard
  r "$fresh; on -p 50 ./vcguard run guard.model -n -k 2 $G > guard.log 2>&1 & G=\$!; sleep 2
     ./vcdemo loop 300 > demo.log 2>&1 & D=\$!
     cp vcabuse ab-churn; ./ab-churn churn 6; rm ab-churn
     cp vcabuse ab-hoard; ./ab-hoard hoard 8 & H=\$!; sleep 4
     echo '>>> a new client starts while the hoarders hold the device'; ./vctest kat | tail -1; wait \$H; rm ab-hoard
     wait \$D; kill \$G; sleep 0.3
     echo '--- vcguard (report only)'; grep -E 'would be contained' guard.log; echo '--- vcdemo (normal client)'; tail -2 demo.log" ;;
level2)
  # a contained client that keeps misbehaving at priority 30: level 2 lowers its threads
  r "$fresh; on -p 50 ./vcguard run guard.model -k 2 $G > guard.log 2>&1 & G=\$!; sleep 2
     cp vcabuse ab-churn; on -p 30 ./ab-churn churn 12 > /dev/null & A=\$!; sleep 1
     echo '--- priorities of ab-churn before'; pidin -p ab-churn -f abhp | head -3
     sleep 8; echo '--- after'; pidin -p ab-churn -f abhp | head -3; wait \$A; rm ab-churn; kill \$G; sleep 0.3
     echo '--- vcguard'; grep -E 'contained|demoted' guard.log" ;;
rollback)
  # version 2 loaded once; version 1 afterwards is refused - by the state file, and by the
  # driver even when the state file is deleted; a fresh driver started with -V 2 refuses it too
  r "$fresh; rm -f rb.state; ./vcguard train train.csv v2.model 2 $SEED > /dev/null
     VCGUARD_STATE=rb.state ./vcguard run v2.model -n > /dev/null 2>&1 & G=\$!; sleep 1; kill \$G
     echo '>>> start with the older model version 1'; VCGUARD_STATE=rb.state ./vcguard run vcguard.model -n; echo exit \$?
     echo '>>> again, with the state file deleted'; rm -f rb.state; VCGUARD_STATE=rb.state ./vcguard run vcguard.model -n; echo exit \$?
     grep monitor /dev/vcrypto
     pidin -f aA | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 \$p; done; slay -f devc-vcrypto >/dev/null 2>&1; sleep 1.5
     echo '>>> a fresh driver started with -V 2 (root-owned start-up configuration)'
     ./vcrypto-supervise.sh -v -U 100:100 -G 101 -V 2 > sup.log 2>&1 & sleep 2
     rm -f rb.state; VCGUARD_STATE=rb.state ./vcguard run vcguard.model -n; echo exit \$?
     rm -f v2.model rb.state; $fresh" ;;
soak)
  # containment on (-k 2, as in live), but only normal clients, in mixes and counts that
  # differ from the recording: every "contained" line here would be a false positive
  r "$fresh; on -p 50 ./vcguard run guard.model $G > guard.log 2>&1 & G=\$!; sleep 2
     dd if=/dev/urandom of=u.img bs=1048576 count=6 2>/dev/null; ./vcota keygen k > /dev/null; ./vcota seal k u.img u.s > /dev/null
     for i in 1 2 3 4 5 6; do
       ./vcdemo loop 500 > d1.log & A=\$!; ./vcdemo loop 120 > d2.log & B=\$!
       ./vctest cross 40 > /dev/null; ./vcota install k u.s out.img > /dev/null; ./vctest kat > /dev/null
       VCDEMO_PACE_MS=400 ./vcdemo loop 10 > d3.log; on -p 35 ./vcdemo loop 60 > d4.log
       grep -E 'clients' /dev/vcrypto > /dev/null; ./vcdemo check > /dev/null
       wait \$A \$B; cat d1.log d2.log d3.log d4.log | grep 'round trips'
     done
     kill \$G; sleep 0.3; rm -f u.img u.s out.img k d1.log d2.log d3.log d4.log
     echo '--- status page'; grep -E 'clients|monitor' /dev/vcrypto
     echo '--- vcguard: processes contained (each one a false positive)'; grep -c ' contained, level' guard.log
     echo '--- anomalous windows (evidence +1 each; containment needs 2 net)'; grep -c 'ANOMALY' guard.log
     grep -E 'quota for|contained|ANOMALY' guard.log | head -20" ;;
live)
  # the guard contains abusive clients while a normal client keeps working
  r "$fresh; on -p 50 ./vcguard run guard.model -k 2 $G > guard.log 2>&1 & G=\$!; sleep 2
     ./vcdemo loop 300 > demo.log 2>&1 & D=\$!
     cp vcabuse ab-churn; ./ab-churn churn 6; rm ab-churn
     cp vcabuse ab-hoard; ./ab-hoard hoard 8 & H=\$!; sleep 4
     echo '>>> a new client starts while the hoarders hold the device'; ./vctest kat | tail -1
     grep -E 'clients|monitor|sessions' /dev/vcrypto; wait \$H; rm ab-hoard; wait \$D; echo '--- the guard runs as uid 101, not root'; pidin -p vcguard -f anU | tail -1; kill \$G; sleep 0.3
     echo '--- vcguard'; cat guard.log; echo '--- vcdemo (normal client)'; tail -2 demo.log" ;;
failsafe)
  # driver started with -F 2: once the guard has polled and then goes silent for 5 s,
  # no process gets more than 2 new sessions until a guard polls again
  r "pidin -f aA | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 \$p; done; slay -f devc-vcrypto >/dev/null 2>&1; sleep 1.5
     ./vcrypto-supervise.sh -v -U 100:100 -G 101 -F 2 > sup.log 2>&1 & sleep 2
     ./vcguard run guard.model -n $G > /dev/null 2>&1 & G=\$!; sleep 1.5; grep monitor /dev/vcrypto
     kill \$G; echo '>>> guard killed'; sleep 6; grep monitor /dev/vcrypto
     ./vcabuse hoard 2 | tail -2
     ./vcguard run guard.model -n $G > /dev/null 2>&1 & G=\$!; sleep 1.5; echo '>>> guard back'; grep monitor /dev/vcrypto
     ./vcabuse hoard 2 | tail -2; kill \$G
     grep -E 'monitor silent|monitor back' sup.log; pidin -f aA | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 \$p; done; slay -f devc-vcrypto >/dev/null 2>&1; sleep 1.5; $start" ;;
novel2)
  # written later, against the guard as built: forkchurn (a new
  # process per burst), mimic (each volume normal, the combination not), cipherchurn
  # (churn shaped to pass the three hand-written rules) and idle (a
  # legitimate client that keeps a session and sends once a second; must not be contained)
  r "$start; rm -f novel2.csv; cksum vcguard.model; on -p 50 ./vcguard record novel2.csv > /dev/null & G=\$!; sleep 1.5
     cp vcabuse ab-idle; ./ab-idle idle 12 > /dev/null & I=\$!
     ./vcdemo loop 150 > /dev/null; ./vctest cross 30 > /dev/null; on -p 40 ./vcdemo check > /dev/null
     for m in forkchurn mimic cipherchurn; do cp vcabuse ab-\$m; ./ab-\$m \$m 6 > /dev/null; rm ab-\$m; done
     wait \$I; rm ab-idle; ./vcdemo loop 100 > /dev/null; sleep 1.5; kill \$G; sleep 0.3; ./vcguard eval vcguard.model novel2.csv" ;;
rotate)
  r "$fresh; echo '>>> without containment (report only)'; on -p 50 ./vcguard run guard.model -n -k 2 $G > /dev/null 2>&1 & G=\$!; sleep 2
     cp vcabuse ab-forkchurn; ./ab-forkchurn forkchurn 12; rm ab-forkchurn; kill \$G; sleep 0.3
     echo '>>> with vcguard'; on -p 50 ./vcguard run guard.model -k 2 $G > guard.log 2>&1 & G=\$!; sleep 2
     cp vcabuse ab-idle; ./ab-idle idle 14 > /dev/null & I=\$!
     cp vcabuse ab-forkchurn; ./ab-forkchurn forkchurn 12; rm ab-forkchurn; wait \$I; rm ab-idle
     grep -E 'clients' /dev/vcrypto; kill \$G; sleep 0.3
     echo '--- vcguard (first lines)'; grep -E 'contained|suspect' guard.log | head -6
     echo '--- ab-forkchurn processes contained:'; grep -c 'ab-forkchurn) contained' guard.log
     echo '--- ab-idle (legitimate) contained?'; grep -c 'ab-idle) contained' guard.log" ;;
overflow)
  # all 32 client slots taken by idle clients; 4 more hoarders land in the overflow slot and
  # share its one quota of 4 sessions instead of taking 4 each
  r "$fresh; cp vcabuse ab-idle; i=0; while [ \$i -lt 32 ]; do ./ab-idle idle 8 > /dev/null & i=\$((i+1)); done; sleep 2
     grep clients /dev/vcrypto; ./vcabuse hoard 3 | tail -5; grep -E 'clients|sessions open' /dev/vcrypto; sleep 7; rm ab-idle" ;;
restart)
  # a contained client that reconnects after a driver restart gets its limits back
  r "$fresh; on -p 50 ./vcguard run guard.model -k 2 $G > guard.log 2>&1 & G=\$!; sleep 2
     cp vcabuse ab-churn; ./ab-churn churn 14 > /dev/null & A=\$!; sleep 5
     grep -E 'clients' /dev/vcrypto; echo '>>> slay devc-vcrypto (the supervisor starts a fresh instance)'
     slay -f devc-vcrypto; sleep 4; grep -E 'clients' /dev/vcrypto; wait \$A; rm ab-churn; kill \$G; sleep 0.3
     echo '--- vcguard'; grep -E 'contained|restarted' guard.log" ;;
fetch)
  . scripts/env.sh; mkdir -p evidence/vcguard
  qscp "root@$QNX_SSH_HOST:$TARGET_DIR/train.csv" "root@$QNX_SSH_HOST:$TARGET_DIR/test.csv" \
       "root@$QNX_SSH_HOST:$TARGET_DIR/vcguard.model" evidence/vcguard/ ;;
*) echo "usage: $0 data|train|eval|seeds|ablate|unseen|novel|novel2|ship|control|live|level2|rollback|failsafe|rotate|restart|overflow|seeds2|frontier|profile|soak|fetch"; exit 2 ;;
esac
