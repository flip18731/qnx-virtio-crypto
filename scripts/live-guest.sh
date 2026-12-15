#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# The live scenario. Runs on the QNX target; scripts/live.sh copies it there and
# starts it in your terminal (at least 100 x 34 characters).
#
# Top of the screen: vctop, the live view of the driver. Bottom: the commands of
# this script and their output, as they run. Nothing is replayed: every number
# on the screen is read from the running driver while you watch, and every
# command shown is the command that runs (the one exception is marked below).
#
#   live-guest.sh              all six acts, a little over two minutes
#   live-guest.sh 4 5          only these acts
#   live-guest.sh top          only the live view: drive the system from a second terminal
#   VCLIVE_FAST=1              short pauses (for a test run)
#   VCLIVE_SIZE=100x34         do not ask the terminal for its size (when recording without one)
#
# It stops a running driver, supervisor, guard and devcrypto first and starts
# its own; when it ends it stops what it started. Meant for the demo image.
cd "$(dirname "$0")" || exit 1
D=$PWD
export LD_LIBRARY_PATH=$D:$LD_LIBRARY_PATH QCRYPTO_CONF=$D/qcrypto.conf OPENSSL_ENGINES=$D/engines
LOG=$D/live.log
TOPARGS="-f $LOG"
[ -n "$VCLIVE_SIZE" ] && TOPARGS="$TOPARGS -g $VCLIVE_SIZE"

nap()    { if [ -n "$VCLIVE_FAST" ]; then [ "$1" -ge 3 ] && sleep 1; else sleep "$1"; fi; }
banner() { echo; echo "=== $* ==="; nap 2; }
say()    { echo ">>> $*"; }
show()   { echo "\$ $*"; }
# show a command line, then run exactly that line
sh_()    { echo "\$ $1"; eval "$1"; nap 2; }

stop_all() {
    [ -f supervise.pid ] && kill "$(cat supervise.pid)" 2>/dev/null && sleep 0.3
    # any other supervisor too: two of them would fight over the device
    pidin -f aA 2>/dev/null | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 "$p" 2>/dev/null; done
    slay -f vcguard >/dev/null 2>&1
    # only a devcrypto that runs our backend: a stock /dev/crypto service is left alone
    pidin -f aA 2>/dev/null | grep devcrypto-vcrypto.so | grep -v grep | while read p x; do kill "$p" 2>/dev/null; done
    slay -f devc-vcrypto >/dev/null 2>&1
    # the scenario's scratch files (12 MiB): the demo partition is small
    rm -f supervise.pid ab-hoard fw.bin fw.dev fw.sw p10.out p30.out p50.out kill-demo.out kill-devcr.out guard-demo.out hoard.out
}

wait_for() {    # path, tenths of a second
    n=$2
    while [ ! -e "$1" ] && [ "$n" -gt 0 ]; do sleep 0.1; n=$((n - 1)); done
    [ -e "$1" ]
}

# The three waits below make the scenario independent of the length of its pauses
# (they are short with VCLIVE_FAST=1). Each returns at once when the pause was long
# enough, and gives up after ten seconds, so a real failure still shows.
exits() { c=$(grep -c 'devc-vcrypto exited' sup.log 2>/dev/null); echo "${c:-0}"; }
restarted() {       # the supervisor has logged $1 exits of the driver and the new one serves
    n=100
    while [ "$(exits)" -lt "$1" ] && [ "$n" -gt 0 ]; do sleep 0.1; n=$((n - 1)); done
    wait_for /dev/vcrypto 50
}
status_says() {     # a line of the driver's status page matches $1
    n=100
    while ! grep -q "$1" /dev/vcrypto 2>/dev/null && [ "$n" -gt 0 ]; do sleep 0.1; n=$((n - 1)); done
}

prepare() {
    echo "live: starting a fresh driver (uid 100, monitor uid 101, fail-safe quota 2, start-up check) ..."
    stop_all
    sleep 1
    # the supervisor restarts the driver when it dies; in production QNX SLM does that (demo.sh 8)
    ./vcrypto-supervise.sh -v -K -U 100:100 -G 101 -F 2 > sup.log 2>&1 &
    wait_for /dev/vcrypto 50 || { echo "live: no /dev/vcrypto - see $D/sup.log"; stop_all; exit 1; }
    HAVE_DEVCRYPTO=
    if [ -x ./devcrypto ] && [ -f ./devcrypto-vcrypto.so ] && [ ! -e /dev/crypto ]; then
        echo "live: starting QNX devcrypto with the vcrypto backend ..."
        ./devcrypto -o verbose "$D/devcrypto-vcrypto.so" > devcrypto.log 2>&1
        wait_for /dev/crypto 50 && HAVE_DEVCRYPTO=1
    fi
    [ -n "$HAVE_DEVCRYPTO" ] || echo "live: /dev/crypto with the vcrypto backend could not be started (scripts/dev.sh devcrypto copies the service; a stock devcrypto must not be running): those lines are skipped"
    MODEL=guard.model
    [ -f "$MODEL" ] || MODEL=vcguard.model
    [ -f "$MODEL" ] || echo "live: no guard model on the target (scripts/live.sh copies it): act 5 will fail"
    dd if=/dev/urandom of=fw.bin bs=65536 count=48 2>/dev/null     # 3 MiB of "firmware" for OpenSSL
    : > "$LOG"
}

act1() {
    banner "1. The driver is an ordinary QNX process: uid 100, one ability left"
    sh_ "pidin -p devc-vcrypto -f aNUbhp"
    sh_ "pidin -p devc-vcrypto -f k | grep -v -e '--L-' | grep '[a-z]'  # abilities not denied + locked"
    sh_ "./vctest kat | grep PASS"
    nap 3
}

act2() {
    banner "2. Three doors to the same device: devctl, QNX qcrypto, /dev/crypto"
    sh_ "./vctest cross 150 | tail -1                        # the driver's own API == OpenSSL"
    sh_ "./vcdemo check | grep -c PASS                       # QNX qcrypto, routed by qcrypto.conf"
    if [ -n "$HAVE_DEVCRYPTO" ]; then
        sh_ "./vcdevcr all | tail -1                             # /dev/crypto, the cryptodev API"
        # The one line shown without its environment: QNX's OpenSSL engine needs QNX's ioctl
        # shim preloaded (LD_PRELOAD=libdevcr-ioctl.so.1), OPENSSL_ENGINES, a key and an IV.
        K=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
        show "openssl enc -engine devcrypto -aes-256-cbc -in fw.bin -out fw.dev   # stock OpenSSL 3"
        before=$(grep '^requests' /dev/vcrypto | tr -dc 0-9)
        LD_PRELOAD=$D/libdevcr-ioctl.so.1 openssl enc -engine devcrypto -aes-256-cbc -K $K -iv 000102030405060708090a0b0c0d0e0f \
            -in fw.bin -out fw.dev 2>&1 | grep -v -i '^engine'
        after=$(grep '^requests' /dev/vcrypto | tr -dc 0-9)
        openssl enc -aes-256-cbc -K $K -iv 000102030405060708090a0b0c0d0e0f -in fw.bin -out fw.sw
        if cmp -s fw.dev fw.sw; then echo "3 MiB encrypted in $((after - before)) device requests: identical to OpenSSL in software"
        else echo "FAIL: the engine's output differs from software"; fi
    fi
    nap 5
}

act3() {
    banner "3. Real time: the driver serves each client at that client's own priority"
    show "on -p 10 ./vcdemo loop 200 &   on -p 30 ./vctest cross 400 &   on -p 50 ./vctest cross 400"
    on -p 10 ./vcdemo loop 200 > p10.out 2>&1 &
    a=$!
    on -p 30 ./vctest cross 400 > p30.out 2>&1 &
    b=$!
    on -p 50 ./vctest cross 400 > p50.out 2>&1
    wait $a $b
    echo "priority 50: $(tail -1 p50.out)   priority 30: $(tail -1 p30.out)"
    nap 2
    sh_ "./vcadv prio | cut -c1-74"
    nap 3
}

act4() {
    banner "4. Kill the driver under load: SIGSEGV, then SIGKILL"
    if [ -n "$HAVE_DEVCRYPTO" ]; then
        show "./vcdemo loop 360 &   ./vcdevcr loop 350 20 &        # a qcrypto and a /dev/crypto client"
        ./vcdevcr loop 350 20 > kill-devcr.out 2>&1 &
        b=$!
    else
        show "./vcdemo loop 360 &"
        b=
    fi
    ./vcdemo loop 360 > kill-demo.out 2>&1 &
    a=$!
    nap 3
    e=$(exits)
    sh_ "slay -s SEGV devc-vcrypto"
    nap 2
    restarted $((e + 1))    # the second signal is for the new driver
    sh_ "slay -s KILL devc-vcrypto"
    wait $a $b
    echo "qcrypto client:     $(tail -1 kill-demo.out)"
    [ -n "$b" ] && echo "/dev/crypto client: $(tail -1 kill-devcr.out)"
    nap 2
    sh_ "grep -e exited -e reclaimed sup.log | tail -4"
    nap 3
}

act5() {
    banner "5. A learned guard (uid 101) watches the clients and contains abuse"
    show "on -p 50 ./vcguard run $MODEL -k 2 -U 101:100 &     # runs as uid 101, not root"
    on -p 50 ./vcguard run "$MODEL" -k 2 -U 101:100 > guard.log 2>&1 &
    nap 3
    show "./vcdemo loop 400 &          # a normal client"
    ./vcdemo loop 400 > guard-demo.out 2>&1 &
    d=$!
    cp vcabuse ab-hoard
    show "./ab-hoard hoard 8 &         # four processes take every session they can get"
    ./ab-hoard hoard 8 > hoard.out 2>&1 &
    h=$!
    nap 6
    status_says '^clients.* [4-9] limited'  # the guard has limited all four
    sh_ "./vctest kat | tail -1                  # a new client still gets in"
    wait $h
    rm -f ab-hoard
    wait $d
    echo "the normal client: $(tail -1 guard-demo.out)"
    sh_ "grep -A1 ANOMALY guard.log | head -2 | cut -c1-98     # the model explains its verdict"
    say "now the guard itself is killed: after 5 s of silence the driver applies its fail-safe quota"
    sh_ "slay -s KILL vcguard"
    nap 6
    status_says '^monitor.*LOST'            # the driver's 5 s have passed
    sh_ "./vcabuse hoard 2 | head -2"
    nap 3
}

act6() {
    banner "6. The totals since the driver's last restart"
    sh_ "grep -e ^requests -e ^errors -e ^completions /dev/vcrypto | cut -d, -f1-3"
    say "completions count device requests: the cipher requests plus opening and closing sessions"
    say "done. Everything above ran on QNX OS 8.0 while you watched."
    nap 5
}

if [ "$1" = top ]; then
    exec ./vctop
fi
prepare
ACTS=${*:-1 2 3 4 5 6}
./vctop $TOPARGS &
TOP=$!
trap 'kill $TOP 2>/dev/null; stop_all; exit 130' INT TERM HUP
( for a in $ACTS; do "act$a"; done ) >> "$LOG" 2>&1
kill $TOP 2>/dev/null
wait $TOP 2>/dev/null
trap - INT TERM HUP
stop_all
echo "live: finished. The scenario's output is in $LOG; everything it started is stopped."
