#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# MSI-X test matrix for devc-vcrypto. Runs on the QNX target, in the directory
# that holds the build (scripts/dev.sh deploy) and vc-msix-fault (make msix-tests):
#
#   make ARCH=x86_64 msix-tests && scripts/dev.sh deploy
#   scp build/msix/x86_64/vc-msix-fault tests/msix-guest.sh  target:/tmp/vc/
#   scripts/dev.sh run "sh ./msix-guest.sh"
#
# It stops a running driver and supervisor and leaves the driver stopped.
# Every case starts a driver, runs the same workload through it (NIST known
# answers, a cross-check against OpenSSL), and then reads the driver's own
# counters to see how the device's completions arrived. See docs/MSIX.md.
#
# Two kinds of device that QEMU does not show by default have their own short runs.
# Start QEMU with one more property on the device and give the script its name:
#   -device virtio-crypto-pci,...,vectors=1     sh ./msix-guest.sh one-vector
#   -device virtio-crypto-pci,...,vectors=0     sh ./msix-guest.sh no-msix
case "$1" in ""|one-vector|no-msix) ;; *) echo "usage: sh msix-guest.sh [one-vector|no-msix]"; exit 2 ;; esac
cd "$(dirname "$0")" || exit 1
export LD_LIBRARY_PATH=$PWD:$LD_LIBRARY_PATH
pass=0
fail=0
drv=
ok()    { echo "  ok    $*"; pass=$((pass + 1)); }
bad()   { echo "  FAIL  $*"; fail=$((fail + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }      # name, condition

gone() {    # wait until the path is gone
    n=80
    while [ -e /dev/vcrypto ] && [ "$n" -gt 0 ]; do sleep 0.1; n=$((n - 1)); done
    [ ! -e /dev/vcrypto ]
}
halt() {    # orderly: SIGTERM
    [ -n "$drv" ] && kill "$drv" 2>/dev/null && wait "$drv" 2>/dev/null
    drv=
    gone
}
start() {   # seconds to wait, log file, command ...
    n=$(($1 * 10)); log=$2; shift 2
    "$@" > "$log" 2>&1 &
    drv=$!
    while [ ! -e /dev/vcrypto ] && [ "$n" -gt 0 ]; do sleep 0.1; n=$((n - 1)); done
    [ -e /dev/vcrypto ]
}
counters() {    # sets irqline, by_irq, by_wd, cfg from the driver's status page and vctop
    irqline=$(grep ' irq [0-9]' /dev/vcrypto | head -1)
    c=$(grep '^completions' /dev/vcrypto)
    by_irq=$(echo "$c" | sed 's/.*, \([0-9]*\) woken by interrupt.*/\1/')
    by_wd=$(echo "$c" | sed 's/.* \([0-9]*\) by the lost-interrupt watchdog.*/\1/')
    cfg=$(./vctop -1 | grep 'config changes' | sed 's/.*config changes \([0-9]*\).*/\1/')
    echo "  $irqline"
    echo "  $c"
    echo "  configuration-change interrupts handled: $cfg"
}
work() {    # number of cross-check rounds
    k=$(./vctest kat | tail -1)
    x=$(./vctest cross "$1" | tail -1)
    echo "  $k; $x"
    check "known answers and the cross-check against OpenSSL are correct" \
          '[ "$k" = "KAT: 0 failed" ] && echo "$x" | grep -q ": 0/"'
}
show() { grep -a -e 'MSI-X' -e 'LAB msix' -e 'attached to IRQ' -e 'did not take' "$1" | cut -c1-150 | sed 's/^/  | /'; }

[ -f supervise.pid ] && kill "$(cat supervise.pid)" 2>/dev/null
pidin -f aA 2>/dev/null | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 "$p" 2>/dev/null; done
slay -f devc-vcrypto >/dev/null 2>&1
slay -f vc-msix-fault >/dev/null 2>&1
rm -f supervise.pid
gone || { echo "msix: /dev/vcrypto does not go away"; exit 1; }
uname -a
pci-tool -v 2>/dev/null | grep -i -A12 1054 | grep -i -e 1054 -e 'msi' | head -4

kills() {   # three SIGKILLs in a row, then a start that stays: log file
    for i in 1 2 3; do
        start 8 "$1" ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start (round $i)"
        ./vctest kat > /dev/null
        kill -9 "$drv"; wait "$drv" 2>/dev/null; drv=
        gone || bad "the path stayed after SIGKILL (round $i)"
    done
    start 8 "$1" ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start after the kills"
}
dev_caps() {    # the device's capability list, as pci-tool prints it
    pci-tool -vvv 2>/dev/null | awk '/vid\/did: 1af4\/1054/{f=1} f&&/^---/{exit} f' | grep -e 'Capabilities list' -e '(VEND)'
}
[ -n "$1" ] && dev_caps | sed 's/^[[:space:]]*/  pci-tool: /'
if [ "$1" = one-vector ]; then
    echo "VARIANT one-vector, 1  the device offers a single MSI-X vector: it carries the virtqueues"
    check "pci-tool lists an MSI-X capability for the device" 'dev_caps | grep -q "(MSI-X)"'
    start 8 msixv.log ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start"
    show msixv.log
    vectors=$(grep -a 'MSI-X: 1 vector' msixv.log)
    check "one vector, used for the virtqueues" '[ -n "$vectors" ]'
    work 40
    counters
    check "the status page names MSI-X with one vector" 'echo "$irqline" | grep -q "MSI-X, 1 vector"'
    check "every sleeping request was woken by its interrupt, none by the watchdog" '[ "$by_irq" -gt 100 ] && [ "$by_wd" -eq 0 ]'
    check "there is no thread for configuration changes" '! pidin -p devc-vcrypto -f h | grep -q vcrypto-cfg'
    pidin -p devc-vcrypto -f bhp | sed 's/^/  /'
    halt
    echo "VARIANT one-vector, 2  three SIGKILLs in a row: nothing of MSI-X is left behind"
    kills msixv.log
    show msixv.log
    check "the same vector again, the same IRQ number" '[ "$(grep -a "MSI-X: 1 vector" msixv.log)" = "$vectors" ]'
    check "the successor did not find MSI-X still enabled (pci-server had cleaned up)" '! grep -a -q "still enabled" msixv.log'
    work 10
    counters
    check "woken by interrupt, none by the watchdog" '[ "$by_irq" -gt 30 ] && [ "$by_wd" -eq 0 ]'
    halt
    echo "VARIANT one-vector, 3  -I intx: the interrupt line on the same device"
    start 8 msixv.log ./devc-vcrypto -d -v -U 100:100 -I intx || bad "driver did not start"
    show msixv.log
    check "MSI-X is not touched" 'grep -a -q "MSI-X not tried" msixv.log && ! grep -a -q "MSI-X: " msixv.log'
    work 10
    counters
    check "the status page shows the plain interrupt line" '! echo "$irqline" | grep -q MSI-X'
    check "woken by the line interrupt, none by the watchdog" '[ "$by_irq" -gt 30 ] && [ "$by_wd" -eq 0 ]'
    halt
elif [ "$1" = no-msix ]; then
    echo "VARIANT no-msix, 1  a PCI device without the MSI-X capability: the interrupt line, nothing to report"
    check "pci-tool lists capabilities for the device, and MSI-X is not among them" 'dev_caps | grep -q "Capabilities list" && ! dev_caps | grep -q "(MSI-X)"'
    start 8 msixv.log ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start"
    show msixv.log
    check "the driver's log has no line about MSI-X" '! grep -a -q "MSI-X" msixv.log'
    work 40
    counters
    check "the status page shows the plain interrupt line" '! echo "$irqline" | grep -q MSI-X'
    check "woken by the line interrupt, none by the watchdog" '[ "$by_irq" -gt 100 ] && [ "$by_wd" -eq 0 ]'
    check "there is no thread for configuration changes" '! pidin -p devc-vcrypto -f h | grep -q vcrypto-cfg'
    pidin -p devc-vcrypto -f bhp | sed 's/^/  /'
    halt
    echo "VARIANT no-msix, 2  three SIGKILLs in a row, then a start"
    kills msixv.log
    show msixv.log
    check "still no line about MSI-X" '! grep -a -q "MSI-X" msixv.log'
    work 10
    counters
    check "woken by the line interrupt, none by the watchdog" '[ "$by_irq" -gt 30 ] && [ "$by_wd" -eq 0 ]'
    halt
fi
if [ -n "$1" ]; then
    rm -f msixv.log
    echo "RESULT msix $1: $pass checks passed, $fail failed"
    [ "$fail" -eq 0 ]
    exit $?
fi

echo "CASE 1  default: the device has MSI-X, the driver uses two vectors"
start 8 msix1.log ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start"
show msix1.log
vectors=$(grep -a 'MSI-X: 2 vectors' msix1.log)
check "two vectors: one for the virtqueues, one for configuration changes" '[ -n "$vectors" ]'
work 40
counters
check "the status page names MSI-X" 'echo "$irqline" | grep -q "MSI-X, 2 vectors"'
check "every sleeping request was woken by its interrupt, none by the watchdog" '[ "$by_irq" -gt 100 ] && [ "$by_wd" -eq 0 ]'
check "no configuration-change interrupt was invented" '[ "$cfg" -eq 0 ]'
pidin -p devc-vcrypto -f bhp | sed 's/^/  /'
halt

echo "CASE 2  -I intx: the legacy interrupt line, as before"
start 8 msix2.log ./devc-vcrypto -d -v -U 100:100 -I intx || bad "driver did not start"
show msix2.log
check "MSI-X is not touched" 'grep -a -q "MSI-X not tried" msix2.log && ! grep -a -q "MSI-X: " msix2.log'
work 40
counters
check "the status page shows the plain interrupt line" '! echo "$irqline" | grep -q MSI-X'
check "woken by the line interrupt, none by the watchdog" '[ "$by_irq" -gt 100 ] && [ "$by_wd" -eq 0 ]'
halt

echo "CASE 3  three SIGKILLs in a row: nothing of MSI-X is left behind"
for i in 1 2 3; do
    start 8 msix3.log ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start (round $i)"
    ./vctest kat > /dev/null
    kill -9 "$drv"; wait "$drv" 2>/dev/null; drv=
    gone || bad "the path stayed after SIGKILL (round $i)"
done
start 8 msix3.log ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start after the kills"
show msix3.log
check "the same two vectors again, the same IRQ numbers" '[ "$(grep -a "MSI-X: 2 vectors" msix3.log)" = "$vectors" ]'
check "the successor did not find MSI-X still enabled (pci-server had cleaned up)" '! grep -a -q "still enabled" msix3.log'
work 10
counters
check "woken by interrupt, none by the watchdog" '[ "$by_irq" -gt 30 ] && [ "$by_wd" -eq 0 ]'
halt

echo "CASE 4  libpci cannot load its MSI-X capability module: fall back to the interrupt line"
# not injected: PCI_CAP_MODULE_DIR points to a directory without pci_cap-0x11.so
mkdir -p nomodules
PCI_CAP_MODULE_DIR=$PWD/nomodules start 8 msix4.log ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start"
show msix4.log
check "the driver says so and goes on" 'grep -a -q "MSI-X capability module not loaded" msix4.log'
work 40
counters
check "the plain interrupt line is in use" '! echo "$irqline" | grep -q MSI-X'
check "woken by the line interrupt, none by the watchdog" '[ "$by_irq" -gt 100 ] && [ "$by_wd" -eq 0 ]'
halt
rmdir nomodules

if [ ! -x ./vc-msix-fault ]; then
    echo "CASES 5-8 skipped: ./vc-msix-fault is not here (make msix-tests)"
else
echo "CASE 5  pci-server has no vectors to give: fall back to the interrupt line"
VC_MSIX_CASE=no-vectors start 8 msix5.log ./vc-msix-fault -d -v -U 100:100 || bad "driver did not start"
show msix5.log
check "the driver says so and goes on" 'grep -a -q "MSI-X not enabled" msix5.log'
work 40
counters
check "the plain interrupt line is in use" '! echo "$irqline" | grep -q MSI-X'
check "woken by the line interrupt, none by the watchdog" '[ "$by_irq" -gt 100 ] && [ "$by_wd" -eq 0 ]'
halt

echo "CASE 6  the device refuses the queue vector: start again on the interrupt line"
VC_MSIX_CASE=queue-vector start 8 msix6.log ./vc-msix-fault -d -v -U 100:100 || bad "driver did not start"
show msix6.log
check "the refusal was read back from the device" 'grep -a -q "did not take MSI-X vector .* for queue" msix6.log'
work 40
counters
check "the plain interrupt line is in use" '! echo "$irqline" | grep -q MSI-X'
check "woken by the line interrupt, none by the watchdog" '[ "$by_irq" -gt 100 ] && [ "$by_wd" -eq 0 ]'
halt

echo "CASE 7  the device refuses the configuration vector: start again on the interrupt line"
VC_MSIX_CASE=config-vector start 8 msix7.log ./vc-msix-fault -d -v -U 100:100 || bad "driver did not start"
show msix7.log
check "the refusal was read back from the device" 'grep -a -q "did not take MSI-X vector .* for configuration" msix7.log'
work 40
counters
check "the plain interrupt line is in use" '! echo "$irqline" | grep -q MSI-X'
check "woken by the line interrupt, none by the watchdog" '[ "$by_irq" -gt 100 ] && [ "$by_wd" -eq 0 ]'
halt

echo "CASE 8  completions arrive on the wrong vector: the watchdog finds every one of them"
# start-up alone is 256 device requests (stale sessions), each found only by the 100 ms watchdog
VC_MSIX_CASE=swap start 60 msix8.log ./vc-msix-fault -d -v -U 100:100 || bad "driver did not start"
show msix8.log
work 5
counters
check "MSI-X is on, with both vectors" 'echo "$irqline" | grep -q "MSI-X, 2 vectors"'
check "the completion thread was never woken; the watchdog found the completions" '[ "$by_irq" -eq 0 ] && [ "$by_wd" -gt 20 ]'
check "the configuration thread ran for the stray interrupts and changed nothing" '[ "$cfg" -gt 20 ] && grep -q "^errors  *: 0" /dev/vcrypto'
halt
fi

echo "CASE 9  after all that: a normal start is normal again"
start 8 msix9.log ./devc-vcrypto -d -v -U 100:100 || bad "driver did not start"
show msix9.log
check "the same two vectors as in case 1" '[ "$(grep -a "MSI-X: 2 vectors" msix9.log)" = "$vectors" ]'
work 10
counters
check "woken by interrupt, none by the watchdog" '[ "$by_irq" -gt 30 ] && [ "$by_wd" -eq 0 ]'
halt
rm -f msix[1-9].log

echo "RESULT msix: $pass checks passed, $fail failed"
[ "$fail" -eq 0 ]
