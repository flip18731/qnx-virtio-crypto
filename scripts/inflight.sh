#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Several data requests in the device at once (devc-vcrypto -q, docs/INFLIGHT.md).
# On a running x86_64 target with the project on it (scripts/dev.sh all). About ten minutes.
#   bash scripts/inflight.sh 2>&1 | tee my-run.log
#   node tests/check-inflight.cjs my-run.log
# The saved run is evidence/inflight-run.log.
#   1. vcadv depth at -q 4 and -q 8: parallel clients checked against OpenSSL, requests
#      really together in the device, clients killed, sessions destroyed and descriptors
#      closed while their requests are in it, the kept slot for a more urgent client
#   2. the existing adversarial tests, vccombo and the fuzzer against a driver at -q 4
#   3. throughput: the same load at -q 1 and -q 4, alternating, five times each
#   4. the price: a priority-30 client's latency under load at -q 1 and -q 4
#   5. completions on the wrong MSI-X vector at -q 4 (fault injection, as in the MSI-X
#      matrix case 8): the watchdog finds every one, results stay correct
cd "$(dirname "$0")/.." || exit 1
. scripts/env.sh
start() {
    echo "=== driver: devc-vcrypto -K $* ==="
    bash scripts/dev.sh run "slay -f devc-vcrypto >/dev/null 2>&1; sleep 1; ./devc-vcrypto -K $* || echo 'driver did not start'; sleep 1
        grep -e ' irq ' -e '^startup' -e '^in flight' /dev/vcrypto"
}
bash scripts/dev.sh run "uname -a"

for q in 4 8; do
    start -q $q
    bash scripts/dev.sh run "echo '--- vcadv depth 12 100'; ./vcadv depth 12 100"
done

start -q 4
bash scripts/dev.sh run "for t in watch malformed session io 'conc 6 150' 'kill 10' 'storm 1000' prio; do echo \"--- vcadv \$t\"; ./vcadv \$t | tail -2; done
    echo '--- vccombo 4000 65536'; ./vccombo 4000 65536 | tail -1
    echo '--- vcfuzz 60000 20261210 4'; ./vcfuzz 60000 20261210 4 | tail -2
    echo '--- the driver afterwards'; grep -e '^sessions open' -e '^requests' -e '^errors' -e '^completions' -e '^in flight' /dev/vcrypto"

for i in 1 2 3 4 5; do
    for q in 1 4; do
        start -q $q
        bash scripts/dev.sh run "echo '--- vcbench rate 5 4 65536 at -q $q'; ./vcbench rate 5 4 65536
            echo '--- vcbench rate 5 4 4096 at -q $q'; ./vcbench rate 5 4 4096"
    done
done

for q in 1 4; do
    start -q $q
    bash scripts/dev.sh run "echo '--- vcbench load 1000 4 at -q $q'; ./vcbench load 1000 4 | grep -v '^#'
        grep -e '^errors' -e '^completions' -e '^in flight' /dev/vcrypto"
done
echo "=== driver: vc-msix-fault -q 4, completions routed to the configuration vector ==="
bash scripts/dev.sh run "slay -f devc-vcrypto >/dev/null 2>&1; slay -f vc-msix-fault >/dev/null 2>&1; sleep 1
    VC_MSIX_CASE=swap ./vc-msix-fault -q 4 -v -d > msixq.log 2>&1 &
    n=600; while [ ! -e /dev/vcrypto ] && [ \$n -gt 0 ]; do sleep 0.1; n=\$((n - 1)); done
    grep -a -e 'LAB msix' msixq.log | cut -c1-120; grep -e ' irq ' /dev/vcrypto
    echo '--- vcbench rate 5 4 4096 with completions on the wrong vector'; ./vcbench rate 5 4 4096
    echo '--- vctest kat and cross 5'; ./vctest kat | tail -1; ./vctest cross 5 | tail -1
    grep -e '^errors' -e '^completions' -e '^in flight' /dev/vcrypto
    slay -f vc-msix-fault >/dev/null 2>&1; rm -f msixq.log"
echo "inflight: finished"
