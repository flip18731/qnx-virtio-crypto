#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The whole scripted demo (scenes 1-9 and 11), then the adversarial tests and a
# fuzzer pass against the same driver. About 10 minutes on a running x86_64
# target with the project on it (scripts/dev.sh all).
#   bash scripts/regress.sh 2>&1 | tee my-run.log
#   node tests/check-demo.cjs my-run.log
# The saved run is evidence/demo-run-msix.log.
cd "$(dirname "$0")/.." || exit 1
. scripts/env.sh
bash scripts/demo.sh
printf '\n\033[1;36m=== %s ===\033[0m\n' "After the demo, on the same build: the adversarial tests and a fuzzer pass"
bash scripts/dev.sh run "for t in watch malformed session io 'conc 6 150' 'kill 10' 'storm 1000' prio; do echo \"--- vcadv \$t\"; ./vcadv \$t | tail -2; done
  echo '--- vcfuzz 60000 20261210 4'; ./vcfuzz 60000 20261210 4 | tail -2
  echo '--- the driver afterwards'; grep -e ' irq ' -e '^device status' -e '^sessions open' -e '^requests' -e '^errors' -e '^completions' /dev/vcrypto"
echo "regress: finished"
