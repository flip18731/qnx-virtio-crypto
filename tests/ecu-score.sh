#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Offline score regression. No SDK, target, VM or keys required.
set -eu -o pipefail
cd "$(dirname "$0")/.."
score() { awk -v expected="$1" -f scripts/check-ecu-score.awk; }
example=$(awk '/^---- score / {p=1} p {print} /^wrong verdicts / {exit}' evidence/ecu-run.log)
printf '%s\n' "$example" | score 300
# The target colours its score unless NO_COLOR is set.
printf '%s\n' "$example" | sed $'s/^wrong verdicts.*$/\033[1;32m&\033[0m/' | score 300
printf '%s\n' "$example" | sed -e 's/300/320/g' -e 's/299/318/g' -e '/dropped/s/: 1 /: 2 /' | score 320
bad=0
for edit in '/attack frames/d' 's/5 \/ 5/0 \/ 0/' 's/5 \/ 5/4 \/ 5/' '/wrong/s/: 0/: 1/' '/wrong/p' \
            's/received: 300/received: 299/' 's/299 \/ 300/298 \/ 300/' '/dropped/d' \
            '/dropped/s/: 1 /: 0 /' '/accepted/d' '/^frames sent/d' '/^---- score/d'; do
    if printf '%s\n' "$example" | sed "$edit" | score 300; then
        printf 'FAIL accepted altered fixture %s\n' "$edit" >&2
        exit 1
    fi
    bad=$((bad+1))
done
printf 'PASS 3 complete scores, %d inconsistent scores rejected\n' "$bad"
