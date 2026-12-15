#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The live demo in one terminal: the driver's live view (vctop) on top, the
# commands of the scenario and their output below. This is what the video shows.
#   scripts/live.sh            all six acts, a little over two minutes
#   scripts/live.sh 4 5        only these acts
#   scripts/live.sh top        only the live view; type your own commands in a second terminal
#   scripts/live.sh record [FILE.cast]   record the scenario with its timing instead of showing it
#                              (default evidence/live-run.cast; the scenario's log goes next to it)
#   VCLIVE_FAST=1 scripts/live.sh    short pauses, for a rehearsal
# Needs a running target with the project on it (scripts/dev.sh all) and a
# terminal of at least 100 x 34 characters. See docs/LIVE.md.
set -e -o pipefail
cd "$(dirname "$0")/.."
. scripts/env.sh
T=$TARGET_DIR
case "$1" in top) ;; *) bash scripts/dev.sh devcrypto ;; esac
qscp scripts/live-guest.sh evidence/vcguard/vcguard.model "root@$QNX_SSH_HOST:$T/" >/dev/null 2>&1 ||
    { echo "live: cannot copy the scenario to $QNX_SSH_HOST:$T (is the target running? scripts/dev.sh all)"; exit 1; }
qssh "chmod +x $T/live-guest.sh"
if [ "$1" = record ]; then
    out=${2:-evidence/live-run.cast}
    # no terminal to ask for its size: the scenario is told (VCLIVE_SIZE)
    export QNX_SSH_HOST QNX_SSH_PORT QNX_SSH_KEY SSH="$_ssh"
    node scripts/cast.cjs record "$out" 100x34 --title "QNX OS 8.0 in QEMU - scripts/live.sh" \
        "cd $T && VCLIVE_SIZE=100x34 ./live-guest.sh"
    qssh "cat $T/live.log" | tr -d '\r' > "${out%.cast}.log"
    echo "live: the scenario's own log is in ${out%.cast}.log"
    exit 0
fi
# -t: the scenario draws on your terminal and reads its size
exec "$_ssh" -t -p "$QNX_SSH_PORT" "${_sshopts[@]}" "root@$QNX_SSH_HOST" "cd $T && ${VCLIVE_FAST:+VCLIVE_FAST=1 }./live-guest.sh $*"
