#!/bin/bash
# Developer loop: build on the host, deploy to the QNX target, run a command there.
#   scripts/dev.sh build | deploy | run "<cmd on target>" | all ["<cmd>"]
# Configuration: see scripts/env.sh (QNX_SDP, QNX_SSH_*, TARGET_DIR).
set -e
cd "$(dirname "$0")/.."
. scripts/env.sh
# Cygwin-based SDP tools on Windows-on-ARM print harmless FAST_CWD warnings
quiet() { /usr/bin/grep -v -e 'Cygwin WARNING' -e 'FAST_CWD' -e 'older Cygwin' -e 'cygwin.com' -e 'problem persists' -e '^[[:space:]]*$' || true; }
T=$TARGET_DIR
build()  { make 2>&1 | quiet; test -f build/x86_64/devc-vcrypto; }
deploy() {
    # stop a running supervisor/driver first: a running binary can't be overwritten
    qssh "[ -f $T/supervise.pid ] && kill \$(cat $T/supervise.pid) 2>/dev/null; slay -f devc-vcrypto >/dev/null 2>&1;
          rm -f $T/supervise.pid $T/devc-vcrypto; mkdir -p $T" 2>&1 | quiet
    qscp build/x86_64/* qcrypto.conf scripts/vcrypto-supervise.sh "root@$QNX_SSH_HOST:$T/" 2>&1 | quiet
    qssh "chmod +x $T/devc-vcrypto $T/vctest $T/vcdemo $T/vcrypto-supervise.sh"
}
run()    { qssh "cd $T && export LD_LIBRARY_PATH=$T:\$LD_LIBRARY_PATH QCRYPTO_CONF=$T/qcrypto.conf && $1" 2>&1 | quiet; }
case "$1" in
  build) build ;;
  deploy) deploy ;;
  run) run "$2" ;;
  all) build && deploy && run "${2:-true}" ;;
  *) echo "usage: $0 build|deploy|run CMD|all [CMD]"; exit 2 ;;
esac
