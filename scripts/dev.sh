#!/bin/bash
# Developer loop on this host: build, deploy to the QEMU target, run a command there.
#   scripts/dev.sh build | deploy | run "<cmd on target>" | all
set -e
cd "$(dirname "$0")/.."
TOOLS=${QNX_TOOLS:-$(cd ../tournament/tools 2>/dev/null && pwd)}
TDIR=${TARGET_DIR:-/tmp/vc}
quiet() { /usr/bin/grep -v -e 'Cygwin WARNING' -e 'FAST_CWD' -e 'older Cygwin' -e 'cygwin.com' -e 'problem persists' -e '^[[:space:]]*$' || true; }
build()  { source "$TOOLS/qnxenv.sh"; make 2>&1 | quiet; test -f build/x86_64/devc-vcrypto; }
deploy() { "$TOOLS/qssh" "slay -f devc-vcrypto 2>/dev/null; mkdir -p $TDIR" 2>&1 | quiet; "$TOOLS/qscp" build/x86_64/* "$TDIR/" 2>&1 | quiet; }
run()    { "$TOOLS/qssh" "cd $TDIR && $1" 2>&1 | quiet; }
case "$1" in
  build) build ;;
  deploy) deploy ;;
  run) run "$2" ;;
  all) build && deploy && run "${2:-true}" ;;
  *) echo "usage: $0 build|deploy|run CMD|all [CMD]"; exit 2 ;;
esac
