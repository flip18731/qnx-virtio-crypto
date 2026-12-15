#!/bin/bash
# Developer loop: build on the host, deploy to the QNX target, run a command there.
#   scripts/dev.sh build | deploy | run "<cmd on target>" | all ["<cmd>"] | devcrypto
# Configuration: see scripts/env.sh (QNX_SDP, QNX_SSH_*, TARGET_DIR).
set -e -o pipefail
cd "$(dirname "$0")/.."
. scripts/env.sh
# Cygwin-based SDP tools on Windows-on-ARM print harmless FAST_CWD warnings
quiet() { grep --line-buffered -v -e 'Cygwin WARNING' -e 'FAST_CWD' -e 'older Cygwin' -e 'cygwin.com' -e 'problem persists' -e '^[[:space:]]*$' || true; }
T=$TARGET_DIR
# target CPU: x86_64 (default) or aarch64le, e.g. ARCH=aarch64le QNX_SSH_PORT=2223 scripts/dev.sh all
ARCH=${ARCH:-x86_64}
build()  { make ARCH=$ARCH 2>&1 | quiet; }
deploy() {
    # stop a running supervisor/driver first: a running binary can't be overwritten
    # (nor can the plugin a devcrypto process has loaded, or a vctop someone left open)
    # (every supervisor, not only the one in supervise.pid: one that is waiting between two
    # restarts handles a signal late, and would start the half-copied binary)
    qssh "[ -f $T/supervise.pid ] && kill \$(cat $T/supervise.pid) 2>/dev/null
          pidin -f aA | grep vcrypto-supervise | grep -v grep | while read p x; do kill -9 \$p 2>/dev/null; done
          slay -f devc-vcrypto >/dev/null 2>&1
          pidin -f aA | grep devcrypto-vcrypto.so | grep -v grep | while read p x; do kill \$p; done
          slay -f vctop >/dev/null 2>&1; slay -f vcguard >/dev/null 2>&1; sleep 0.3
          rm -f $T/supervise.pid $T/devc-vcrypto $T/devcrypto-vcrypto.so $T/vctop $T/vcguard; mkdir -p $T" 2>&1 | quiet
    qscp build/$ARCH/* qcrypto.conf scripts/vcrypto-supervise.sh "root@$QNX_SSH_HOST:$T/" 2>&1 | quiet
    qssh "chmod +x $T/devc-vcrypto $T/vctest $T/vcdemo $T/vcadv $T/vccombo $T/vcfuzz $T/vcota $T/vcguard $T/vcabuse $T/vcbench $T/vcsecoc $T/vcdevcr $T/vctop $T/vcrypto-supervise.sh"
}
# QNX's /dev/crypto service, its software plugin, the ioctl shim and the OpenSSL engine
# come from your SDP: they are not in the stock QEMU image and not in this repository
devcrypto() {
    local S=$QNX_TARGET/$ARCH
    qssh "mkdir -p $T/engines"
    qscp "$S/bin/devcrypto" "$S/lib/dll/devcr-openssl.so" "$S/lib/libdevcr-ioctl.so.1" "root@$QNX_SSH_HOST:$T/" 2>&1 | quiet
    qscp "$S/usr/lib/engines-3/devcrypto.so" "root@$QNX_SSH_HOST:$T/engines/" 2>&1 | quiet
    qssh "chmod +x $T/devcrypto"
}
# ';' not '&&': a command list in $1 that ends in '&' must not take the cd with it
run()    { qssh "cd $T || exit 1; export LD_LIBRARY_PATH=$T:\$LD_LIBRARY_PATH QCRYPTO_CONF=$T/qcrypto.conf; $1" 2>&1 | quiet; }
case "$1" in
  build) build ;;
  deploy) deploy ;;
  run) run "$2" ;;
  all) build && deploy && run "${2:-true}" ;;
  devcrypto) devcrypto ;;
  *) echo "usage: $0 build|deploy|run CMD|all [CMD]|devcrypto"; exit 2 ;;
esac
