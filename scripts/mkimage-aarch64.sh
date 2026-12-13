#!/bin/bash
# Build the AArch64 QEMU "virt" image used to test vcrypto-qnx on ARM (docs/AARCH64.md).
#   scripts/mkimage-aarch64.sh <image dir> [extra mkqnximage options]
# MKQNXIMAGE selects the mkqnximage to run (default: mkqnximage from the SDP on PATH).
# The image boots from its IFS alone: driver, tests and demo tools are inside it and a
# RAM disk provides /tmp/vc. Start it with scripts/start-qemu-aarch64.ps1 (Windows) or the
# QEMU command line in docs/AARCH64.md, then drive it over the serial console.
set -e -o pipefail
[ -n "$1" ] || { echo "usage: $0 <image dir> [mkqnximage options]"; exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
img=$1; shift
. "$repo/scripts/env.sh"
make -C "$repo" ARCH=aarch64le >/dev/null
mpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
mkdir -p "$img/local/snippets"
sed -e "s|@BUILD@|$(mpath "$repo/build/aarch64le")|g" -e "s|@REPO@|$(mpath "$repo")|g" \
    "$repo/config/aarch64/ifs_files.custom.in" > "$img/local/snippets/ifs_files.custom"
if [ "${VCRYPTO_ADMISSION_LAB:-0}" = 1 ]; then
    make -C "$repo" ARCH=aarch64le admission-tests
    cat >> "$img/local/snippets/ifs_files.custom" <<EOF

[perms=0755] vc-fault=$(mpath "$repo/build/admission/aarch64le")/vc-fault
[perms=0755] vc-stream=$(mpath "$repo/build/admission/aarch64le")/vc-stream
[perms=0755] vc-stage-fault=$(mpath "$repo/build/admission/aarch64le")/vc-stage-fault
[perms=0755] resilience-guest.sh=$(mpath "$repo/tests")/resilience-guest.sh
[perms=0755] strategy-guest.sh=$(mpath "$repo/tests")/strategy-guest.sh
[perms=0755] hang-guest.sh=$(mpath "$repo/tests")/hang-guest.sh
[perms=0755] admission-guest.sh=$(mpath "$repo/tests")/admission-guest.sh
[perms=0755] admission-launch.sh=$(mpath "$repo/tests")/admission-launch.sh
EOF
fi
cp "$repo/config/aarch64/ifs_start.custom" "$img/local/snippets/ifs_start.custom"
cd "$img"
rm -rf output/option_files          # mkqnximage caches snippets here
${MKQNXIMAGE:-mkqnximage} --type=qemu --arch=aarch64le --hostname=qnxarm --noprompt "$@"
echo "image: $(mpath "$PWD")/output/ifs.bin"
