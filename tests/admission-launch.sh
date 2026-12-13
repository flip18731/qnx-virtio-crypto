#!/bin/ksh
# SPDX-License-Identifier: Apache-2.0
# This executable is the test supervisor's private driver launcher.
# Its last argument is always the index appended by the supervisor.
for index in "$@"; do :; done
if [ "$index" = 0 ] && [ ! -f first.used ] && [ "$SCENARIO" != none ]; then
    echo first > first.used || exit 1
    export VC_LAB_CASE=lost-reply
    exec /proc/boot/vc-fault "$@"
fi
if [ "$index" = 1 ] && [ "$SCENARIO" = wrong ]; then
    export VC_LAB_CASE=bad-answer
    exec /proc/boot/vc-fault "$@"
fi
exec /tmp/vc/devc-vcrypto "$@"
