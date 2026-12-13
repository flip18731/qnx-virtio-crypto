# SPDX-License-Identifier: Apache-2.0
# Validate one complete vcsecoc score in the five-case demo. A zero error
# count alone also occurs on empty or partial captures. Keep the general
# purpose vcsecoc score command independent of this scenario.
BEGIN {
    if (expected !~ /^[1-9][0-9]*$/ || expected > 4096) exit 2
}
{
    sub(/\r$/, "")
    gsub(/\033\[[0-9;]*m/, "")
}
/^---- score .* ----$/ { header++; next }
/^frames sent by ECU A +: [0-9]+, received: [0-9]+$/ {
    tx++; sent=$7+0; seen=$9+0; next
}
/^genuine frames accepted +: [0-9]+ \/ [0-9]+$/ {
    ok++; accepted=$5; total=$7; next
}
/^genuine frames dropped +: [0-9]+ +\(device unavailable: fail closed\)$/ {
    drop++; lost=$5; next
}
/^attack frames rejected +: 5 \/ 5$/ { attacks++; next }
/^wrong verdicts +: 0$/ { wrong++; next }
NF { unexpected++ }
END {
    if (header != 1 || tx != 1 || ok != 1 || drop != 1 || attacks != 1 ||
        wrong != 1 || unexpected || sent != expected || seen != expected ||
        total != expected || accepted < 2 || lost < 1 || accepted+lost != expected)
        exit 1
}
