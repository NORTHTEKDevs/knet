#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# All tests of the program. KNET_RELEASE=1 tests the optimised build; KNET_TESTS="page window" only these.
# Four lanes side by side, each test with a branch of the registry of its own. Those that play an
# internet have one each: chain on 127.77.x, free on 127.78.x, ways on 127.79.x, barred on 127.80.x.
# What a test printed is in build/logs/<test>.log.
cd "$(dirname "$0")" || exit 1
python -u build.py || exit 1
[ -n "$KNET_DRIVE" ] || sh ../window/pane/run.sh || exit 1    # knet's window for the test "page"
logs=build/logs
mkdir -p $logs
rm -f $logs/bad
lane() {
    for t in "$@"; do
        began=$(date +%s)
        case $t in free) net=78 ;; ways) net=79 ;; barred) net=80 ;; *) net=77 ;; esac
        KNET_TEST_NET=$net KNET_TEST_KEY=$(basename "$(cd ../.. && pwd)")-$t timeout 1500 python -u ${t}_test.py > $logs/$t.log 2>&1
        r=$?
        echo "$t exit $r ok=$(grep -c '^ok' $logs/$t.log) fail=$(grep -c '^FAIL' $logs/$t.log) in $(($(date +%s) - began)) s"
        [ $r = 0 ] || { touch $logs/bad; grep -v '^ok' $logs/$t.log | tail -15; }
    done
}
if [ -n "$KNET_TESTS" ]; then
    lane $KNET_TESTS
else
    # about as long as each other
    lane protect browsers decisions walk &
    lane free again page &
    lane switch ways robust pause &
    lane api network chain barred window everything &
    wait
fi
[ ! -e $logs/bad ]
