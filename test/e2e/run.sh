#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The whole program, end to end, on this PC without administrator rights.
# Nothing real is changed: data in test/e2e/build, registry under
# HKCU\Software\knet-test. About five minutes; uses the internet, and Edge as
# somebody's browser.
#   sh run.sh             package, then whole, between, speed, laptop
#   sh run.sh --no-build  use dist/knet as it is
# KNET_TEST_KEY: a branch of the registry of its own, to run it beside test/app.
cd "$(dirname "$0")" || exit 1
if [ "$1" != --no-build ]; then
    (cd ../.. && sh package.sh) || exit 1
fi
CARGO_BUILD_JOBS=4 cargo build -q --release --locked --manifest-path harness/Cargo.toml || exit 1
mkdir -p build
rc=0
for t in whole between speed laptop; do
    echo "== $t"
    timeout 1500 python -u $t.py > build/$t.log 2>&1
    r=$?
    grep -v "^ok" build/$t.log
    echo "== $t: exit $r, $(grep -c '^ok' build/$t.log) ok, $(grep -c '^FAIL' build/$t.log) failed"
    [ $r = 0 ] || rc=1
done
[ $rc = 0 ] && echo "PASSED: whole, between, speed, laptop" || echo "FAILED: see test/e2e/build/*.log"
exit $rc
