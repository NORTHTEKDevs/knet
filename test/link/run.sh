#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Everything about src/link.kry, without rights. "sh run.sh 2000" adds 2,000
# flows in a row (only when no other long test runs).
cd "$(dirname "$0")"
sh build.sh || exit 1
STUB="pool.kry flow.kry" OUT=linkdns.exe sh build.sh || exit 1
# build.sh leaves the last build's copy of the sources; the programs stay
(cd harness && CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=target cargo build --release -q --locked) || exit 1
fail=0
for t in helper_test dns_test strangers_test around_test; do
    echo "== $t"; timeout 200 python $t.py || fail=1
done
echo "== path_test"; timeout 1500 python path_test.py $1 || fail=1
[ $fail = 0 ] && echo "ALL OF LINK PASSED" || { echo "SOMETHING FAILED"; exit 1; }
