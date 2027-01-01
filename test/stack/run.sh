#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds the packet process and the test program and runs every case.
# The measured ones run alone, the ones that mostly wait run side by side.
cd "$(dirname "$0")"
sh build.sh || exit 1
(cd harness && CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=target cargo build --release -q) || exit 1
t=harness/target/release/stacktest.exe
mkdir -p out
fail=0
one() { timeout 150 $t ./pump.exe "$1" > "out/$1.txt" 2>&1 || { echo "FAIL $1"; return 1; }; }
for c in basic segments halfclose bulk many short orphan; do one $c || fail=1; cat out/$c.txt; done
for c in udpfull udp refused slow loss wrap flood quiet fuzz; do one $c & echo "$! $c" >> out/pids; done
for p in $(cut -d' ' -f1 out/pids); do wait $p || fail=1; done
rm out/pids
for c in udpfull udp refused slow loss wrap flood quiet fuzz; do cat out/$c.txt; done
# Through dev.kry's adapter path, with a stand-in whose ring is often full.
for c in basic bulk halfclose slow wrap; do
    echo "full ring: $c"
    FULL=1 timeout 150 $t ./pump.exe $c > out/full-$c.txt 2>&1 || { echo "FAIL full $c"; fail=1; }
    cat out/full-$c.txt
done
echo "rights"
python rights_test.py || fail=1
if [ $fail = 0 ]; then echo "ALL PASSED"; else echo "SOMETHING FAILED"; exit 1; fi
