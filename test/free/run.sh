#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Tests of free.kry: the lists of the free servers, and picking one. About a minute.
#   sh run.sh                      everything
#   sh run.sh pick volunteers      some sections
#   REAL=<folder> sh run.sh lists  also with real answers: eip-service.json.riseup,
#                                  riseup-cert.pem, riseup-ca.crt, vpngate.csv
# Nothing leaves this PC. Builds in build/, never next to the sources.
cd "$(dirname "$0")" || exit 1
K="$(cygpath -m "${KRYOS:-$PWD/../../kryos/bin/kryos.exe}")"
rm -rf build && mkdir -p build/src build/off/src
cp ../../kryos.toml build/
cp ../../kryos.toml build/off/
cp ../../src/*.kry build/src/
cp main.kry build/src/
cp build/src/*.kry build/off/src/
# the same program on a PC that has no way out
sed -i 's/^fn around_source(dest: i64, out: i64) -> bool {/&\n    if dest != 0 { return false }/' build/off/src/around.kry
sed -i 's/^fn web_resolve(host: str, out: i64, max: i64) -> i64 {/&\n    if max > 0 { return 0 }/' build/off/src/web.kry
[ "$(grep -c 'if dest != 0 { return false }' build/off/src/around.kry)$(grep -c 'if max > 0 { return 0 }' build/off/src/web.kry)" = 11 ] || { echo "FAIL the offline build has no place for its lines"; exit 1; }
(cd build/off && "$K" build . -o ../offline.exe) &
(cd build && "$K" build . -o free.exe)
wait
[ -f build/free.exe ] && [ -f build/offline.exe ] || exit 1
python -u free_test.py ${REAL:+--real "$REAL"} "$@"
