#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds the tests against the current sources and runs them.
# usage: sh run.sh [rules|extra|speed|dns|fuzz|all]
# Nothing downloaded is needed: the big hosts list is made here. When the list knet comes with
# is there (setup.sh puts it into the tool folder), it is read too.
set -e
cd "$(dirname "$0")"
mkdir -p build
python -I -c "open('build/big-hosts.txt', 'w', newline='\n').write(''.join('0.0.0.0 t%d.ads-%d.example\n' % (i % 7, i) for i in range(300500)))"
real=$(cygpath -u "${KNET_TOOLS:-../../.tools}")/trackers/adguard-dns-filter.txt
rm -f build/real-filter.txt build/real-hosts.txt
if [ -f "$real" ]; then cp "$real" build/real-filter.txt; fi
cp ../../src/mem.kry ../../src/rules.kry ../../src/dns.kry src/
"${KRYOS:-../../kryos/bin/kryos.exe}" build . -o tests.exe
./tests.exe "${1:-all}"
