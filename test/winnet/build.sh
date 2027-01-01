#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Copies the modules into this project and builds winnet.exe.
cd "$(dirname "$0")" || exit 1
cp ../../src/mem.kry ../../src/win.kry ../../src/netcfg.kry ../../src/wintun.kry ../../src/guard.kry ../../src/helper.kry ../../src/service.kry src/
# the test must never signal a real helper
sed -i 's/HELPER_NS_NAME), 64, "knet")/HELPER_NS_NAME), 64, "knet-test")/' src/helper.kry
grep -q 'HELPER_NS_NAME), 64, "knet-test")' src/helper.kry || exit 1
cp stand_real.kry src/stand.kry
CARGO_BUILD_JOBS=3 "${KRYOS:-../../kryos/bin/kryos.exe}" build . -o winnet.exe
