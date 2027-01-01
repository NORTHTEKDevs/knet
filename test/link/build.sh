#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds everything in src/ around the test main in a scratch copy.
set -e
cd "$(dirname "$0")"
rm -rf work
mkdir -p work/src
cp ../../src/*.kry work/src/
cp src/*.kry work/src/
for f in $STUB; do cp "stub/$f" work/src/; done
python -I ../common/patch_addr.py work/src/addr.kry
printf '[package]\nname = "linktest"\nversion = "0.1.0"\n' > work/kryos.toml
cp ../../src/mem.kry ../../src/dev.kry ../../src/stack.kry ../../src/pump.kry ../stack/stub/wintun.kry pumpbuild/src/
${KRYOS:-../../kryos/bin/kryos.exe} build pumpbuild -o pump.exe
${KRYOS:-../../kryos/bin/kryos.exe} build work -o ${OUT:-linktest.exe}
