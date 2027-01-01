#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds servicetest.exe from the modules in src/ and the test main.
set -e
cd "$(dirname "$0")"
rm -rf work
mkdir -p work/src
cp ../../src/mem.kry ../../src/win.kry ../../src/netcfg.kry ../../src/wintun.kry ../../src/guard.kry ../../src/helper.kry ../../src/service.kry work/src/
cp src/main.kry work/src/
cp kryos.toml work/
CARGO_BUILD_JOBS=3 ${KRYOS:-../../kryos/bin/kryos.exe} build work -o out.exe
mkdir -p out && mv out.exe out/servicetest.exe
