#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The test program from the sources in src/, with 127.77.0.0/16 as the internet.
cd "$(dirname "$0")" || exit 1
rm -rf src && mkdir -p src && cp ../../src/*.kry src/ && cp harness.kry src/main.kry
python -I ../common/patch_addr.py src/addr.kry || exit 1
"${KRYOS:-../../kryos/bin/kryos.exe}" build . -o harness.exe
