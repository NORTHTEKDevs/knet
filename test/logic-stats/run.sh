#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Copies the module in, builds and runs the test. Exit 0 only when all passed.
cd "$(dirname "$0")" || exit 1
cp ../../src/mem.kry ../../src/stats.kry src/ || exit 1
"${KRYOS:-../../kryos/bin/kryos.exe}" build . -o stats-test.exe || exit 1
timeout 120 ./stats-test.exe
