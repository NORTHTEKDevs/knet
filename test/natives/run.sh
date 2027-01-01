#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The runtime functions knet adds to Kryos's, each declared once and called once. Builds in out/.
cd "$(dirname "$0")" || exit 1
mkdir -p out
cp ../../src/mem.kry src/ || exit 1
"${KRYOS:-../../kryos/bin/kryos.exe}" build . -o out/natives.exe || exit 1
./out/natives.exe
