#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# src/mem.kry: bytes, text, shared slots and locks. Builds in out/.
cd "$(dirname "$0")" || exit 1
mkdir -p out
cp ../../src/mem.kry src/ || exit 1
"${KRYOS:-../../kryos/bin/kryos.exe}" build . -o out/mem.exe || exit 1
./out/mem.exe
