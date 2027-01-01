#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The page tree and the window's own state (src/doc.kry, src/store.kry).
cd "$(dirname "$0")" || exit 1
for m in mem json doc store; do cp "../../../src/$m.kry" src/ || exit 1; done
"${KRYOS:-../../../kryos/bin/kryos.exe}" build . -o base.exe || exit 1
./base.exe
