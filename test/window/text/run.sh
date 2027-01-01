#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Text widths against Edge's. Needs recordings (test/window/ref/record.py).
cd "$(dirname "$0")" || exit 1
for m in mem doc json win gfx; do cp "../../../src/$m.kry" src/ || exit 1; done
"${KRYOS:-../../../kryos/bin/kryos.exe}" build . -o text.exe || exit 1
python -I text.py "$@"
