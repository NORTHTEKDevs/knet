#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Style and layout (src/look.kry, src/lay.kry) against what Edge had.
#   run.sh [folder with the recorded states] [check.py arguments]
cd "$(dirname "$0")" || exit 1
for m in mem json win doc store gfx look lay; do cp "../../../src/$m.kry" src/ || exit 1; done
mkdir -p out
"${KRYOS:-../../../kryos/bin/kryos.exe}" build . -o out/box.exe || exit 1
python -I check.py out/box.exe "$@"
