#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# What knet paints against what Edge painted, for states recorded with pictures:
#   python test/window/ref/record.py --only home-free-1180 --out <folder> --pictures 1.25
#   sh test/window/draw/run.sh <folder> [part of a name ...]
cd "$(dirname "$0")" || exit 1
for m in mem json win doc store gfx look lay draw; do cp "../../../src/$m.kry" src/ || exit 1; done
mkdir -p out
"${KRYOS:-../../../kryos/bin/kryos.exe}" build . -o out/draw.exe || exit 1
python draw.py "$@"
