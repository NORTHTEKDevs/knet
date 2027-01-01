#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds knet's window without a place on the screen (src/drive.kry), for tests.
#   sh test/window/pane/run.sh         out/drive.exe, in ten seconds
#   sh test/window/pane/run.sh fast    out/drive-fast.exe, optimised like the program itself
# test/window/page/knetpage.py takes the newer one, or the one KNET_DRIVE names.
cd "$(dirname "$0")" || exit 1
mkdir -p out src
for m in ../../../src/*.kry; do
    n=$(basename "$m")
    [ "$n" = main.kry ] || cp "$m" src/ || exit 1
done
[ "$1" = fast ] || exec "${KRYOS:-../../../kryos/bin/kryos.exe}" build . -o out/drive.exe
cd ../../.. && exec bash linux/llvm-windows.sh "$(pwd -W)/test/window/pane" "$(pwd -W)/test/window/pane/out/drive-fast.exe"
