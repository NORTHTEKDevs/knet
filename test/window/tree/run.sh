#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The views (src/v_*.kry) against what the old page showed for every recorded state.
#   sh test/window/tree/run.sh [folder with the recorded states] [part of a name]
# Besides, by hand:
#   node mutate.mjs <recorded states> work/mut 2000 1 && python -I compare.py ./tree.exe work/mut
#   ./tree.exe broken
#   python -I big.py <a recorded state> <page> > work/big.case && ./tree.exe bench work/big.case
cd "$(dirname "$0")" || exit 1
for f in ../../../src/*.kry; do
    [ "$(basename "$f")" = main.kry ] || cp "$f" src/ || exit 1
done
"${KRYOS:-../../../kryos/bin/kryos.exe}" build . -o tree.exe || exit 1
python -I compare.py ./tree.exe "${1:-../ref/out}" "${2:-}"
