#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds two servers from src/: real.exe as it ships, loop.exe with 127.77/16 as the internet.
set -eu
cd "$(dirname "$0")"
for v in real loop; do
    mkdir -p out/$v/src
    printf '[package]\nname = "knet"\nversion = "1.0.0"\n' > out/$v/kryos.toml
    for m in mem addr wire dns inner nslook server; do cp ../../src/$m.kry out/$v/src/; done
    cp ../../linux/server/src/main.kry out/$v/src/
done
python -I ../common/patch_addr.py out/loop/src/addr.kry
"${KRYOS:-../../kryos/bin/kryos.exe}" build out/real -o out/real.exe
"${KRYOS:-../../kryos/bin/kryos.exe}" build out/loop -o out/loop.exe
