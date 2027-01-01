#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Only the sentences of the tools, without any network: sh words.sh. run.sh checks them too.
cd "$(dirname "$0")" || exit 1
K="$(cygpath -m "${KRYOS:-$PWD/../../kryos/bin/kryos.exe}")"
rm -rf build && mkdir -p build/src
cp ../../kryos.toml build/
cp ../../src/*.kry build/src/
cp main.kry build/src/main.kry
cp stubs/*.kry build/src/
(cd build && "$K" build . -o t.exe) || exit 1
build/t.exe words
