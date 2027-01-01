#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds the packet process with the stand-in for wintun.kry.
set -e
cd "$(dirname "$0")"
cp ../../src/mem.kry ../../src/dev.kry ../../src/stack.kry ../../src/pump.kry pump/src/
cp stub/wintun.kry pump/src/
${KRYOS:-../../kryos/bin/kryos.exe} build pump -o pump.exe
# the same hardening in a small program that can try things afterwards
mkdir -p probe/src
cp ../../src/mem.kry ../../src/dev.kry ../../src/stack.kry ../../src/pump.kry ../../src/win.kry stub/wintun.kry probe/src/
${KRYOS:-../../kryos/bin/kryos.exe} build probe -o probe.exe
