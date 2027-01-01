#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# "kryos build --release" on Windows with zig's clang, without installing LLVM.
# Run "sh setup.sh" once first.
#
#   linux/llvm-windows.sh <project folder or .kry file> <out.exe>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -W)
knet=${here%/linux}
tools=$(cygpath -m "${KNET_TOOLS:-$knet/.tools}")
kryos=$(cygpath -m "${KRYOS:-$knet/kryos/bin/kryos.exe}")
lib=$(dirname "$(dirname "$kryos")")/lib
export ZIG=$tools/zig/ziglang/zig.exe LLVM_PATH=$tools/zig/bin
export ZIG_GLOBAL_CACHE_DIR=$tools/zig-cache ZIG_LOCAL_CACHE_DIR=$tools/zig-cache
export KRYOS_STDLIB_NATIVE_LIB=$lib/kryos_stdlib_native.lib
export KRYOS_RT_LIB=$lib/kryos_rt.lib
[ -f "$ZIG" ] && [ -f "$LLVM_PATH/clang.exe" ] && [ -f "$kryos" ] && [ -f "$KRYOS_RT_LIB" ] || { echo "Run 'sh setup.sh' first." >&2; exit 1; }
[ $# = 2 ] || { echo "usage: linux/llvm-windows.sh <project or file> <out.exe>" >&2; exit 1; }
"$kryos" build "$1" --release -o "$2"
