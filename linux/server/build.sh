#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds the Linux server program: one static file, optimised by LLVM (zig's clang). This is
# what goes to the server, with install.sh and uninstall.sh beside it. Its sources are
# src/main.kry here and some modules of the knet program; they are put together under .tools,
# so the source tree is left alone. Run "sh setup.sh" once first.
#
#   linux/server/build.sh [output file]      (default: linux/out/server/knet)
set -eu
modules="mem addr wire dns inner nslook server"
here=$(cd "$(dirname "$0")" && pwd -W)
knet=${here%/linux/server}
tools=$(cygpath -m "${KNET_TOOLS:-$knet/.tools}")
kryos=$(cygpath -m "${KRYOS:-$knet/kryos/bin/kryos.exe}")
out=${1:-$knet/linux/out/server/knet}
zig=$tools/zig/ziglang/zig.exe
lib=$(dirname "$(dirname "$kryos")")/lib/libkryos_stdlib_native.a
[ -f "$zig" ] && [ -f "$tools/zig/bin/clang.exe" ] && [ -f "$kryos" ] && [ -f "$lib" ] || { echo "Run 'sh setup.sh' first." >&2; exit 1; }

work=$tools/server-build
rm -rf "$tools/server-build"
mkdir -p "$work/src" "$(dirname "$out")"
cp "$here/kryos.toml" "$work/"
cp "$here/src/main.kry" "$work/src/"
for m in $modules; do cp "$knet/src/$m.kry" "$work/src/$m.kry"; done
rm -f "$out"
ZIG_GLOBAL_CACHE_DIR=$tools/zig-cache ZIG_LOCAL_CACHE_DIR=$tools/zig-cache \
ZIG=$zig KRYOS_ZIG=$zig LLVM_PATH=$tools/zig/bin KRYOS_STDLIB_NATIVE_LIB=$lib \
    "$kryos" build "$work" --release --target x86_64-unknown-linux-musl -o "$out"
rm -f "$out.o"
[ -f "$out" ] || { echo "No program was made." >&2; exit 1; }
for f in install.sh uninstall.sh; do tr -d '\r' < "$knet/linux/$f" > "$(dirname "$out")/$f"; done
echo "Optimised: $out, $(($(wc -c < "$out") / 1024)) KB."
