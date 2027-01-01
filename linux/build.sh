#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds a Kryos program for Linux x86-64 on Windows: one static file that runs on any
# distribution, with what "sh setup.sh" made. The quick build (not optimised by LLVM), for tests;
# the server that ships is built by linux/server/build.sh.
#
#   linux/build.sh [project folder or .kry file] [output file]
#
# Defaults: the knet project and linux/out/server/knet. When the output lies in a folder named
# "server", install.sh and uninstall.sh are put beside it: that folder is what goes to the server
# (the program looks for it as "server" beside knet.exe).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd -W)
knet=${here%/linux}
tools=$(cygpath -m "${KNET_TOOLS:-$knet/.tools}")
kryos=$(cygpath -m "${KRYOS:-$knet/kryos/bin/kryos.exe}")
target=x86_64-unknown-linux-musl
project=${1:-$knet}
out=${2:-$here/out/server/knet}
zig=$tools/zig/ziglang/zig.exe
lib=$(dirname "$(dirname "$kryos")")/lib/libkryos_stdlib_native.a
[ -f "$zig" ] && [ -f "$kryos" ] && [ -f "$lib" ] || { echo "Run 'sh setup.sh' first." >&2; exit 1; }

mkdir -p "$(dirname "$out")"
rm -f "$out"
ZIG_GLOBAL_CACHE_DIR=$tools/zig-cache ZIG_LOCAL_CACHE_DIR=$tools/zig-cache \
KRYOS_ZIG=$zig KRYOS_STDLIB_NATIVE_LIB=$lib \
    "$kryos" build "$project" --target $target -o "$out"
rm -f "$out.o"

# it must be a static Linux program
python -I - "$out" <<'PY'
import struct, sys
d = open(sys.argv[1], "rb").read()
ok = d[:4] == b"\x7fELF" and struct.unpack_from("<H", d, 18)[0] == 62
if ok:
    off, size, count = struct.unpack_from("<Q", d, 32)[0], *struct.unpack_from("<HH", d, 54)
    ok = all(struct.unpack_from("<I", d, off + i * size)[0] != 3 for i in range(count))
if not ok:
    sys.exit("The result is not a static Linux x86-64 program.")
print("Built %s, %d KB, static." % (sys.argv[1], len(d) // 1024))
PY
if [ "$(basename "$(dirname "$out")")" = server ]; then
    for f in install.sh uninstall.sh; do tr -d '\r' < "$here/$f" > "$(dirname "$out")/$f"; done
fi
