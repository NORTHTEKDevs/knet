#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# far.kry as an object file for the test program (harness): the compiler's own
# LLVM text with the functions of far.kry made visible, then zig's clang.
#   object.sh <far.kry> <out.obj>
set -euo pipefail
unset MSYS_NO_PATHCONV
here=$(cd "$(dirname "$0")" && pwd -W)
knet=$(cd "$here/../.." && pwd -W)
tools=${KNET_TOOLS:-$knet/.tools}
tools=$(cygpath -m "$tools")
export ZIG=$tools/zig/ziglang/zig.exe LLVM_PATH=$tools/zig/bin
export KRYOS_STDLIB_NATIVE_LIB=$knet/kryos/lib/kryos_stdlib_native.lib
export KRYOS_RT_LIB=$knet/kryos/lib/kryos_rt.lib
far=$(cygpath -m "$(realpath "$1")") out=$(cygpath -m "$2")
work=$out.d
rm -rf "$work" && mkdir -p "$work/src"
cp "$far" "$work/src/far.kry"
cp "$knet/src/mem.kry" "$here/unit/main.kry" "$work/src/"
printf '[package]\nname = "unit"\nversion = "0.1.0"\n' > "$work/kryos.toml"
(cd "$work" && "$tools/target-cross/release/kryos.exe" build . --release --emit-llvm -o unit.ll > build.txt 2>&1) || { cat "$work/build.txt"; exit 1; }
python - "$work/unit.ll" "$work/far.ll" <<'PY'
import re, sys
s = open(sys.argv[1], encoding='utf-8').read()
s, n = re.subn(r'define internal (\S+) @(far_\w+)\(', r'define \1 @\2(', s)
s = s.replace('define i32 @main()', 'define internal i32 @kry_main()')
assert n > 50, n
open(sys.argv[2], 'w', encoding='utf-8', newline='\n').write(s)
PY
"$ZIG" clang --target=x86_64-pc-windows-msvc -O2 -Wno-override-module -c "$work/far.ll" -o "$out"
