#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds the test program: far.kry as an object file, then the harness.
#   build.sh [far.kry]
set -euo pipefail
unset MSYS_NO_PATHCONV
here=$(cd "$(dirname "$0")" && pwd -W)
far=$(cygpath -m "$(realpath "${1:-$here/../../src/far.kry}")")
mkdir -p "$here/out"
if ! cmp -s "$far" "$here/out/far.obj.d/src/far.kry" || [ ! -f "$here/out/far.obj" ]; then "$here/object.sh" "$far" "$here/out/far.obj"; fi
export CARGO_TARGET_DIR=$here/out/target CARGO_BUILD_JOBS=4 FAR_OBJ=$here/out/far.obj
cd "$here/harness"
cargo build --release --locked -q 2> "$here/out/cargo.txt" || { cat "$here/out/cargo.txt"; exit 1; }
cp "$here/out/target/release/fartest.exe" "$here/out/fartest.exe"
