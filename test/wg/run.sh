#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The WireGuard core: runtime/src/wg.rs, src/wg.kry. No rights, no adapter; only
# 127.0.0.1. test/wg/run.sh [--speed] [--errors]
#
# The other end is BoringTun 0.7.1 from crates.io, built once into
# .tools/wg-boringtun (the first build downloads its crates).
set -euo pipefail
unset MSYS_NO_PATHCONV
here=$(cd "$(dirname "$0")" && pwd -W)
root=${here%/test/wg}
export CARGO_BUILD_JOBS=2

tools=$(cygpath -m "${KNET_TOOLS:-$root/.tools}")

# the Rust tests of runtime/src/wg.rs and runtime/src/window.rs, in the Kryos source the libraries are built
# from (setup.sh makes it). A file of runtime/ that differs from the one there is copied over it.
rt=${KNET_RT:-$tools/kryos-src/compiler}
if [ -f "$rt/crates/kryos-stdlib-native/src/wg.rs" ]; then
    for f in wg.rs window.rs; do
        cmp -s "$root/runtime/src/$f" "$rt/crates/kryos-stdlib-native/src/$f" || cp "$root/runtime/src/$f" "$rt/crates/kryos-stdlib-native/src/$f"
    done
    (cd "$rt" && CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$tools/target-rt} cargo test --release -q -p kryos-stdlib-native --lib -- wg:: window:: 2>&1 | grep -E "test result|^error|panicked")
else
    echo "skip the unit tests of runtime/src/wg.rs: no Kryos source at $rt (run setup.sh, or set KNET_RT)"
fi

mkdir -p "$tools/wg-boringtun/cargo-home"
(
    export CARGO_HOME=$tools/wg-boringtun/cargo-home CARGO_TARGET_DIR=$tools/wg-boringtun/target
    cd "$here/peer"
    cargo build --release --locked -q
)

mkdir -p "$here/src"
cp "$root/src/wg.kry" "$root/src/mem.kry" "$root/src/addr.kry" "$here/src/"
(cd "$here" && "${KRYOS:-$root/kryos/bin/kryos.exe}" build . -o wgtest.exe)
python -I "$here/run.py" "$here/wgtest.exe" "$tools/wg-boringtun/target/release/wgpeer.exe" "$@"
