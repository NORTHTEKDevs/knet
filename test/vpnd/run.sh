#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The pretend VPN service by itself, before anything is tested with it. Needs no rights, and
# nothing leaves loopback. test/vpnd/run.sh [test file ...]
#
# The first build takes a few minutes and fetches crates from crates.io, later ones a second.
set -euo pipefail
unset MSYS_NO_PATHCONV
here=$(cd "$(dirname "$0")" && pwd -W)
tools=$(cygpath -m "${KNET_TOOLS:-$here/../../.tools}")
export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=${VPND_TARGET:-$tools/target-vpnd}
cd "$here"
cargo build --release -q --locked
cargo test --release -q --locked 2>&1 | grep "test result"
export VPND_EXE=$CARGO_TARGET_DIR/release/vpnd.exe
bad=0
if [ $# -eq 0 ]; then set -- wg_test.py ovpn_test.py trouble_test.py; fi
for test in "$@"; do
    python -u "$test" || bad=1
done
[ $bad -eq 0 ] && echo "PASSED: vpnd" || echo "FAILED: vpnd"
exit $bad
