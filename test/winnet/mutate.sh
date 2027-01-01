#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Proves the tests can fail: breaks a copy of the code in several ways and expects
# each to be caught. The real sources are never touched.
cd "$(dirname "$0")" || exit 1
kryos=${KRYOS:-$(cygpath -m "$PWD/../../kryos/bin/kryos.exe")}
[ -f out/rust_layout.txt ] || { echo "Run sh run.sh first: it writes out/rust_layout.txt and out/rust_bytes.txt."; exit 1; }
rm -rf mut && mkdir -p mut && cp -r src kryos.toml mut/
run() { # name, file, python replacement
    cp src/*.kry mut/src/
    python - "mut/src/$2" "$3" "$4" <<'PY'
import sys
p, a, b = sys.argv[1:4]
s = open(p, encoding="utf-8").read()
assert a in s, "mutation text not found"
open(p, "w", encoding="utf-8").write(s.replace(a, b, 1))
PY
    (cd mut && CARGO_BUILD_JOBS=3 "$kryos" build . -o m.exe) >/dev/null 2>&1 || { echo "$1: did not build"; return; }
    case $1 in
        layout) if mut/m.exe layout | tr -d '\r' | diff -q - out/rust_layout.txt >/dev/null; then echo "$1: NOT caught"; else echo "$1: caught"; fi ;;
        bytes) if mut/m.exe bytes | tr -d '\r' | diff -q - out/rust_bytes.txt >/dev/null; then echo "$1: NOT caught"; else echo "$1: caught"; fi ;;
        *) mut/m.exe plan > mut/plan.txt; if python check.py mut/plan.txt >mut/check.txt; then echo "$1: NOT caught"; else echo "$1: caught ($(tail -1 mut/check.txt))"; fi ;;
    esac
}
run default-routes-before-pump helper.kry "    // 4: the packet process, then everything goes its way" "    helper_mark(HELPER_D_DEFAULT)
    helper_default_routes(true)"
run block-removed-first helper.kry "    let mut ok = true
    if" "    let mut ok = true
    guard_close()
    if"
run dns-not-undone helper.kry "if helper_did(HELPER_D_DNS) and helper_dns(false) != 0 { ok = false }" ""
run no-block-all guard.kry "out = push(out, guard_one(l, true, 2, \"knet block everything\", []))" ""
run layout guard.kry "let GUARD_FILTER_ACTION: i64 = 128" "let GUARD_FILTER_ACTION: i64 = 132"
run bytes guard.kry "let GUARD_SUBLAYER_WEIGHT: i64 = 16384" "let GUARD_SUBLAYER_WEIGHT: i64 = 16385"
run program-not-in-the-filters helper.kry "return if g_get(186) == 0 { \"\" } else { text_get(helper_at(HELPER_PROGRAM)) }" "return helper_exe()"
run trial-never-ends helper.kry "if end == 0 or now < end { return true }" "if end == 0 or now > 0 { return true }"
run watch-after-first-change helper.kry "if w.trial { helper_trial_start() }" ""
run lost-blocks-during-a-trial helper.kry "helper_did(HELPER_D_GUARD) and helper_get(HELPER_TRIAL_END) == 0" "helper_did(HELPER_D_GUARD)"
run old-route-goes-first helper.kry "        // 3: the new host routes" "        i = 0
        while i < old_count {
            helper_host_route(i, false)
            i = i + 1
        }"
run leftovers-stay helper.kry "    helper_clean_routes()

    // 2: the adapter" "
    // 2: the adapter"
rm -rf mut
