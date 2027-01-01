#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# The OpenVPN client: runtime/src/ovpn.rs, src/ovpn.kry. No rights, no adapter, only
# 127.0.0.1; needs Python with "cryptography". Exit 0 only when everything passed.
#
#   bash test/ovpn/run.sh                 all suites, one after another
#   bash test/ovpn/run.sh rules fuzz      only these
#   KNET_VM=1 bash test/ovpn/run.sh       the suite "server" as well
#   KNET_LIVE=1 bash test/ovpn/run.sh     the real free servers as well (volunteers
#                                         run them: 2 connections there, 8 to relays)
#
# rust    the tests inside runtime/src/ovpn.rs, in the Kryos source the libraries are built from
#         (KNET_RT, else .tools/kryos-src/compiler, which setup.sh makes)
# words   one line of a file into its words: quotes, backslashes, comments, limits
# reader  .ovpn files as providers write them, unusable ones, broken ones
# rules   every cipher, replays, forgeries, a server that breaks the rules, all times
# fuzz    a few million changed packets, messages and files behind a guard page
# speed   packets a second on one thread
# server  Debian's openvpn in a Linux machine (QEMU, linux/vm); its first run
#         installs that from Debian and takes some minutes. Runs only with KNET_VM=1
#         or when it is named.
#
# What a suite printed is in test/ovpn/build/<suite>.log.
set -u
unset MSYS_NO_PATHCONV
here=$(cd "$(dirname "$0")" && pwd -W)
root=${here%/test/ovpn}
tools=$(cygpath -m "${KNET_TOOLS:-$root/.tools}")
export CARGO_BUILD_JOBS=2 KNET_TOOLS=$tools
exe=$here/ovpntest.exe
suites=${*:-rust words reader rules fuzz speed}
if [ $# = 0 ]; then
    if [ "${KNET_VM:-}" = 1 ]; then suites="$suites server"
    else echo "skip server: it needs the Linux test machine (KNET_VM=1, see linux/vm)"; fi
fi
[ "${KNET_LIVE:-}" = 1 ] && [ $# = 0 ] && suites="$suites live"
mkdir -p "$here/build"
bad=0

# suite <name> <pattern of the line to show> <command ...>
suite() {
    local name=$1 show=$2 log=$here/build/$1.log start=$SECONDS code
    shift 2
    "$@" > "$log" 2>&1
    code=$?
    if [ $code = 0 ]; then
        echo "ok   $name: $(grep -E "$show" "$log" | tail -1 | sed 's/^ok *//') [$((SECONDS - start)) s]"
    else
        bad=$((bad + 1))
        echo "FAIL $name: exit $code, see $log [$((SECONDS - start)) s]"
        { grep -E '^(FAIL|error|test .*FAILED|thread .*panicked)' "$log" || tail -5 "$log"; } | head -12 | cut -c1-300 | sed 's/^/     /'
    fi
}

rt=${KNET_RT:-$tools/kryos-src/compiler}
rust() {
    local to=$rt/crates/kryos-stdlib-native/src/ovpn.rs
    cmp -s "$root/runtime/src/ovpn.rs" "$to" || cp "$root/runtime/src/ovpn.rs" "$to"
    (cd "$rt" && CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$tools/target-rt} cargo test --release -q -p kryos-stdlib-native --lib ovpn::)
}

build() {
    mkdir -p "$here/src"
    cp "$root/src/ovpn.kry" "$root/src/mem.kry" "$root/src/addr.kry" "$here/src/" || return 1
    rm -f "$exe"
    (cd "$here" && "${KRYOS:-$root/kryos/bin/kryos.exe}" build . -o ovpntest.exe) || return 1
    [ -f "$exe" ] || return 1
    # the guard page has to work, or the fuzzer proves nothing
    if "$exe" overrun; then
        echo "FAIL reading past the end of a buffer did not end the program"
        return 1
    fi
    echo "ok the test program is built, and one byte too far ends it"
}

# our own files only, so the user's Python packages may be there
py() { python -P -E -u "$here/$1.py" "$exe" "${@:2}"; }

suite build '^ok' build
if [ $bad = 0 ]; then
    for s in $suites; do
        case $s in
            rust)
                if [ -f "$rt/crates/kryos-stdlib-native/src/ovpn.rs" ]; then suite rust '^test result' rust
                else echo "skip rust: no Kryos source at $rt (run setup.sh, or set KNET_RT)"; fi ;;
            words) suite words '^ok' py words ;;
            reader) suite reader '^ok' py reader ;;
            rules) suite rules 'tests, 0 failed' py rules ;;
            fuzz) suite fuzz '^ok' py fuzz "${KNET_FUZZ:-3}" ;;
            speed) suite speed '^ok   AES-128-CBC' py speed ;;
            server) suite server 'tests, 0 failed' py real ;;
            live)
                if [ "${KNET_LIVE:-}" = 1 ]; then suite live '^ok .*relays' py live
                else echo "FAIL live: only with KNET_LIVE=1, volunteers run these servers"; bad=$((bad + 1)); fi ;;
            *) echo "FAIL there is no suite $s"; bad=$((bad + 1)) ;;
        esac
    done
fi
if [ $bad = 0 ]; then echo "ovpn: PASSED"; else echo "ovpn: FAILED, $bad of the suites"; fi
[ $bad = 0 ]
