#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Tests of `knet tunnel`, of what starts it (way.kry) and of the practice server in front of it, against
# a pretend VPN service on loopback. No internet, nothing on this PC is changed. One line for each
# suite, what it said is in out/<suite>.txt. Exit code 0 only when everything passed.
#
#   bash test/tunnel/run.sh [--no-build] [suites]
unset MSYS_NO_PATHCONV
cd "$(dirname "$0")" || exit 1
mkdir -p out
bad=
suite() { # name, command
    local name=$1 began=$SECONDS
    shift
    if "$@" > "out/$name.txt" 2>&1; then
        echo "ok $name: $(grep -c '^ok' "out/$name.txt") checks, $((SECONDS - began)) s"
    else
        echo "FAILED $name, see test/tunnel/out/$name.txt"
        grep -h '^FAILED\|^error' "out/$name.txt" | head -12
        bad="$bad $name"
    fi
}
if [ "$1" = --no-build ]; then shift; else
    suite build sh build.sh
    [ -z "$bad" ] || { echo "FAILED tunnel: it does not build"; exit 1; }
fi
for s in ${*:-way state front net-wg net-udp net-tcp}; do
    case $s in
    net-*) suite "$s" python -u -I t_net.py "${s#net-}" ;;
    *) suite "$s" python -u -I "t_$s.py" ;;
    esac
done
[ -z "$bad" ] && echo "PASSED tunnel" || echo "FAILED tunnel:$bad"
[ -z "$bad" ]
