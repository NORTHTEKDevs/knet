#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# All tests of src/far.kry. Exit 0 only when every one of them passed.
#   run.sh          a few minutes, never more than two threads
#   run.sh --soak   the same with many more seeds and every way of the table
# What a suite printed is in out/<suite>.log. A seed that failed runs again with
# (in out/) ./fartest.exe one <seed> trace   or   ./fartest.exe fuzz <seed> 1 3000 1
set -uo pipefail
unset MSYS_NO_PATHCONV
here=$(cd "$(dirname "$0")" && pwd -W)
knet=${here%/test/far}
out=$here/out
seeds=4000 rows=quick peers=250
case "${1:-}" in
  '') ;;
  --soak) seeds=100000 rows=all peers=5000;;
  *) echo "run.sh [--soak]"; exit 2;;
esac
mkdir -p "$out"

if ! "$here/build.sh" > "$out/build.log" 2>&1; then
  tail -30 "$out/build.log"
  echo "far: FAILED, the tests do not build ($out/build.log)"
  exit 1
fi
work=$out/cost
mkdir -p "$work/src"
cp "$here/cost/kryos.toml" "$work/"
cp "$here/cost/main.kry" "$knet/src/mem.kry" "$knet/src/far.kry" "$work/src/"
if ! (cd "$work" && bash "$knet/linux/llvm-windows.sh" . "$out/cost.exe") > "$out/build.log" 2>&1; then
  tail -30 "$out/build.log"
  echo "far: FAILED, the cost program does not build ($out/build.log)"
  exit 1
fi

bad=() n=0
# suite <name> <command...>: the last line of what it prints is the result
suite() {
  local name=$1; shift
  n=$((n + 1))
  if (cd "$out" && "$@") > "$out/$name.log" 2>&1; then
    printf 'ok     %-6s %s\n' "$name" "$(tail -n 1 "$out/$name.log")"
  else
    bad+=("$name")
    grep -E '^(FAILED|seed [0-9]+:)' "$out/$name.log" | head -20
    printf 'FAILED %-6s %s (all of it: %s)\n' "$name" "$(tail -n 1 "$out/$name.log")" "$out/$name.log"
  fi
}
suite cases ./fartest.exe cases                       # one thing at a time, packets made by hand
suite sim   ./fartest.exe sim 1 $seeds 2              # whole connections over bad networks, two other ends
suite fuzz  ./fartest.exe fuzz 1 $peers 3000 2        # a peer that means harm
suite table ./fartest.exe table 2 $rows               # speed over delay and loss
suite cost  ./cost.exe                                # real runtime, guard page, time per packet

if [ ${#bad[@]} -eq 0 ]; then
  echo "far: PASSED, $n suites"
else
  echo "far: FAILED: ${bad[*]}"
  exit 1
fi
