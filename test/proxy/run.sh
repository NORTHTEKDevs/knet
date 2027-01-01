#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Builds the test program from src/ and runs every proxy, flow and pool test,
# about five minutes. With KNET_INTERNET=1 also what reaches real sites: t_clients (curl and Edge)
# and the last part of t_many. The long ones may first have to wait for the long ones of other suites.
cd "$(dirname "$0")" || exit 1
sh build.sh || exit 1
rc=0
for t in ways down gap stall rules session exit close udp real many hostile soak soak2 speed clients; do
    if [ $t = clients ] && [ "${KNET_INTERNET:-}" != 1 ]; then echo "skip t_clients: it needs the internet (KNET_INTERNET=1)"; continue; fi
    echo "== $t"
    timeout 1200 python -B "t_$t.py" || rc=1
done
[ $rc = 0 ] && echo "all passed" || echo "something FAILED"
exit $rc
