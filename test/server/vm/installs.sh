#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Inside the test machine: the install settings, one after another, with /root/pkg.
#   installs.sh <routed|onlink> [options for install.sh]
set -u
cd /root/t
net() { echo "$1" > mode; systemctl restart testnet; }
code_of() { sed -n 's/^\(knet1\..*\)/\1/p' install.log; }
mode=$1; shift
net "$mode"
( cd /root/pkg && sh install.sh "$@" ) > install.log 2>&1 || { echo "install failed"; cat install.log; exit 1; }
grep -v '^knet1\.' install.log
echo "--- server.conf"; cat /etc/knet/server.conf
echo "--- services: $(systemctl is-active knet knet-net knet-ndp 2>/dev/null | tr '\n' ' ')"
code_of > code
timeout 120 ip netns exec cli python3 -I cli.py "$(cat code)" basic 2>&1 | grep -v -e '^ok   UDP' -e '^ok   DNS' -e '^ok   TCP echo'
