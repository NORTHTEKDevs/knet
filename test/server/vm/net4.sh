#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Inside the test machine, after linux/vm/netns.sh: adds IPv4 to the small network and
# client addresses to flood from. 45.90/16 stands for public addresses; nothing leaves.
set -eu
ip addr add 45.90.1.2/24 dev wan0
ip -n isp addr add 45.90.1.1/24 dev r-srv
ip -n isp addr add 45.90.2.1/24 dev r-web
ip -n web addr add 45.90.2.2/24 dev w0
ip -n isp addr add 45.90.3.1/24 dev r-cli
i=2
while [ $i -le 202 ]; do ip -n cli addr add 45.90.3.$i/24 dev c0; i=$((i+1)); done
ip -n web route replace default via 45.90.2.1
ip -n cli route replace default via 45.90.3.1
ip netns exec isp sysctl -q -w net.ipv4.ip_forward=1
ip route add 45.90.0.0/16 via 45.90.1.1 dev wan0
# so that install.sh finds a public IPv4 address without asking anybody outside
ip route add 1.1.1.1/32 via 45.90.1.1 dev wan0
ip netns exec web setsid python3 -I /root/t/web.py </dev/null >/root/t/web.log 2>&1 &
sleep 1
