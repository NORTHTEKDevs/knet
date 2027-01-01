#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Inside the test machine, in /root/t, with install.sh, uninstall.sh, netns.sh, ask.py and
# the program "knet" beside it.
#   install-test.sh setup routed|onlink [ufw]   build the network (it comes back after a reboot)
#   install-test.sh check <pairing code>        the service and 200 generated addresses
#   install-test.sh trace                       a list of what is on the system, to compare
set -u
cd /root/t
export NET=2620:fe99
case $1 in
setup)
    echo "$2" > mode
    cat > /etc/systemd/system/testnet.service <<UNIT
[Unit]
Description=test network
After=network-online.target
Before=knet-net.service knet-ndp.service knet.service
[Service]
Type=oneshot
RemainAfterExit=yes
Environment=NET=$NET
ExecStart=/bin/sh -c 'sh /root/t/netns.sh \$(cat /root/t/mode)'
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable -q testnet.service
    systemctl restart testnet.service
    if [ "${3:-}" = ufw ]; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q ufw >/dev/null 2>&1
        ufw allow 22/tcp >/dev/null
        ufw --force enable >/dev/null
        ufw status
    fi
    ;;
check)
    fails=0
    ok() { if eval "$2" >/dev/null 2>&1; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
    port=$(sed -n 's/^port *= *//p' /etc/knet/server.conf)
    prefix=$(sed -n 's/^prefix *= *//p' /etc/knet/server.conf)
    echo "port $port, range $prefix"
    ok "service active" "systemctl is-active knet"
    ok "starts at boot" "systemctl is-enabled knet knet-net"
    ok "runs as knet, not root" "[ \"\$(ps -o user= -p \$(systemctl show -p MainPID --value knet))\" = knet ]"
    ok "keys readable by knet only" "[ \"\$(stat -c %U:%a /etc/knet)\" = knet:700 ]"
    ok "what root runs is not writable by knet" "! runuser -u knet -- test -w /usr/local/lib/knet/net.sh"
    ip netns exec cli timeout 90 python3 -I ask.py $NET:f::2 "$2" 200 || fails=$((fails+1))
    echo "$fails failed"
    [ $fails = 0 ]
    ;;
trace)
    find /etc /usr/local /usr/lib/systemd/system -xdev \( -type f -o -type l \) 2>/dev/null |
        grep -v -e '/etc/ld.so.cache' -e '/etc/machine-id' -e '\.pyc$' | sort
    dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' | grep '^ii'
    cut -d: -f1 /etc/passwd /etc/group | sort
    ip -6 route show table local | grep -v -e fe80 -e ff00 | grep ' lo ' 
    sysctl net.ipv6.ip_nonlocal_bind
    command -v ufw >/dev/null && ufw show added
    ;;
esac
