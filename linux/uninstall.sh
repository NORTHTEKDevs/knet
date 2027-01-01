#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Removes what install.sh made. With --keep-keys, /etc/knet and the user stay.
set -u
LIB=/usr/local/lib/knet
UNITS=/etc/systemd/system
keep=no
# Anything else stops here: a misspelled option must not cost the keys.
case $#:${1-} in
    0:) ;;
    1:--keep-keys) keep=yes ;;
    *) echo "knet uninstall: the only option is --keep-keys. Nothing was removed." >&2; exit 1 ;;
esac
[ "$(id -u)" = 0 ] || { echo "knet uninstall: run this as root." >&2; exit 1; }

systemctl disable --now --quiet knet.service knet-ndp.service knet-net.service 2>/dev/null
[ ! -x "$LIB/net.sh" ] || "$LIB/net.sh" down
if [ -f "$LIB/installed" ]; then
    while read -r what value; do
        case $what in
            ufw) ufw delete allow "$value/tcp" >/dev/null ;;
            firewalld) firewall-cmd -q --permanent --remove-port="$value/tcp"; firewall-cmd -q --reload ;;
            ndppd) DEBIAN_FRONTEND=noninteractive apt-get purge -y -q ndppd >/dev/null ;;
        esac
    done < "$LIB/installed"
fi
# The switch in net.sh goes back to what the system's own files say.
value=$(cat /etc/sysctl.conf /etc/sysctl.d/*.conf 2>/dev/null | sed -n 's/^ *net\.ipv6\.ip_nonlocal_bind *= *//p' | tail -n 1)
sysctl -q -w "net.ipv6.ip_nonlocal_bind=${value:-0}" 2>/dev/null
rm -f "$UNITS/knet.service" "$UNITS/knet-ndp.service" "$UNITS/knet-net.service"
systemctl daemon-reload
systemctl reset-failed knet.service knet-ndp.service knet-net.service 2>/dev/null
rm -f /usr/local/bin/knet /usr/local/bin/knet.new
rm -rf "$LIB"
if [ $keep = no ]; then
    rm -rf /etc/knet
    if id knet >/dev/null 2>&1; then userdel knet; fi
    echo "knet is removed, keys included."
else
    echo "knet is removed. The keys and settings stay in /etc/knet."
fi
