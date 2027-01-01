#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Checks how install.sh chooses the range for generated addresses. Run on Linux:
#   sh pick-test.sh /path/to/install.sh
eval "$(sed -n '/^pick() {/,/^}/p' "$1")"
fails=0
is() { # expected, then pick's arguments
    want=$1; shift
    got=$(pick "$@") || got=refused
    if [ "$got" = "$want" ]; then echo "ok   $*  -> $got"; else echo "FAIL $*  -> $got, wanted $want"; fails=$((fails+1)); fi
}
is 2001:db8:1:2:0:0:0:0/64      2001:db8:1:2:aaaa::5/64 exact ""
is 2001:db8:1200:0:0:0:0:0/40   2001:db8:12ff:ffff::1/40 exact ""
is 2001:db8:1:2:abcd:0:0:0/80   2001:DB8:1:2:abcd:1::/80 exact ""
is 2001:db8:1:2:6b6e:0:0:0/80   2001:db8:1:2::5/64 own "2001:db8:1:2::1 2001:db8:1:2::5"
is 2001:db8:1:2:6b6f:0:0:0/80   2001:db8:1:2::5/64 own "2001:db8:1:2:6b6e::1"
is 2001:db8:1:2:6b6e:0:0:0/80   2001:db8:1:2::5/48 own "fe80::1"
is 2001:db8:0:0:0:0:8000:0/97   2001:db8::5/96 own "2001:db8::1 2001:db8::5"
is refused                      2001:db8::5/96 own "2001:db8::8000:1"
is refused                      2001:db8::5/128 own ""
is refused                      2001:db8::5/24 exact ""
is refused                      2001:db8:::5/64 exact ""
is refused                      "hello/64" exact ""
is refused                      "2001:db8::/64; reboot" exact ""
is refused                      2001:db8::1 exact ""
echo "$fails failed"
[ $fails = 0 ]
