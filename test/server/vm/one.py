# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""One generated address: what the site sees."""
import sys
sys.argv = ['cli', sys.argv[1], 'none']
exec(open('/root/t/cli.py').read().split("{'basic'")[0])
with srv.signin() as s:
    w = s.welcome
net = ipaddress.ip_network((w['prefix'], w['bits'])) if w['bits'] else None
a = net[random.randrange(1, net.num_addresses)] if net else ipaddress.ip_address('2620:fe99:f:0:1::5')
print('flags %d, asked for %s: %s' % (w['flags'], a, who(V6, exit=a.packed)))
print('plain IPv4 site:', who(V4))
