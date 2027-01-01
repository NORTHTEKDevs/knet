# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Generated addresses: the five choices, what the site sees, the list."""
from lib import *

sp = free_port()
server = reference(sp)
k = Knet().setup(sp)
site, other = Site('127.77.0.10'), Site('127.77.0.11')
PREFIX = '::ffff:127.77.0.0'

def who(host, s=site):
    status, data = get(k.port, f'http://{host}:{s.port}/who')
    assert status == 200, (status, data)
    return data.decode()

def choice(name):
    k.cmd('exit', name, 10, PREFIX, 112)

choice('server')
check(who('site.test') == '127.0.0.1', 'server: the server\'s own address')
check(k.table('exits')[1:] == [] or all(r[1] == '127.0.0.1' for r in k.table('exits')[1:]), 'server: ' + str(k.table('exits')))

choice('site')
a, a2, b, sub = who('site.test'), who('site.test'), who('other.test', other), who('www.site.test')
check(a == a2 == sub and a != b and a.startswith('127.77.'), f'site: {a} {a2} {sub} other {b}')
settle(k)
check(k.rows(True)[0]['address'] == sub, 'the row shows the address the site saw')
listed = {(r[0], r[1]) for r in k.table('exits')[1:]}
check(('site.test', a) in listed and ('other.test', b) in listed, f'list: {listed}')
k.cmd('exitnew')
check(who('site.test') != a, 'new address changes it')

choice('fixed')
a, b = who('site.test'), who('other.test', other)
check(a == b and a.startswith('127.77.'), f'fixed: one for all {a} {b}')
k.cmd('exitnew')
check(who('site.test') != a, 'fixed: new on request')

choice('timer')
a, b = who('site.test'), who('other.test', other)
check(a == b and a.startswith('127.77.'), f'timer: {a} {b}')

choice('connection')
got = [who('site.test') for _ in range(6)]
check(len(set(got)) == 6 and all(x.startswith('127.77.') for x in got), f'connection: {got}')
settle(k)
check(k.table('exits') == [['used', '0']], f'connection: a finished one is not in use: {k.table("exits")[:4]}')
check(k.cmd('current') == '=' + got[-1], f'connection: the last one is current {k.cmd("current")}')

# connections using an address: counted while open, 0 afterwards
choice('fixed')
held = []
for _ in range(3):
    status, c, _ = connect(k.port, 'site.test', site.port)
    c.sendall(b'HOLD\n')
    readn(c, 5)
    held.append(c)
row = next(r for r in k.table('exits')[1:] if r[2] != '0')
check(row[2] == '3', f'three connections on one address: {row}')
for c in held:
    c.close()
settle(k)
check(all(r[2] == '0' for r in k.table('exits')[1:]), f'all given back: {k.table("exits")[1:6]}')

# the practice server: made addresses are mapped onto the ones held here
k.cmd('own', '127.77.1.1', '127.77.1.2', '127.77.1.3')
choice('connection')
got = [who('site.test') for _ in range(12)]
check(set(got) <= {'127.77.1.1', '127.77.1.2', '127.77.1.3'} and len(set(got)) > 1, f'own: {sorted(set(got))}')
choice('site')
check(len({who('site.test') for _ in range(5)}) == 1, 'own: always the same one for the same made address')
k.cmd('own')
check(who('site.test').startswith('127.77.') and who('site.test') not in ('127.77.1.1', '127.77.1.2', '127.77.1.3'), 'own off again')

# only generated: a site with IPv4 only is refused
k.cmd('flowset', 1, 1, 0)
before = len(site.peers)
status, data = get(k.port, f'http://site.test:{site.port}/who')
check(status == 502 and b'IPv6' in data and len(site.peers) == before, f'only_generated refuses: {status}')
choice('server')
check(who('site.test') == '127.0.0.1', 'only_generated means nothing without generated addresses')

# "New address": nothing old is shown, and a row lives as long as its connections
k.cmd('flowset', 1, 0, 0)
def shown():
    t = k.table('exits')
    return int(t[0][1]), t[1:]
def hold():
    status, c, _ = connect(k.port, 'site.test', site.port)
    c.sendall(b'HOLD\n')
    readn(c, 5)
    return c
for name in ('site', 'fixed', 'timer'):
    choice(name)
    k.cmd('exitnew')
    old = who('site.test')
    settle(k)
    k.cmd('exitnew')
    used, rows = shown()
    check(used == 0 and rows == [] and k.cmd('current') == '=', f'{name}, after New address: nothing shown {used} {rows} {k.cmd("current")}')
    c = hold()
    held_on = k.cmd('current')[1:]
    k.cmd('exitnew')
    used, rows = shown()
    check(used == 1 and len(rows) == 1 and rows[0][1] == held_on and rows[0][2] == '1' and k.cmd('current') == '=',
          f'{name}: an address with a connection stays listed, but is not current {used} {rows} {k.cmd("current")}')
    new = who('other.test', other)
    check(k.cmd('current') == '=' + new and new != held_on, f'{name}: current is the new one {new}')
    c.close()
    settle(k)
    used, rows = shown()
    check(used == len(rows) == 1 and rows[0][1] == new, f'{name}: the old row goes with its last connection {used} {rows}')

# another choice or another range is a change too
choice('site')
who('site.test')
settle(k)
k.cmd('exit', 'fixed', 10, PREFIX, 112)
check(shown() == (0, []) and k.cmd('current') == '=', f'another choice: nothing shown {shown()}')
who('site.test')
settle(k)
k.cmd('exit', 'fixed', 10, PREFIX, 112)
check(shown()[0] == 1, 'the same settings again change nothing')

# a site the server cannot reach from the made address (no IPv6 there): the list
# holds made addresses only, the live list the one really used
k.cmd('exit', 'site', 10, '2a01:4f8:1:2::', 64)
k.cmd('exitnew')
seen = who('site.test')
settle(k)
check(seen == '127.0.0.1' and k.rows(True)[0]['address'] == '127.0.0.1', f'site without IPv6: the row shows {k.rows(True)[0]["address"]}')
check(shown() == (0, []) and k.cmd('current') == '=', f'and no made address is claimed {shown()} {k.cmd("current")}')

check(settle(k) == 0, 'open count 0')
check(k.alive(), 'alive')
done()
