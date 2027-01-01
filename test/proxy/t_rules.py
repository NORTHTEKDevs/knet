# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Program and site rules, block, direct, tracker list, lan on and off, and
this PC itself. Through the tunnel the site sees a generated address,
directly it sees 127.0.0.1."""
from lib import *

sp = free_port()
server = reference(sp)
k = Knet().setup(sp, lan=0)
site, other = Site('127.77.0.10'), Site('127.77.0.11')
k.cmd('exit', 'site', 10, '::ffff:127.77.0.0', 112)
own = next((a for a in socket.gethostbyname_ex(socket.gethostname())[2] if not a.startswith('127.')), None)
home = Site('0.0.0.0')

def seen(host, port):
    status, c, _ = connect(k.port, host, port)
    out = http_on(c) if status == 200 else b''
    c.close()
    return status, out.decode()

def requests():
    return sum(1 for l in server.lines if l.startswith('request'))

s, who = seen('127.77.0.10', site.port)
check(s == 200 and who.startswith('127.77.') and who != '127.77.0.10', f'tunnel: the site sees {who}')

rid = int(k.cmd('rule', 2, '127.77.0.10', 2))
s, who = seen('127.77.0.10', site.port)
check(s == 200 and who == '127.0.0.1', f'site rule direct: the site sees {who}')
settle(k)
check(k.rows(True)[0]['via'] == 'direct' and k.rows(True)[0]['why'] == 'a rule for this site', 'row says direct and why')
s, who = seen('127.77.0.11', other.port)
check(who.startswith('127.77.'), f'other site still through the tunnel: {who}')

pid = int(k.cmd('rule', 1, 'python.exe', 3))
before, asked = len(site.peers) + len(other.peers), requests()
s, _ = seen('127.77.0.11', other.port)
code, c = socks(k.port, '127.77.0.10', site.port)
c.close()
status, data = get(k.port, f'http://other.test:{other.port}/who')
check((s, code, status) == (403, 2, 403), f'program rule block beats the site rule: {(s, code, status)}')
time.sleep(0.2)
check(len(site.peers) + len(other.peers) == before and requests() == asked, 'blocked: nobody connected, the server not asked')
r = k.rows(True)[0]
check(r['via'] == 'blocked' and r['state'] == 'failed' and r['why'] == 'a rule for this program' and r['says'], f'blocked row {r}')
k.cmd('unrule', pid)
pid = int(k.cmd('rule', 1, 'python.exe', 1))
s, who = seen('127.77.0.10', site.port)
check(who.startswith('127.77.'), 'program rule tunnel beats the site rule direct')
k.cmd('unrule', pid)
k.cmd('unrule', rid)

k.cmd('rule', 2, 'site.test', 3)
before = len(site.peers)
check(seen('www.site.test', site.port)[0] == 403 and len(site.peers) == before, 'a site rule covers subdomains')

(WORK / 'trackers.txt').write_text('0.0.0.0 ads.tracker.test\n')
check(k.cmd('trackers', str(WORK / 'trackers.txt')) == '1', 'tracker list loads')
before = len(site.peers)
check(seen('ads.tracker.test', site.port)[0] == 403 and len(site.peers) == before, 'tracker refused')
check(k.rows(True)[0]['why'] == 'on the tracker list', 'row says tracker')

# this PC: refused in every spelling, also with a direct rule
for host in ('localhost', 'LocalHost.', 'a.localhost', '127.0.0.1', '127.9.9.9', '::1', '0.0.0.0', '0.1.2.3', '::', '::ffff:127.0.0.1') + ((own,) if own else ()):
    k.cmd('flowset', 1, 0, 0)
    before, asked = len(home.peers), requests()
    status, c, _ = connect(k.port, host, home.port)
    c.close()
    code, c = socks(k.port, host, home.port)
    c.close()
    check(status == 403 and code == 2 and len(home.peers) == before and requests() == asked, f'refused {"own address" if host == own else host}: {status} {code}')

# a public name that leads here, sent direct by a rule
for name in ('localtest.me', 'lvh.me'):
    k.cmd('rule', 2, name, 2)
    before = len(home.peers)
    status, c, page = connect(k.port, name, home.port)
    c.close()
    try:
        resolves = '127.0.0.1' in [a[4][0] for a in socket.getaddrinfo(name, 80, socket.AF_INET)]
    except OSError:
        resolves = False
    if resolves:
        check(status == 403 and len(home.peers) == before, f'direct name that leads here is refused: {name} {status}')
    else:
        print(f'skip {name} does not resolve to 127.0.0.1 here')

# direct by name, with the system resolver
try:
    ok = socket.gethostbyname('127.77.0.10.nip.io') == '127.77.0.10'
except OSError:
    ok = False
if ok:
    k.cmd('rule', 2, 'nip.io', 2)
    s, who = seen('127.77.0.10.nip.io', site.port)
    check(s == 200 and who == '127.0.0.1', f'direct by name: {s} {who}')
else:
    print('skip no name for a test address from this resolver')

# lan off and on
asked = requests()
k.cmd('flowset', 0, 0, 0)
for host in ('10.255.255.1', '192.168.77.77', 'fd00::5', 'router', 'printer.local', 'nas.lan', 'x.home.arpa'):
    status, c, _ = connect(k.port, host, 9)
    c.close()
    check(status == 403, f'lan off: {host} refused ({status})')
check(requests() == asked, 'lan off: the server was not asked')
k.cmd('flowset', 1, 0, 0)
t = time.time()
status, c, _ = connect(k.port, '10.255.255.1', 9)
c.close()
r = k.rows(True)[0]
check(status in (502, 504) and r['via'] == 'direct' and r['why'] == 'the local network' and requests() == asked,
      f'lan on: a private address goes direct ({status} after {time.time() - t:.1f} s, {r["via"]})')
k.cmd('rule', 2, '10.255.255.1', 1)
status, c, _ = connect(k.port, '10.255.255.1', 9)
c.close()
check(requests() == asked and k.rows(True)[0]['via'] == 'direct', 'a tunnel rule does not send the local network to the server')
status, c, _ = connect(k.port, 'no-such-printer.local', 9)
c.close()
check(status == 502 and requests() == asked, f'lan on: unknown local name {status}')

check(settle(k) == 0, 'open count 0')
check(k.alive(), 'alive')
done()
