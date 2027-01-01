# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The connection table: states, sentences, close one, close all with 300
open, close while opening, only the tunnel's. The open count ends at 0."""
from lib import *

class Black:
    """A server that signs in and then never answers a request."""

    def __init__(self, to):
        self.to, self.mute = to, False
        self.s = socket.socket()
        self.s.bind(('127.0.0.1', 0))
        self.s.listen(64)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            a, _ = self.s.accept()
            b = socket.create_connection(('127.0.0.1', self.to))
            for x, y, up in ((a, b, True), (b, a, False)):
                threading.Thread(target=self._copy, args=(x, y, up), daemon=True).start()

    def _copy(self, x, y, up):
        try:
            while d := x.recv(65536):
                if not (up and self.mute):
                    y.sendall(d)
        except OSError:
            pass
        try:
            y.shutdown(socket.SHUT_WR)
        except OSError:
            pass

sp = free_port()
server = reference(sp)
black = Black(sp)
k = Knet().setup(black.port)
site = Site()

def hold(host='site.test'):
    status, c, _ = connect(k.port, host, site.port)
    assert status == 200, status
    c.sendall(b'HOLD\n')
    assert readn(c, 5) == b'held\n'
    return c

def ends(c, limit=5):
    """Seconds until this connection is closed on us, None if it stays."""
    c.settimeout(limit)
    t = time.time()
    try:
        while c.recv(65536):
            pass
    except socket.timeout:
        return None
    except OSError:
        pass
    return time.time() - t

a, b = hold(), hold()
rows = k.rows()
check(len(rows) == 2 and all(r['state'] == 'open' and r['via'] == 'tunnel' and r['host'] == 'site.test' and r['says'] == '' for r in rows), f'two open rows {rows}')
ida, idb = sorted(int(r['id']) for r in rows)
check(k.cmd('end', ida) == '1', 'close one')
check(ends(a) is not None and ends(b, 1) is None, 'only that one ends')
check(k.cmd('end', ida) == '0', 'closing it again does nothing')
check(k.cmd('end', 999999999) == '0', 'an unknown id does nothing')
time.sleep(0.2)
r = next(r for r in k.rows(True) if int(r['id']) == ida)
check(r['state'] == 'ended' and k.open_count() == 1, f'row ended, one left: {r["state"]} {k.open_count()}')
b.close()
check(settle(k) == 0, 'count 0')

status, c, page = connect(k.port, 'no-such-name.invalid', 80)
settle(k)
r = k.rows(True)[0]
check(status == 502 and r['state'] == 'failed' and 'no site with that name' in r['says'] and 'invalid' not in r['says'], f'failed row: {status} {r["says"]}')

# 300 open, then close all
held = [hold() for _ in range(300)]
check(k.open_count() == 300, f'300 open: {k.open_count()}')
t = time.time()
k.cmd('endall')
slow = [x for x in held if ends(x) is None]
check(not slow and time.time() - t < 5, f'close all: {300 - len(slow)} closed in {time.time() - t:.1f} s')
check(settle(k) == 0, f'open count 0: {k.open_count()}')
for x in held:
    x.close()

# only the tunnel's
tunnel = hold()
k.cmd('rule', 2, '127.77.0.10', 2)
direct = hold('127.77.0.10')
k.cmd('endtunnel')
check(ends(tunnel) is not None and ends(direct, 1) is None, 'end tunnel leaves the direct one')
check(k.open_count() == 1, f'one left {k.open_count()}')
direct.close()
check(settle(k) == 0, 'count 0')

# close while it is being opened: through the tunnel and direct
black.mute = True

def opening(host, port, how):
    c = socket.create_connection(('127.0.0.1', k.port), 30)
    c.sendall(f'CONNECT {host}:{port} HTTP/1.1\r\n\r\n'.encode())
    end = time.time() + 3
    while time.time() < end and not any(r['state'] == 'opening' for r in k.rows()):
        time.sleep(0.05)
    r = k.rows()[0]
    check(r['state'] == 'opening', f'{how}: opening')
    if how.startswith('one'):
        k.cmd('end', r['id'])
    else:
        k.cmd('endall')
    took = ends(c)
    check(took is not None and took < 1, f'{how}: the program is closed at once ({took})')
    check(k.open_count() == 0, f'{how}: not open any more ({k.open_count()})')
    got = next(x for x in k.rows(True) if x['id'] == r['id'])
    check(got['state'] == 'failed' and got['says'] == 'You closed this connection.', f'{how}: {got["state"]} {got["says"]}')
    c.close()

opening('site.test', site.port, 'one, tunnel')
opening('site.test', site.port, 'all, tunnel')
k.cmd('flowset', 1, 0, 0)
opening('10.255.255.1', 9, 'one, direct')
# the programs that hold them give up later; nothing may be counted twice
time.sleep(16)
check(k.open_count() == 0, f'after they gave up: {k.open_count()}')
black.mute = False
check(k.cmd('open', 10000) == '0', 'open again')
c = hold()
check(k.open_count() == 1, 'still counts right')
c.close()
check(settle(k) == 0, 'count 0')

# 60 seconds after the first end, shortened here
k.cmd('set', 485, 1500)
status, c, _ = connect(k.port, 'site.test', site.port)
c.sendall(b'HOLD\n')
readn(c, 5)
c.shutdown(socket.SHUT_WR)
took = ends(c)
check(took is not None, f'half-closed and quiet: ended after {took}')
k.cmd('set', 485, 0)

# proxy stop, start on a taken port
port = k.port
s = socket.socket()
s.bind(('127.0.0.1', 0))
s.listen()
check(k.cmd('proxy', s.getsockname()[1]) == '-1', 'a taken port gives -1')
s.close()
check(k.cmd('proxy', port) == str(port), 'start again on the same port')
status, c, _ = connect(k.port, 'site.test', site.port)
check(status == 200, 'works')
c.close()
check(k.cmd('proxystop') == '0', 'stopped')
try:
    socket.create_connection(('127.0.0.1', port), 2).close()
    check(False, 'port closed after stop')
except OSError:
    check(True, 'port closed after stop')
check(k.alive(), 'alive')
done()
