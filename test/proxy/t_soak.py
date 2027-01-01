# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""3,000 connections one after another through proxy and server: memory and
handles of both ends before, in the middle and after.

  python t_soak.py            against the real server"""
from lib import *

soak_lock()
sp = free_port()
server = real(sp)
k = Knet().setup(sp, name='real')
site = Site()
k.cmd('exit', 'connection', 10, '::ffff:127.77.128.0', 113)

def one(i):
    if i % 3 == 0:
        code, c = socks(k.port, '127.77.0.10', site.port)
        assert code == 0, code
    elif i % 3 == 1:
        status, c, _ = connect(k.port, '127.77.0.10', site.port)
        assert status == 200, status
    else:
        c = socket.create_connection(('127.0.0.1', k.port), 20)
        c.sendall(f'GET http://127.77.0.10:{site.port}/who HTTP/1.1\r\n\r\n'.encode())
        assert b'127.77.' in readall(c)
        hard_close(c)
        return
    c.sendall(b'GET /who HTTP/1.1\r\nHost: x\r\n\r\n')
    assert b'127.77.' in readall(c)
    hard_close(c)

marks = []
lost = []
t = time.time()
for i in range(3000):
    if i in (300, 1500):
        time.sleep(0.5)
        marks.append((i, usage(k.pid), usage(server.p.pid)))
    try:
        one(i)
    except (OSError, AssertionError) as e:
        lost.append(i)
        print(f'connection {i} after {time.time() - t:.1f} s: {e!r}', flush=True)
        print(f'   proxy there: {k.alive()}, server there: {server.p.poll() is None}, {time_waits()} connections not forgotten yet', flush=True)
        for row in k.rows(True)[:3] if k.alive() else []:
            print('  ', row, flush=True)
        if len(lost) == 3 or not k.alive():
            break
took = time.time() - t
settle(k)
time.sleep(2)
marks.append((3000, usage(k.pid), usage(server.p.pid)))
for i, a, b in marks:
    print(f'after {i}: proxy {a[0]} MB {a[1]} handles, server {b[0]} MB {b[1]} handles', flush=True)
print(f'3000 in {took:.0f} s', flush=True)
for n, who in ((1, 'proxy'), (2, 'server')):
    first, last = marks[0][n], marks[-1][n]
    check(last[0] - first[0] < 8, f'{who}: memory flat ({first[0]} -> {last[0]} MB)')
    check(last[1] - first[1] < 30, f'{who}: handles flat ({first[1]} -> {last[1]})')
check(not lost, f'every connection went through (not: {lost})')
check(k.open_count() == 0 and k.alive(), 'alive, open count 0')
done()
