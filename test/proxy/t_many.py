# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Many threads asking at the same moment, against the real server (which lets
only 8 from one address wait to sign in), and a few direct connections the way
mode "everything" makes them."""
import os
from lib import *

sp = free_port()
server = real(sp)
k = Knet().setup(sp, name='real')
site = Site()

def many(n):
    t = time.time()
    k.cmd_send = k.s.sendall(f'askmany 127.77.0.10 {site.port} {n}\n'.encode())
    got = [int(k.read().split()[0]) for _ in range(n)]
    return {x: got.count(x) for x in set(got)}, time.time() - t

res, took = many(200)
check(res == {0: 200}, f'200 at once: {res} in {took:.1f} s')
server.kill()
time.sleep(0.3)
res, took = many(200)
check(res == {8: 200} and took < 8, f'200 at once with the server gone: {res} in {took:.1f} s')
res, took = many(200)
check(res == {8: 200} and took < 1, f'and again: {res} in {took:.2f} s')
server = real(sp)
time.sleep(13)
res, took = many(50)
check(res == {0: 50}, f'back by itself: {res}')

# mode "everything": the source comes from the real route, names from the tunnel
if os.environ.get('KNET_INTERNET') != '1':
    print('skip the direct connection to 1.1.1.1: it needs the internet (KNET_INTERNET=1)')
else:
    check(k.cmd('open', 10000) == '0', 'open')
    k.cmd('flowset', 1, 0, 1)
    k.cmd('rule', 2, '1.1.1.1', 2)
    status, c, _ = connect(k.port, '1.1.1.1', 80)
    if status == 200:
        c.sendall(b'GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n')
        check(c.recv(12).startswith(b'HTTP/1.1'), 'everything: a direct connection by the real route')
    else:
        check(False, f'everything: direct {status}')
    c.close()
check(k.alive(), 'alive')
done()
