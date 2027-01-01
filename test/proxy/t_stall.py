# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A healthy connection may be slow: a site that stops reading in the middle of
an upload for longer than any sign-in limit still gets all of it."""
import collections
from lib import *

SIZE = 40_000_000

def slow_site(ip, got):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
    s.bind((ip, 0))
    s.listen(4)
    def serve():
        c, _ = s.accept()
        n = len(c.recv(65536))
        time.sleep(15)
        try:
            while n < SIZE:
                d = c.recv(1 << 20)
                if not d:
                    break
                n += len(d)
            c.sendall(b'got %d' % n)
        except OSError:
            pass
        got.append(n)
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    return s.getsockname()[1]

sp = free_port()
server = real(sp)
k = Knet().setup(sp, name='real')

def upload():
    got = []
    port = slow_site('127.77.0.10', got)
    code, c = socks(k.port, '127.77.0.10', port, limit=90)
    check(code == 0, f'connected {code}')
    t = time.time()
    try:
        c.sendall(bytes(SIZE))
        answer = c.recv(100)
    except OSError as e:
        answer = repr(e).encode()
    took = time.time() - t
    check(answer == b'got %d' % SIZE, f'site stops reading 15 s: {answer[:60]} after {took:.1f} s, site got {got}')
    c.close()

upload()
check(settle(k) == 0, 'open count 0')
check(k.alive(), 'alive')
done()
