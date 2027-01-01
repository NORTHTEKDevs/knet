# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The paths that fail, 3,000 times: blocked, refused by the server, rubbish
requests. Memory and handles stay flat."""
from lib import *

soak_lock()
sp = free_port()
server = real(sp)
k = Knet().setup(sp, name='real', lan=0)
k.cmd('rule', 2, 'blocked.test', 3)

def one(i):
    c = socket.create_connection(('127.0.0.1', k.port), 20)
    kind = i % 4
    host = ('blocked.test', 'no-such-name.invalid', '10.9.9.9', 'x')[kind]
    if i % 8 < 4:
        c.sendall(f'GET http://{host}/ HTTP/1.1\r\n\r\n'.encode() if kind < 3 else b'GET / HTTP/1.1\r\n\r\n')
        assert readall(c).startswith(b'HTTP/1.1 ')
    else:
        c.sendall(b'\x05\x01\x00\x05\x01\x00\x03' + bytes([len(host)]) + host.encode() + b'\x00\x50')
        assert readn(c, 2) == b'\x05\x00'
        readn(c, 10)
    hard_close(c)

marks = []
for i in range(3000):
    if i in (300, 1500):
        time.sleep(1)
        marks.append((i, usage(k.pid)))
    one(i)
time.sleep(2)
marks.append((3000, usage(k.pid)))
print(marks, flush=True)
first, last = marks[0][1], marks[-1][1]
check(last[0] - first[0] < 8 and last[1] - first[1] < 30, f'flat: {first} -> {last}')
check(settle(k) == 0 and k.alive(), 'alive, open count 0')
done()
