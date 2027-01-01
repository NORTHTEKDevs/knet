# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""20,000 random and mutated beginnings, half-open connections, 1,100 at once.
The process lives and a good client works afterwards."""
import random
from concurrent.futures import ThreadPoolExecutor
from lib import *

soak_lock()
sp = free_port()
server = reference(sp, offline=True)
k = Knet().setup(sp, lan=0)
site = Site()
p = site.port

socks_req = b'\x05\x01\x00\x05\x01\x00\x03\x09site.test' + struct.pack('>H', p)
seeds = [
    socks_req,
    b'\x05\x01\x00\x05\x01\x00\x01' + socket.inet_aton(site.ip) + struct.pack('>H', p),
    b'\x05\x02\x00\x01\x05\x01\x00\x04' + bytes(15) + b'\x01\x00\x50',
    f'CONNECT site.test:{p} HTTP/1.1\r\nHost: site.test\r\n\r\n'.encode(),
    f'CONNECT [::1]:{p} HTTP/1.1\r\n\r\n'.encode(),
    f'GET http://site.test:{p}/who HTTP/1.1\r\nHost: a\r\nConnection: x, y\r\nProxy-X: 1\r\n\r\n'.encode(),
    f'POST http://site.test:{p}/h HTTP/1.1\r\nContent-Length: 4\r\n\r\nabcd'.encode(),
    f'POST http://site.test:{p}/h HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n'.encode(),
]
nasty = [b'\xff', b'\xc3', b'\x00', b'\r', b'\n', b'\r\n', b':', b'[', b']', b'%', b'@', b' ', b'\t', b',', b'..',
         b'99999999999999999999', b'-1', b'Connection: ' + b',' * 200 + b'\r\n', b'A' * 20000, b'x: y\r\n' * 200]

def beginning(rng):
    kind = rng.randrange(10)
    if kind == 0:
        return rng.randbytes(rng.randrange(1, 300))
    if kind == 1:
        return bytes([rng.choice(b'\x05\x04CGP')]) + rng.randbytes(rng.randrange(1, 400))
    b = bytearray(rng.choice(seeds))
    for _ in range(rng.randrange(1, 5)):
        at = rng.randrange(len(b) + 1)
        op = rng.randrange(5)
        if op == 0 and at < len(b):
            b[at] = rng.randrange(256)
        elif op == 1:
            b[at:at] = rng.choice(nasty)
        elif op == 2:
            del b[at:at + rng.randrange(1, 20)]
        elif op == 3:
            del b[at:]
        else:
            b[at:at] = rng.randbytes(rng.randrange(1, 40))
    return bytes(b) or b'\x05'

def one(i):
    rng = random.Random(i)
    try:
        c = socket.create_connection(('127.0.0.1', k.port), 10)
    except OSError:
        return 'no connect'
    out = 'quiet'
    try:
        c.sendall(beginning(rng))
        c.settimeout(0.02)
        if c.recv(100):
            out = 'answered'
    except OSError:
        pass
    hard_close(c)
    return out

def good(what):
    status, data = get(k.port, f'http://site.test:{p}/who')
    code, c = socks(k.port, 'site.test', p)
    ok = status == 200 and code == 0 and http_on(c).startswith(b'127.')
    c.close()
    check(ok and k.alive(), f'{what}: a good client works ({status}, {code})')

good('before')
start = usage(k.pid)
t = time.time()
with ThreadPoolExecutor(32) as ex:
    res = list(ex.map(one, range(20000)))
print('took', round(time.time() - t, 1), {x: res.count(x) for x in set(res)}, flush=True)
check(res.count('no connect') == 0, 'every one could connect')
good('after 20,000 beginnings')
check(settle(k, 20) == 0, f'open count 0: {k.open_count()}')

# half a request, then nothing: gone after 10 seconds
half = []
for part in (b'\x05', b'\x05\x01\x00', b'\x05\x01\x00\x05\x01\x00\x03\x40ab', b'CONNECT site.te', b'GET http://a/ HTTP/1.1\r\n'):
    c = socket.create_connection(('127.0.0.1', k.port), 20)
    c.sendall(part)
    half.append(c)
slow = socket.create_connection(('127.0.0.1', k.port), 20)
t = time.time()
try:
    for ch in b'CONNECT site.test:1 HTTP/1.1\r\n\r\n':
        slow.sendall(bytes([ch]))
        time.sleep(0.5)
except OSError:
    pass
check(9 < time.time() - t < 13, f'one byte at a time is cut after {time.time() - t:.1f} s')
for c in half:
    c.settimeout(3)
    try:
        while c.recv(100):
            pass
        ok = True
    except socket.timeout:
        ok = False
    except OSError:
        ok = True
    check(ok, 'half-open connection is closed')
    c.close()

# 1,100 at once
many = []
for i in range(1100):
    many.append(socket.create_connection(('127.0.0.1', k.port), 20))
peak = usage(k.pid)
time.sleep(3)
dropped = 0
for c in many:
    c.setblocking(False)
    try:
        dropped += c.recv(1) == b''
    except BlockingIOError:
        pass
    except OSError:
        dropped += 1
check(dropped == 76, f'1,100 at once: {1100 - dropped} held, {dropped} refused after waiting')
t = time.time()
status, data = get(k.port, f'http://site.test:{p}/who')
print('while full:', status, round(time.time() - t, 1), flush=True)
time.sleep(9)
good('after 1,100 at once')
for c in many:
    hard_close(c)
time.sleep(1)
end = usage(k.pid)
print('memory MB, handles: before', start, 'at 1,100', peak, 'after', end, flush=True)
check(end[1] < start[1] + 100, 'handles come back')
check(settle(k) == 0 and k.alive(), 'alive, open count 0')
done()
