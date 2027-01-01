# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Mbit/s through proxy, tunnel and server on loopback, and what a new
connection costs with and without a ready one."""
import statistics
from lib import *

sp = free_port()
server = real(sp)
k = Knet().setup(sp, name='real')

def sink():
    s = socket.socket()
    s.bind(('127.77.0.10', 0))
    s.listen(64)
    block = bytes(262144)
    def serve(c):
        try:
            want = c.recv(64).split()
            if not want:
                return
            n = int(want[1])
            if want[0] == b'DOWN':
                while n:
                    n -= c.send(block[:min(n, len(block))])
            else:
                buf = bytearray(262144)
                c.sendall(b'go')
                while n:
                    got = c.recv_into(buf)
                    n -= got
                    assert got
                c.sendall(b'ok')
            while c.recv(100):
                pass
        except OSError:
            pass
        c.close()
    def run():
        while True:
            c, _ = s.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return s.getsockname()[1]

port = sink()

def speed(n, up):
    _, c, _ = connect(k.port, '127.77.0.10', port)
    buf = bytearray(262144)
    block = bytes(262144)
    c.sendall(b'%s %d' % (b'UP' if up else b'DOWN', n))
    if up:
        assert readn(c, 2) == b'go'
    t = time.time()
    left = n
    if up:
        while left:
            left -= c.send(block[:min(left, len(block))])
        assert readn(c, 2) == b'ok'
    else:
        while left:
            got = c.recv_into(buf)
            assert got
            left -= got
    took = time.time() - t
    c.close()
    return n * 8 / took / 1e6

for up in (False, True):
    got = [speed(400_000_000, up) for _ in range(3)]
    print(f'{"up" if up else "down"}: {statistics.median(got):.0f} Mbit/s (3 runs: {[round(x) for x in got]})', flush=True)
    check(statistics.median(got) > 300, 'fast enough to not be the limit of a home line')

def opening(through, ready):
    k.cmd('proxystop')
    k.setup(through, name='real')
    times = []
    for _ in range(30):
        if ready:
            time.sleep(0.15)
        else:
            k.cmd('drop')
        t = time.perf_counter()
        status, c, _ = connect(k.port, '127.77.0.10', port)
        times.append((time.perf_counter() - t) * 1000)
        assert status == 200
        hard_close(c)
    return statistics.median(times)

class Slow:
    """20 ms each way, so that round trips can be counted."""
    def __init__(self, to):
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        s.listen(128)
        self.port = s.getsockname()[1]
        def pipe(x, y):
            import queue
            q = queue.Queue()
            def send():
                while True:
                    at, d = q.get()
                    time.sleep(max(0, at - time.perf_counter()))
                    try:
                        if not d:
                            y.shutdown(socket.SHUT_WR)
                            return
                        y.sendall(d)
                    except OSError:
                        return
            threading.Thread(target=send, daemon=True).start()
            d = b'x'
            while d:
                try:
                    d = x.recv(65536)
                except OSError:
                    d = b''
                q.put((time.perf_counter() + 0.020, d))
        def run():
            while True:
                a, _ = s.accept()
                b = socket.create_connection(('127.0.0.1', to))
                threading.Thread(target=pipe, args=(a, b), daemon=True).start()
                threading.Thread(target=pipe, args=(b, a), daemon=True).start()
        threading.Thread(target=run, daemon=True).start()

slow = Slow(sp)
for name, through in (('loopback', sp), ('40 ms round trip', slow.port)):
    a, b = opening(through, True), opening(through, False)
    print(f'{name}: new connection {a:.1f} ms with a ready one, {b:.1f} ms without', flush=True)
    if through != sp:
        check(a < b, f'{name}: a ready one is quicker')
done()
