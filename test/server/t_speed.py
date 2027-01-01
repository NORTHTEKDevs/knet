# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Speed on loopback and the time of a request on a ready connection."""
import multiprocessing as mp, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *

SIZE = 250_000_000


def client(srv, way, size, ready, go, out):
    site = Site()
    c = srv.open('127.77.0.10', site.port, timeout=60)
    buf = bytearray(1 << 16)
    block = bytes(1 << 16)
    ready.put(1)
    go.wait()
    t0 = time.perf_counter()
    if way == 'down':
        c.sendall(b'give %d\n' % size)
        n = 0
        while n < size:
            k = c.recv_into(buf)
            assert k
            n += k
    else:
        c.sendall(b'take %d\n' % size)
        for i in range(size // len(block)):
            c.sendall(block)
        c.sendall(block[:size % len(block)])
        assert exact(c, 4) == b'done'
    out.put((t0, time.perf_counter(), size))


class Where:
    """Just what another process needs to sign in."""

    def __init__(self, s):
        self.ip, self.port, self.pin, self.token = s.ip, s.port, s.pin, s.token

    tls, signin, ask, open = Server.tls, Server.signin, Server.ask, Server.open


def main():
    site = Site()
    with Server('speed') as srv:
        print('   TIME_WAIT now %d, %d processors' % (time_wait(), os.cpu_count()))
        for way in ('down', 'up'):
            for n in (1, 8):
                ready, go, out = mp.Queue(), mp.Event(), mp.Queue()
                size = SIZE if n == 1 else SIZE // 4
                ps = [mp.Process(target=client, args=(Where(srv), way, size, ready, go, out)) for i in range(n)]
                for p in ps:
                    p.start()
                for p in ps:
                    ready.get(timeout=30)
                go.set()
                res = [out.get(timeout=60) for p in ps]
                for p in ps:
                    p.join(10)
                took = max(r[1] for r in res) - min(r[0] for r in res)
                print('ok %s, %d connection%s: %.0f Mbit/s' % (way, n, 's' if n > 1 else '', sum(r[2] for r in res) * 8 / took / 1e6))
        kb, h, t = usage(srv.p.pid)
        print('   after: %d KB, %d handles, %d threads' % (kb, h, t))

        def median(times):
            return sorted(times)[len(times) // 2] * 1000

        s = srv.signin()
        times = []
        for i in range(1000):
            t0 = time.perf_counter()
            assert srv.ask(s, 3)[0] == 0
            times.append(time.perf_counter() - t0)
        print('ok echo on a ready connection: median %.3f ms' % median(times))
        for what, host in (('address', '127.77.0.10'), ('literal in the hosts file', 'localtest.me')):
            times = []
            for i in range(60):
                c = srv.signin()
                t0 = time.perf_counter()
                st = srv.ask(c, 1, host=host, port=site.port)[0]
                times.append(time.perf_counter() - t0)
                assert st == (0 if what == 'address' else 3)
                c.close()
            print('ok TCP request by %s on a ready connection: median %.2f ms' % ('address' if what == 'address' else 'name (refused after the lookup)', median(times)))
        times = []
        for i in range(60):
            t0 = time.perf_counter()
            c = srv.signin()
            times.append(time.perf_counter() - t0)
            c.close()
        print('ok connect and sign in (no resumption): median %.2f ms' % median(times))
    print('PASS speed')


if __name__ == '__main__':
    main()
