# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A token holder with a name server of its own that cuts every answer short and
never answers by TCP: the helpers for that are few in the whole server."""
import os, socket, struct, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *


def main():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(('127.77.0.55', 0))
    port = u.getsockname()[1]
    t = socket.socket()
    t.bind(('127.77.0.55', port))
    t.listen(512)
    kept = []

    def udp():
        while True:
            d, a = u.recvfrom(2000)
            u.sendto(d[:2] + b'\x83\x80' + bytes(8), a)

    def tcp():
        while True:
            kept.append(t.accept()[0])

    threading.Thread(target=udp, daemon=True).start()
    threading.Thread(target=tcp, daemon=True).start()
    with Server('threads') as srv:
        base = usage(srv.p.pid)
        socks = [srv.open('127.77.0.55', port, kind=4, timeout=30) for _ in range(40)]
        top = 0
        for r in range(8):
            for s in socks:
                q = struct.pack('>H', r) + bytes(10)
                s.sendall(struct.pack('>H', len(q)) + q)
            time.sleep(0.1)
            top = max(top, usage(srv.p.pid)[2])
        time.sleep(0.5)
        top = max(top, usage(srv.p.pid)[2])
        # two threads each, 64 helpers in all, a few of the runtime's own
        most = base[2] + 40 * 2 + 64 + 6
        assert top <= most, 'threads went to %d (from %d), at most %d expected' % (top, base[2], most)
        assert top >= base[2] + 40 * 2 + 40, ('the helpers were not running', base[2], top)
        print('ok 40 DNS connections with cut answers: threads %d -> %d' % (base[2], top))
        # the helpers give up, and their places are free again
        time.sleep(7)
        before = len(kept)
        for s in socks:
            s.settimeout(0.05)
            try:
                while s.recv(65536):
                    pass
            except OSError:
                pass
            q = struct.pack('>H', 99) + bytes(10)
            s.sendall(struct.pack('>H', len(q)) + q)
        time.sleep(1)
        assert len(kept) - before == 40, ('lookups by TCP afterwards', len(kept) - before)
        print('ok afterwards all 40 are looked up by TCP again')
        for s in socks:
            s.close()
        time.sleep(7)
        srv.signin().close()
        time.sleep(0.5)
        after = usage(srv.p.pid)
        assert after[2] <= base[2] + 1, (base, after)
        print('ok threads back to %d' % after[2])
    print('PASS threads')


main()
