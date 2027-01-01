# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The idle limits: signed in and DNS after idle_minutes, UDP after 2 minutes."""
import os, socket, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *
from t_basic import udp_echo, fake_dns, dns_msg, dns_ask, dns_read


def main():
    port, _ = udp_echo('127.77.0.30', b'')
    dport, _ = fake_dns()
    site = Site()
    with Server('idle', conf=['idle_minutes = 1']) as srv:
        base = usage(srv.p.pid)
        t0 = time.time()
        quiet = srv.signin(timeout=150)
        udp = srv.open('', 0, kind=2, timeout=150)
        udp.sendall(frame('127.77.0.30', port, b'u'))
        read_frame(udp)
        dns = srv.open('127.77.0.53', dport, kind=4, timeout=150)
        dns_ask(dns, dns_msg(1, 'big.x'))
        dns_read(dns)
        tcp = srv.open('127.77.0.10', site.port, timeout=150)
        tcp.sendall(b'echo\n')
        for name, c, low, high in (('signed in and quiet', quiet, 58, 63), ('DNS', dns, 58, 63), ('UDP', udp, 118, 124)):
            assert c.recv(100) == b''
            t = time.time() - t0
            assert low < t < high, (name, t)
            print('ok %s: closed after %.0f s' % (name, t), flush=True)
        tcp.sendall(b'x')
        assert exact(tcp, 1) == b'x'
        tcp.close()
        time.sleep(1.5)
        print('ok an open TCP connection has no idle limit; now %d KB, %d handles, %d threads (before %s)' % (usage(srv.p.pid) + (base,)))
    print('PASS idle')


main()
