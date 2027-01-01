# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""3,000 connections one after another, then 500 idle ones: what the server holds."""
import os, socket, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *
from t_basic import udp_echo, fake_dns, dns_msg, dns_ask, dns_read


def main():
    site = Site()
    uport, _ = udp_echo('127.77.0.30', b'')
    dport, _ = fake_dns()
    with Server('soak') as srv, SoakLock():
        def one(i):
            kind = i % 20
            if kind == 1:
                c = srv.open('', 0, kind=2)
                c.sendall(frame('127.77.0.30', uport, b'u'))
                assert read_frame(c)[2] == b'u'
            elif kind == 2:
                c = srv.open('127.77.0.53', dport, kind=4)
                dns_ask(c, dns_msg(i & 65535, 'big.example'))
                assert len(dns_read(c)) > 3000
            elif kind == 3:
                c = srv.signin()
                assert srv.ask(c, 1, host='no-%d.invalid' % (i % 40), port=80)[0] == 2
                assert srv.ask(c, 1, host='127.0.0.1', port=80)[0] == 3
            else:
                c = srv.open('127.77.0.10', site.port, exit=a16('127.77.%d.%d' % (100 + i % 100, 1 + i % 200)))
                c.sendall(b'echo\nabc')
                assert exact(c, 3) == b'abc'
            c.close()

        def now(what):
            time.sleep(0.5)
            one(0)  # the runtime drops finished threads' handles at the next spawn
            time.sleep(0.5)
            u = usage(srv.p.pid)
            print('   %-22s %6d KB %4d handles %3d threads' % ((what,) + u), flush=True)
            return u

        for i in range(40):
            one(i)
        before = now('before (after 40)')
        t0 = time.time()
        for i in range(1480):
            one(i)
        middle = now('after 1,520')
        for i in range(1480):
            one(i)
        after = now('after 3,000')
        print('   %.0f s' % (time.time() - t0))
        assert after[0] - middle[0] < 1500 and middle[0] - before[0] < 4000, (before, middle, after)
        assert after[1] <= middle[1] + 8 and after[2] <= before[2] + 3, (before, middle, after)
        print('ok 3,000 connections: memory, handles and threads flat')

        time.sleep(1)
        base = usage(srv.p.pid)
        held = []
        for i in range(500):
            c = srv.signin()
            held.append(c)
        time.sleep(1)
        idle = usage(srv.p.pid)
        print('ok 500 idle signed-in: %d KB more, %.1f KB each; %d threads' % (idle[0] - base[0], (idle[0] - base[0]) / 500, idle[2]))
        assert srv.ask(held[0], 3)[0] == 0 and srv.ask(held[-1], 3)[0] == 0
        for c in held:
            c.close()
        time.sleep(1)
        gone = now('after closing them')
        assert gone[2] <= before[2] + 3 and gone[1] <= after[1] + 12 and gone[0] - base[0] < 8000, gone
    print('PASS soak')


main()
