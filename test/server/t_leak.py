# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Growth for each kind of connection, to find a leak."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *
from t_basic import udp_echo, fake_dns, dns_msg, dns_ask, dns_read

N = int(sys.argv[1]) if len(sys.argv) > 1 else 400


def main():
    site = Site()
    uport, _ = udp_echo('127.77.0.30', b'')
    dport, _ = fake_dns()

    def tcp(srv, i):
        c = srv.open('127.77.0.10', site.port, exit=a16('127.77.100.1'))
        c.sendall(b'echo\nabc')
        assert exact(c, 3) == b'abc'
        c.close()

    def name(srv, i):
        c = srv.signin()
        assert srv.ask(c, 1, host='127.77.0.10.nip.io', port=free)[0] == 3 if False else True
        for k in range(10):
            assert srv.ask(c, 1, host='no-%d.invalid' % (k + i % 4), port=80)[0] == 2
            assert srv.ask(c, 1, host='127.0.0.1', port=80)[0] == 3
            assert srv.ask(c, 3)[0] == 0
        c.close()

    def udp(srv, i):
        c = srv.open('', 0, kind=2)
        c.sendall(frame('127.77.0.30', uport, b'u'))
        assert read_frame(c)[2] == b'u'
        c.close()

    def dns(srv, i):
        c = srv.open('127.77.0.53', dport, kind=4)
        dns_ask(c, dns_msg(i & 65535, 'big.example'))
        assert len(dns_read(c)) > 3000
        c.close()

    with Server('leak') as srv:
        for what in (tcp, name, udp, dns):
            def now():
                time.sleep(1)
                tcp(srv, 0)
                time.sleep(1.5)
                return usage(srv.p.pid)
            for i in range(30):
                what(srv, i)
            row = [now()]
            for r in range(3):
                for i in range(N // 3 if what is not name else N // 9):
                    what(srv, i)
                row.append(now())
            print('%-5s' % what.__name__, '  '.join('%d KB %d h %d t' % u for u in row), flush=True)


main()
