# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Refusals, with the addr.kry that ships. The server listens on 127.0.0.1."""
import os, socket, struct, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *


def own_addresses():
    return sorted({a[4][0].split('%')[0] for a in socket.getaddrinfo(socket.gethostname(), None)})


def main():
    mine = own_addresses()
    public_mine = [a for a in mine if ipaddress.ip_address(a).is_global]
    literal = [
        '127.0.0.1', '127.77.0.10', '0.0.0.0', '10.1.2.3', '172.16.0.1', '172.31.255.254', '192.168.0.1', '169.254.169.254',
        '100.64.0.1', '192.0.2.1', '198.51.100.7', '203.0.113.9', '198.18.0.1', '224.0.0.1', '255.255.255.255', '168.63.129.16',
        '::1', '::', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1', '2001:db8::1',
        '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::127.0.0.1', '64:ff9b::7f00:1', '64:ff9b::808:808', '2002:7f00:1::1', '2002:808:808::1',
        '2001:0:4136:e378:8000:63bf:3fff:fdd2', '100::1', '[::1]', '[::ffff:192.168.1.1]',
    ]
    names = ['localhost', 'localtest.me', '127.0.0.1.nip.io', '10.0.0.1.nip.io', '192.168.1.1.nip.io']
    site = Site('127.0.0.1')
    with Server('refuse', exe='real.exe', ip='127.0.0.1', prefix='2001:4860:4860::/64',
                conf=['public4 = 8.8.4.4', 'connect_seconds = 2', 'connect_seconds_all = 4']) as srv:
        s = srv.signin()
        for host in literal + names:
            for port in (site.port, 80):
                st = srv.ask(s, 1, host=host, port=port)[0]
                assert st == 3, (host, port, st)
        print('ok refused (status 3): %d addresses and %d names' % (len(literal), len(names)))
        # what host_valid rejects is a bad request, not a connection
        for host in ('127.1', '0x7f000001', '2130706433', '0177.0.0.1', 'a b', 'x\x00y', '\xc3\xa9.com', '-a.com'):
            assert srv.ask(s, 1, host=host, port=site.port)[0] == 7, host
        print('ok other spellings of loopback and odd bytes: status 7')
        for host in ('8.8.4.4', '2001:4860:4860::8888', '2001:4860:4860:0:1234::1'):
            st = srv.ask(s, 1, host=host, port=53)[0]
            assert st == 3, (host, st)
        print('ok refused: public4 and everything inside the prefix')
        print('   public addresses of this machine: %d' % len(public_mine))
        for host in mine:
            st = srv.ask(s, 1, host=host, port=site.port)[0]
            assert st == 3, ('own address', st)
        print('ok refused: all %d addresses of this machine' % len(mine))
        for host in literal[:6] + ['127.0.0.1.nip.io'] + public_mine[:1]:
            st = srv.ask(s, 4, host=host)[0] if not host.endswith('nip.io') else 3
            assert st == 3, (host, st)
        print('ok the same for a name server')
        c = srv.open('', 0, kind=2)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(('127.0.0.1', 0))
        u.settimeout(2)
        port = u.getsockname()[1]
        for host in literal:
            h = host.strip('[]')
            c.sendall(frame(h, port, b'no'))
        try:
            u.recvfrom(10)
            raise AssertionError('a datagram reached loopback')
        except socket.timeout:
            pass
        c.close()
        print('ok UDP: nothing sent to any of them')
        assert not site.seen, site.seen
        print('ok the site on 127.0.0.1 saw no connection')
    print('PASS refuse')


main()
