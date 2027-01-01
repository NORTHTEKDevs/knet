# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Mode "direct": every socket the server opens leaves from the address it was
handed, or not at all. 127.77.x stands for the PC's real adapter."""
import os, socket, struct, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *
from t_basic import udp_echo, fake_dns, dns_msg, dns_ask, dns_read

A, B, C = '127.77.7.7', '127.77.7.9', '127.77.8.8'


def main():
    exe = build('direct', main=HERE / 'direct_main.kry')
    site = Site()
    uport, heard = udp_echo('127.77.0.30', b'')
    _, ns = fake_dns('127.77.71.53', 53)
    other, named = fake_dns('127.77.71.54')
    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead.bind(('127.77.71.99', 53))
    srv = Server('direct', exe=exe, ip='127.0.0.1', prefix='', start=False)

    def hand(src4, src6='-', *names):
        tmp = srv.dir / 'direct.new'
        tmp.write_text(' '.join((src4, src6) + (names or ('127.77.71.53',))))
        for tries in range(100):
            try:
                os.replace(tmp, srv.dir / 'direct')
                break
            except PermissionError:
                # the test program is reading the one before this very moment
                if tries == 99:
                    raise
                time.sleep(0.02)
        time.sleep(0.4)

    with srv:
        srv.dir.mkdir(parents=True, exist_ok=True)
        hand(A)
        srv.start()

        def who(exit=NONE):
            c = srv.open('127.77.0.10', site.port, exit=exit)
            local = atext(c.local)
            c.sendall(b'who\n')
            said = exact(c, len(local)).decode()
            c.close()
            assert said == local, (said, local)
            return said

        assert who() == A, who()
        assert who(a16(C)) == C
        hand(B)
        assert who() == B
        hand(A)
        print('ok TCP leaves from the handed address, or from the generated one that was asked for')

        flow = srv.open('', 0, kind=2)

        def echo(text):
            flow.sendall(frame('127.77.0.30', uport, text))
            assert read_frame(flow)[2] == text
            return heard[-1]

        assert echo(b'1') == A
        threads = usage(srv.p.pid)[2]
        hand(B)
        assert echo(b'2') == B
        hand(A)
        assert echo(b'3') == A
        time.sleep(0.6)
        assert usage(srv.p.pid)[2] <= threads + 1, 'the old readers are still there'
        print('ok UDP leaves from it, and a source that changes under an open flow is taken at once')

        c = srv.open('', 0, kind=4)
        dns_ask(c, dns_msg(1, 'big.one'))
        assert len(dns_read(c)) > 3000
        assert set(ns['from']) == {A} and ns['tcp'] == 1, ns
        hand(B)
        ns['from'].clear()
        dns_ask(c, dns_msg(2, 'big.two'))
        assert len(dns_read(c)) > 3000
        assert set(ns['from']) == {B}, ns
        print('ok DNS by the handed name server, over UDP and TCP, from the handed address, also after a change')

        hand(B, '-', '127.77.71.99', '127.77.71.53')
        c.settimeout(2)
        dns_ask(c, dns_msg(3, 'big.three'))
        try:
            dns_read(c)
            raise AssertionError('the dead name server answered')
        except socket.timeout:
            pass
        dns_ask(c, dns_msg(3, 'big.three'))
        assert dns_read(c)[:2] == b'\0\3'
        c.close()
        print('ok a question asked again goes to the next handed name server')

        c = srv.open('127.77.71.54', other, kind=4)
        dns_ask(c, dns_msg(4, 'big.named'))
        assert len(dns_read(c)) > 3000
        assert set(named['from']) == {B} and named['tcp'] == 1, named
        c.close()
        print('ok a named name server too')

        # no source for the family: nothing leaves
        hand('-')
        seen, got = len(site.seen), len(heard)
        s = srv.signin()
        assert srv.ask(s, 1, host='127.77.0.10', port=site.port)[0] == 0, 'loopback with no loopback source is the system\'s own choice'
        s.close()
        time.sleep(0.2)
        seen = len(site.seen)
        t0 = time.time()
        s = srv.signin()
        assert srv.ask(s, 1, host='2620:fe99::1', port=80)[0] == 1
        assert srv.ask(s, 4, host='2620:fe99::1')[0] == 1
        assert time.time() - t0 < 0.5, 'it was tried'
        assert srv.ask(s, 3)[0] == 0, 'the connection is not usable after "no way out"'
        s.close()
        print('ok no IPv6 source: an IPv6 site and name server are refused at once')
        hand('-', '-')
        s = srv.signin()
        assert srv.ask(s, 1, host='8.8.8.8', port=53)[0] == 1
        assert srv.ask(s, 4, host='8.8.8.8')[0] == 1
        flow.sendall(frame('8.8.8.8', 9, b'nothing'))
        s.close()
        print('ok no IPv4 source: an IPv4 site and name server are refused')
        # a source that is not there: never an unbound socket instead
        hand('192.0.2.5')
        s = srv.signin()
        st = srv.ask(s, 1, host='8.8.8.8', port=53)[0]
        assert st == 1, st
        s.close()
        print('ok a source this PC does not have: refused, not sent from another one')
        assert srv.alive()
    print('PASS direct')


main()
