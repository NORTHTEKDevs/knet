# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""TCP, UDP, echo, DNS, every reply status, generated addresses, practice."""
import os, random, socket, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *


def status_of(srv, host, port, **kw):
    s = srv.signin()
    st, _ = srv.ask(s, 1, host=host, port=port, **kw)
    s.close()
    return st


def udp_echo(ip, tag):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, 0))
    seen = []

    def run():
        while True:
            d, a = u.recvfrom(65535)
            seen.append(a[0])
            u.sendto(tag + d, a)

    threading.Thread(target=run, daemon=True).start()
    return u.getsockname()[1], seen


def dns_msg(ident, name, flags=0x0100, extra=b''):
    q = b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0\0\1\0\1'
    return struct.pack('>HHHHHH', ident, flags, 1, 0, 0, 0) + q + extra


def fake_dns(ip='127.77.0.53', port=0):
    """Answers in reverse order in batches of 8; names starting with 'big' are cut
    short over UDP and whole over TCP."""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, port))
    port = u.getsockname()[1]
    t = socket.socket()
    t.bind((ip, port))
    t.listen(16)
    asked = {'udp': 0, 'tcp': 0, 'from': []}

    def udp():
        held = []
        while True:
            d, a = u.recvfrom(65535)
            asked['udp'] += 1
            asked['from'].append(a[0])
            if d[13:16] == b'big':
                u.sendto(d[:2] + b'\x83\x80' + d[4:], a)
                continue
            held.append((d[:2] + b'\x81\x80' + d[4:], a))
            if len(held) == 8:
                for r, a in reversed(held):
                    u.sendto(r, a)
                held = []

    def tcp():
        while True:
            c, peer = t.accept()
            asked['from'].append(peer[0])
            n = struct.unpack('>H', exact(c, 2))[0]
            d = exact(c, n)
            asked['tcp'] += 1
            r = d[:2] + b'\x81\x80' + d[4:] + b'R' * 3000
            c.sendall(struct.pack('>H', len(r)) + r)
            c.close()

    threading.Thread(target=udp, daemon=True).start()
    threading.Thread(target=tcp, daemon=True).start()
    return port, asked


def dns_ask(s, m):
    s.sendall(struct.pack('>H', len(m)) + m)


def dns_read(s):
    return exact(s, struct.unpack('>H', exact(s, 2))[0])


def main():
    site = Site()
    with Server('basic', conf=['connections = 40', 'connect_seconds = 3', 'connect_seconds_all = 5']) as srv:
        s = srv.signin()
        w = s.welcome
        assert w['flags'] & 6 == 6 and w['bits'] == 112 and w['prefix'] == a16('127.77.0.0') and w['public4'] == a16('127.77.0.1'), w
        print('ok welcome: flags %d, prefix /%d, public4 %s' % (w['flags'], w['bits'], atext(w['public4'])))

        for host in ('127.77.0.10', '127.77.0.10.nip.io'):
            t0 = time.time()
            c = srv.open(host, site.port)
            c.sendall(b'echo\nhello')
            assert exact(c, 5) == b'hello'
            assert atext(c.local).startswith('127.'), atext(c.local)
            c.close()
            print('ok TCP by %s, %d ms' % (host, (time.time() - t0) * 1000))

        for i in range(3):
            assert srv.ask(s, 3)[0] == 0
        print('ok echo, 3 times on one connection')

        # every reply status, each followed by a good request on the same connection
        closed = free_port('127.77.0.10')
        cases = [
            (1, dict(host='127.77.0.10', port=closed)),
            (2, dict(host='no-such-name.invalid', port=80)),
            (3, dict(host='127.0.0.1', port=site.port)),
            (3, dict(host='127.77.0.1', port=srv.port)),
            (3, dict(host='127.77.0.10', port=site.port, exit=a16('127.78.0.1'))),
            (5, dict(host='127.77.0.10', port=site.port, family=6)),
            (7, dict(host='bad host', port=80)),
            (7, dict(host='127.77.0.10', port=0)),
        ]
        for want, kw in cases:
            st, _ = srv.ask(s, 1, **kw)
            assert st == want, (want, st, kw)
            assert srv.ask(s, 3)[0] == 0, 'not usable after status %d' % want
        print('ok statuses 1 2 3 5 7, the connection is usable after each')
        s.sendall(bytes([9]) + bytes(18))
        assert exact(s, 17)[0] == 7 and s.recv(1) == b''
        print('ok an unreadable head: status 7 and closed')
        s.close()

        time.sleep(0.5)
        held = [srv.signin() for i in range(40)]
        extra = srv.signin()
        assert srv.ask(extra, 3)[0] == 6 and srv.ask(extra, 1, host='127.77.0.10', port=site.port)[0] == 6
        for h in held + [extra]:
            h.close()
        time.sleep(0.5)
        assert status_of(srv, '127.77.0.10', site.port) == 0
        print('ok status 6 over the limit of signed-in connections, and it recovers')

        # UDP to several destinations on one flow
        ports = [udp_echo('127.77.0.%d' % i, b'%d:' % i) for i in (20, 21, 22)]
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(('127.0.0.1', 0))
        silent.settimeout(1)
        c = srv.open('', 0, kind=2)
        c.sendall(frame('127.0.0.1', silent.getsockname()[1], b'must not leave'))
        c.sendall(frame('127.77.0.20', 0, b'port zero'))
        for round_ in range(20):
            for i, (p, _) in zip((20, 21, 22), ports):
                c.sendall(frame('127.77.0.%d' % i, p, b'x%d' % round_))
        got = sorted(read_frame(c) for _ in range(60))
        want = sorted(('127.77.0.%d' % i, p, b'%d:x%d' % (i, r)) for i, (p, _) in zip((20, 21, 22), ports) for r in range(20))
        assert got == want
        big = os.urandom(60000)
        c.sendall(frame('127.77.0.20', ports[0][0], big))
        assert read_frame(c)[2] == b'20:' + big
        try:
            silent.recvfrom(100)
            raise AssertionError('a datagram reached loopback')
        except socket.timeout:
            pass
        # a stranger's datagram to the flow's socket is not passed on
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(('127.77.0.99', 0))
        seen_port = []
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(('127.77.0.23', 0))
        probe.settimeout(3)
        c.sendall(frame('127.77.0.23', probe.getsockname()[1], b'who'))
        _, flow_addr = probe.recvfrom(100)
        u.sendto(b'intruder', flow_addr)
        time.sleep(0.2)
        probe.sendto(b'friend', flow_addr)
        assert read_frame(c)[2] == b'friend'
        c.close()
        print('ok UDP: 3 destinations, 60 datagrams, 60000 bytes, loopback and port 0 dropped, strangers not passed on')

        dport, asked = fake_dns()
        c = srv.open('127.77.0.53', dport, kind=4)
        for i in range(32):
            dns_ask(c, dns_msg(1000 + i, 'n%d.example' % i))
        got = [dns_read(c) for i in range(32)]
        ids = [struct.unpack('>H', g[:2])[0] for g in got]
        assert sorted(ids) == list(range(1000, 1032)) and ids != sorted(ids)
        for g in got:
            i = struct.unpack('>H', g[:2])[0] - 1000
            assert g[12:] == dns_msg(0, 'n%d.example' % i)[12:]
        dns_ask(c, dns_msg(77, 'big.example'))
        r = dns_read(c)
        assert len(r) > 3000 and r[2] & 2 == 0 and asked['tcp'] == 1, (len(r), asked)
        c.close()
        print('ok DNS: 32 at once answered out of order, a cut answer fetched by TCP (%d bytes)' % len(r))
        for host in ('', '10.0.0.1', '127.0.0.53'):
            q = srv.signin()
            st = srv.ask(q, 4, host=host)[0]
            assert st == 3, (host, st)
            assert srv.ask(q, 3)[0] == 0
            q.close()
        print('ok DNS: private or missing name server refused (no /etc/resolv.conf here), connection reusable')

        # 200 exit addresses inside the prefix, each seen by the site
        exits = ['127.77.%d.%d' % (100 + i // 100, 1 + i % 100) for i in range(200)]
        site.seen.clear()
        t0 = time.time()
        for e in exits:
            c = srv.open('127.77.0.10', site.port, exit=a16(e))
            c.sendall(b'who\n')
            assert exact(c, len(e)) == e.encode()
            assert atext(c.local) == e
            c.close()
        assert sorted(site.seen) == sorted(exits)
        print('ok 200 exit addresses, each seen by the site (%.1f s)' % (time.time() - t0))
        s = srv.signin()
        for bad in ('127.78.0.1', '8.8.8.8', '2001:db8::1'):
            assert srv.ask(s, 1, exit=a16(bad), host='127.77.0.10', port=site.port)[0] == 3, bad
            assert srv.ask(s, 2, exit=a16(bad))[0] == 3, bad
        print('ok an exit address outside the prefix is refused (TCP and UDP)')
        c = srv.open('', 0, kind=2, exit=a16('127.77.9.9'))
        c.sendall(frame('127.77.0.20', ports[0][0], b'z'))
        assert read_frame(c)[2] == b'20:z' and ports[0][1][-1] == '127.77.9.9'
        c.close()
        c = srv.open('127.77.0.53', dport, kind=4, exit=a16('127.77.9.8'))
        dns_ask(c, dns_msg(5, 'big.x'))
        assert dns_read(c)[:2] == b'\0\5'
        c.close()
        print('ok UDP and DNS from an exit address')
        time.sleep(1)
        kb, handles, threads = usage(srv.p.pid)
        print('   after all: %d KB, %d handles, %d threads, alive %s' % (kb, handles, threads, srv.alive()))
        assert threads < 20

    # the server's own name server (server.conf here, /etc/resolv.conf on Linux):
    # reached on port 53 only, whatever port the request names
    _, main_asked = fake_dns('127.77.61.53', 53)
    other, other_asked = fake_dns('127.77.61.53')
    with Server('ownns', conf=['nameserver = 127.77.61.53']) as srv:
        for named in (0, other, 53):
            c = srv.open('', named, kind=4, exit=a16('127.77.9.7'))
            dns_ask(c, dns_msg(9, 'big.own'))
            assert dns_read(c)[:2] == b'\0\x09'
            c.close()
        assert other_asked['udp'] + other_asked['tcp'] == 0, ('another port was reached', other_asked)
        assert main_asked['udp'] == 3 and main_asked['tcp'] == 3, main_asked
        print('ok DNS by the server\'s own name server, on port 53 whatever the request names')

    # Windows tries a refused port again for 2 s, so with 1 s it is too slow
    with Server('slow', conf=['connect_seconds = 1']) as srv:
        s = srv.signin()
        t0 = time.time()
        st = srv.ask(s, 1, host='127.77.0.10', port=free_port('127.77.0.10'))[0]
        assert st == 4 and 0.9 < time.time() - t0 < 1.9, (st, time.time() - t0)
        assert srv.ask(s, 3)[0] == 0
        print('ok status 4 after connect_seconds (%.2f s)' % (time.time() - t0))

    # the practice server: 127.0.0.1 only, the same refusals
    p = Server('practice', ip='127.0.0.1', prefix='', start=False)
    with p:
        p.start('--practice')
        c = p.open('127.77.0.10', site.port)
        c.sendall(b'echo\nhi')
        assert exact(c, 2) == b'hi'
        c.close()
        s = p.signin()
        assert p.ask(s, 4)[0] == 3
        assert p.ask(s, 1, host='192.168.1.1', port=80)[0] == 3
        assert p.ask(s, 1, exit=a16('203.0.113.9'), host='127.77.0.10', port=site.port)[0] == 3
        assert p.ask(s, 1, exit=a16('127.77.3.3'), host='127.77.0.10', port=site.port)[0] == 0
        print('ok practice: TCP, DNS without a server refused, private refused, only held exit addresses')
        import re
        net = subprocess.run(['netstat', '-ano'], capture_output=True, text=True, creationflags=0x08000000).stdout
        lines = [l.split() for l in net.splitlines() if 'LISTENING' in l and l.split()[-1] == str(p.p.pid)]
        assert [l[1] for l in lines] == ['127.0.0.1:%d' % p.port], lines
        print('ok practice listens on 127.0.0.1 only')
    print('PASS basic')


if __name__ == "__main__":
    main()
