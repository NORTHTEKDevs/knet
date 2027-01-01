# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Signed in but hostile: random and mutated requests and frames. The server lives."""
import os, random, socket, ssl, struct, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *

SEED = int(os.environ.get('SEED', random.randrange(1 << 30)))
count = {}
lock = threading.Lock()


def note(what, n=1):
    with lock:
        count[what] = count.get(what, 0) + n


def noise(r, n):
    return r.randbytes(n)


def mutate(r, b):
    b = bytearray(b)
    for i in range(r.choice((1, 1, 2, 5, 20))):
        op = r.randrange(5)
        if op == 0 and b:
            b[r.randrange(len(b))] = r.randrange(256)
        elif op == 1 and b:
            del b[r.randrange(len(b))]
        elif op == 2:
            b.insert(r.randrange(len(b) + 1), r.randrange(256))
        elif op == 3 and b:
            b[r.randrange(len(b))] = r.choice((0, 1, 127, 128, 192, 253, 254, 255))
        else:
            b += noise(r, r.randrange(1, 40))
    return bytes(b)


HOSTS = [b'127.77.0.10', b'::1', b'[::ffff:127.0.0.1]', b'10.0.0.1', b'127.1', b'a' * 253, b'a.' * 126, b'xn--.invalid',
         b'\xff\xfe\xc3', b'\xc3' * 100, b'x\0y', b'%s%n', b'..', b'-', b'[', b'1.2.3.4.5.6', b'999.999.999.999']


def a_request(r, site):
    kind = r.choice((1, 1, 1, 3, 3, 0, 5, 200, 4, 2))
    exit = r.choice((NONE, NONE, a16('127.77.0.200'), noise(r, 16), a16('8.8.8.8')))
    family = r.choice((0, 0, 4, 6, 1, 255))
    if kind == 1:
        host = r.choice(HOSTS + [noise(r, r.randrange(1, 254)), bytes(r.choice(b'ab-._:[]%') for i in range(r.randrange(1, 30)))])
        if not host.isascii() or not host.replace(b'.', b'').replace(b'-', b'').isalnum():
            pass
        port = r.choice((0, site.port, 65535, 25))
        if host == b'127.77.0.10':
            port = site.port
    else:
        host = r.choice((b'', b'', b'10.0.0.1', b'junk', noise(r, 20)))
        port = r.randrange(65536)
    return bytes([kind]) + exit + bytes([family, len(host)]) + host + struct.pack('>H', port)


def requests(srv, site, seed, n):
    """Mutated requests, pipelined a few at a time; a new connection when the old one is gone."""
    r = random.Random(seed)
    s = None
    for i in range(n):
        try:
            if s is None:
                s = srv.signin(timeout=5)
                note('connections')
            m = a_request(r, site)
            if r.random() < 0.08:
                m = mutate(r, m)
            if r.random() < 0.02:
                m = noise(r, r.randrange(1, 600))
            s.sendall(m)
            note('requests')
            s.settimeout(0.05 if len(m) < 21 or len(m) != 21 + m[18] else 3)
            st = exact(s, 17)[0]
            note('status %d' % st)
            # after a good TCP, UDP or DNS request the connection is something else
            if st == 0 and m[0] != 3:
                s.sendall(noise(r, r.randrange(1, 100)))
                s.close()
                s = None
        except (OSError, ssl.SSLError):
            if s:
                s.close()
            s = None
    if s:
        s.close()


def udp_frames(srv, seed, port, n):
    r = random.Random(seed)
    s = None
    for i in range(n):
        try:
            if s is None:
                s = srv.open('', 0, kind=2, family=r.choice((0, 0, 4, 6)), timeout=5)
                note('udp flows')
            ip = r.choice(('127.77.0.30', '127.77.0.30', '127.0.0.1', '10.0.0.1', '::1', '2001:db8::1', '0.0.0.0', '255.255.255.255'))
            size = r.choice((0, 1, 12, 100, 1500, 65507, 65535, r.randrange(65536)))
            f = frame(ip, r.choice((port, port, 0, 65535)), noise(r, min(size, 2000)) if size < 2000 else bytes(size))
            x = r.random()
            if x < 0.04:
                f = mutate(r, f)  # the framing is lost from here on
            elif x < 0.06:
                f = noise(r, r.randrange(1, 3000))
            s.sendall(f)
            note('udp frames')
            if x < 0.06 or r.random() < 0.01:
                s.close()
                s = None
            elif i % 50 == 0:
                s.settimeout(0.01)
                while s.recv(65536):
                    pass
        except (OSError, ssl.SSLError):
            if s and r.random() < 0.3:
                s.close()
                s = None
    if s:
        s.close()


def bad_dns():
    """A name server that answers with rubbish: cut, short, foreign ids, and TC with rubbish over TCP."""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(('127.77.0.54', 0))
    port = u.getsockname()[1]
    t = socket.socket()
    t.bind(('127.77.0.54', port))
    t.listen(64)
    r = random.Random(SEED)

    def udp():
        while True:
            try:
                d, a = u.recvfrom(65535)
            except ConnectionError:  # Windows: an earlier answer found nobody
                continue
            x = r.randrange(6)
            if x == 0:
                out = noise(r, r.randrange(0, 40))
            elif x == 1:
                out = noise(r, 65000)
            elif x in (2, 3):
                out = d[:2] + b'\x83\x80' + noise(r, r.randrange(0, 60))
            else:
                out = mutate(r, d)[:65000]
            u.sendto(out, a)

    def tcp():
        while True:
            c, _ = t.accept()
            try:
                c.settimeout(1)
                d = c.recv(2000)
                x = r.randrange(4)
                if x == 0:
                    c.sendall(noise(r, r.randrange(1, 100)))
                elif x == 1:
                    c.sendall(b'\xff\xff' + noise(r, 100))
                elif x == 2:
                    c.sendall(b'\xff\xff' + d[2:4] + bytes(65533))
                c.close()
                note('tcp lookups')
            except OSError:
                pass

    threading.Thread(target=udp, daemon=True).start()
    threading.Thread(target=tcp, daemon=True).start()
    return port


def dns_messages(srv, seed, port, n):
    r = random.Random(seed)
    s = None
    for i in range(n):
        try:
            if s is None:
                s = srv.open('127.77.0.54', port, kind=4, timeout=5)
                note('dns connections')
            body = noise(r, r.choice((0, 1, 11, 12, 13, 40, 512, 1232, 1233, 4000)))
            if r.random() < 0.1:
                body = noise(r, r.choice((65000, 65535)))
            m = struct.pack('>H', len(body)) + body
            x = r.random()
            if x < 0.03:
                m = mutate(r, m)
            s.sendall(m)
            note('dns messages')
            if x < 0.03 or r.random() < 0.01:
                s.close()
                s = None
            elif i % 20 == 0:
                s.settimeout(0.01)
                while s.recv(65536):
                    pass
        except (OSError, ssl.SSLError):
            if s and r.random() < 0.3:
                s.close()
                s = None
    if s:
        s.close()


def before_signin(srv, seed, n):
    r = random.Random(seed)
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    try:
        CTX.wrap_bio(inc, out).do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = out.read()
    for i in range(n):
        try:
            src = '127.77.%d.%d' % (r.randrange(10, 250), r.randrange(1, 250))
            if i % 3:
                s = tcp_to((srv.ip, srv.port), src, 5)
                s.sendall(mutate(r, hello) if i % 6 else noise(r, r.randrange(1, 2000)))
            else:
                s = srv.tls(src, 5)
                s.sendall(noise(r, r.choice((1, 32, 33, 34, 100, 20000))))
            s.close()
            note('strangers')
        except (OSError, ssl.SSLError):
            note('stranger refused')


def main():
    print('   seed %d' % SEED)
    site = Site()
    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind(('127.77.0.30', 0))

    def udp_echo():
        while True:
            try:
                d, a = echo.recvfrom(65535)
                echo.sendto(d, a)
            except ConnectionError:
                pass

    threading.Thread(target=udp_echo, daemon=True).start()
    dport = bad_dns()
    with Server('hostile', conf=['connect_seconds = 1', 'connect_seconds_all = 2', 'signin_seconds = 2']) as srv:
        base = usage(srv.p.pid)
        with SoakLock():
            jobs = [threading.Thread(target=requests, args=(srv, site, SEED + i, 1100)) for i in range(10)]
            jobs += [threading.Thread(target=udp_frames, args=(srv, SEED + 100 + i, echo.getsockname()[1], 2000)) for i in range(4)]
            jobs += [threading.Thread(target=dns_messages, args=(srv, SEED + 200 + i, dport, 1500)) for i in range(4)]
            jobs += [threading.Thread(target=before_signin, args=(srv, SEED + 300 + i, 150)) for i in range(2)]
            t0 = time.time()
            stop = t0 + 75
            for j in jobs:
                j.daemon = True
                j.start()
            top = 0
            while any(j.is_alive() for j in jobs) and time.time() < stop:
                time.sleep(1)
                assert srv.alive(), 'the server died: ' + srv.log.read_text()
                top = max(top, usage(srv.p.pid)[0])
            print('   %.0f s, unfinished senders: %d' % (time.time() - t0, sum(j.is_alive() for j in jobs)))
        print('  ', dict(sorted(count.items())))
        sent = count.get('requests', 0) + count.get('udp frames', 0) + count.get('dns messages', 0)
        assert sent >= 20000, sent
        time.sleep(3)
        assert srv.alive(), srv.log.read_text()
        c = srv.open('127.77.0.10', site.port, source='127.77.9.9')
        c.sendall(b'echo\nstill here')
        assert exact(c, 10) == b'still here'
        c.close()
        print('ok %d requests and frames; the server lives and answers; most memory %d KB, now %d KB, %d handles, %d threads (before: %s)'
              % ((sent, top) + usage(srv.p.pid) + (base,)))
    print('PASS hostile')


main()
