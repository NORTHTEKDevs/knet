# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The practice server in front of the tunnel (--way): every connection, every name and every datagram
of its clients goes through `knet tunnel` to vpnd, and nothing leaves any other way.

    t_front.py [parts]"""
import hashlib, pathlib, shutil, ssl, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from tun import *
sys.path.append(str(HERE.parent / 'server'))
import knetc
from testsite import BLOCK, TcpSite, UdpSite, closed_port, sha256

SITE, EXIT = '5.77.1.5', '127.77.201.1'


class Front(knetc.Server):
    """The server as the core starts it, with the port and the secret of a tunnel on standard input."""
    def __init__(self, name, tunnel, how='tunnel', exe=None):
        super().__init__(f'front-{name}-{os.getpid()}', exe=str(KNET), ip='127.0.0.1', prefix='', start=False)
        self.log = self.dir.with_suffix('.log')
        out = open(self.log, 'w')
        if exe:
            self.p = subprocess.Popen([str(exe), str(self.dir), '2', str(tunnel.port), tunnel.secret.hex()], stdin=subprocess.DEVNULL,
                                      stdout=out, stderr=subprocess.STDOUT, creationflags=HIDDEN)
        else:
            self.p = subprocess.Popen([self.exe, 'server', '--dir', str(self.dir), '--practice', '--parent', str(os.getpid()),
                                       '--way', f'{how}-{tunnel.port}'], stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT, creationflags=HIDDEN)
            self.p.stdin.write(tunnel.secret + struct.pack('>H', tunnel.port))
            self.p.stdin.flush()
        end = time.time() + 20
        while True:
            try:
                knetc.tcp_to((self.ip, self.port), timeout=1).close()
                break
            except OSError:
                assert self.p.poll() is None and time.time() < end, self.log.read_text()
                time.sleep(0.05)

    def __exit__(self, *a):
        super().__exit__(*a)
        shutil.rmtree(self.dir, ignore_errors=True)

    def status(self, host, port, limit=20):
        """How a request for a connection ends, and after how long."""
        s = self.signin(timeout=limit)
        a = time.time()
        r = self.ask(s, 1, host=host, port=port)[0]
        s.close()
        return r, time.time() - a

    def outside(self):
        """Its sockets that are not on this PC alone: none, whatever it does."""
        r = subprocess.run(['netstat', '-ano'], capture_output=True, text=True, creationflags=HIDDEN).stdout
        mine = [line.split() for line in r.splitlines() if line.split()[-1:] == [str(self.p.pid)]]
        assert mine, 'netstat shows nothing of the server'
        return [x for x in mine if x[0] == 'UDP' or not (x[1].startswith('127.0.0.1:') and (x[2].startswith('127.0.0.1:') or x[2] == '0.0.0.0:0'))]


class Stage:
    """vpnd, the tunnel to it, the practice server in front, a site."""
    def __init__(self, name, how='tunnel', exe=None, **options):
        self.v = Vpnd.wg(exit=EXIT, **options)
        self.v.map(SITE, '127.77.1.5')
        self.site = TcpSite('127.77.1.5')
        self.t = Tunnel(self.v.conf())
        self.t.state(2, 12)
        self.f = Front(name, self.t, how, exe)

    def names(self):
        """What the tunnel's own name server was asked. The tunnel's process asks it for the root, to see whether it is there."""
        return [n for n in self.v.facts()['names'] if n['name']]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.f.__exit__(*a)
        self.t.p.kill()
        self.site.close()
        self.v.close()


def question(name, kind=1):
    q = b''.join(bytes([len(w)]) + w.encode() for w in name.split('.')) + b'\0'
    return os.urandom(2) + b'\1\0\0\1\0\0\0\0\0\0' + q + bytes([0, kind, 0, 1])


def framed(q):
    return struct.pack('>H', len(q)) + q


def answer_of(s):
    return knetc.exact(s, int.from_bytes(knetc.exact(s, 2), 'big'))


class Lines:
    """A name server on 127.77.9.x with questions and answers as on a TLS line, but in the clear."""
    def __init__(self, ip, names, cut=(), slow=0, silent=False):
        self.names, self.cut, self.slow, self.silent = names, set(cut), slow, silent
        self.lines, self.asked = [], []
        self.l = socket.create_server((ip, 0))
        self.at = '%s:%d' % self.l.getsockname()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            c, _ = self.l.accept()
            self.lines.append(c)
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        try:
            while True:
                q = answer_of(c)
                at, words = 12, []
                while q[at]:
                    words.append(q[at + 1:at + 1 + q[at]].decode())
                    at += 1 + q[at]
                name, kind = '.'.join(words).lower(), q[at + 2]
                self.asked.append(name)
                if self.silent:
                    continue
                time.sleep(self.slow)
                a = self.names.get(name) if kind == 1 else None
                head = q[:2] + bytes([0x83 if name in self.cut else 0x81, 0x80 if name in self.names else 0x83, 0, 1, 0, 1 if a else 0, 0, 0, 0, 0])
                record = b'\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4' + socket.inet_aton(a) if a else b''
                c.sendall(framed(head + q[12:at + 5] + record))
        except (OSError, ConnectionError):
            pass


def by_tunnel():
    """Names, TCP, UDP and DNS connections, what is refused, and a tunnel that is gone and comes back."""
    with Stage('tunnel', names={'site.test': SITE, 'home.test': '192.168.1.1', 'cut.test': {'to': SITE, 'truncate': True}}) as s, UdpSite('127.77.1.5') as u:
        f = s.f
        assert f.signin().welcome['flags'] == 4, 'the tunnel has no IPv6'
        c = f.open('site.test', s.site.port)
        assert c.local == knetc.NONE, 'the address of the inner link is nobody\'s business'
        c.sendall(b'WHO\n')
        assert knetc.exact(c, len(EXIT)).decode() == EXIT
        c.close()
        c = f.open(SITE, s.site.port)
        c.sendall(b'GET 20000000\n')
        a, digest, n = time.time(), hashlib.sha256(), 0
        while n < 20_000_000:
            d = c.recv(1 << 18)
            digest.update(d)
            n += len(d)
        a = time.time() - a
        assert digest.hexdigest() == sha256(n)
        c.close()
        assert [x['name'] for x in s.names()] == ['site.test'], s.names()
        # an answer that is cut short is fetched whole by TCP
        assert f.status('cut.test', s.site.port)[0] == 0
        assert [x['over'] for x in s.names() if x['name'] == 'cut.test'] == ['udp', 'tcp'], s.names()
        # names Windows knows by itself, and where nobody may go
        for name, want in (('localhost', 2), (socket.gethostname(), 2), ('nothing.test', 2), ('home.test', 3), ('192.168.1.1', 3), ('127.0.0.1', 3)):
            assert f.status(name, 80)[0] == want, name
        assert f.status(SITE, closed_port())[0] == 1
        s.v.way('8.8.8.8', 'silent')
        s.v.names({'late.test': {'to': SITE, 'silent': True}})
        slow = threading.Thread(target=lambda: ends.append(f.status('8.8.8.8', 80)))
        ends = []
        slow.start()
        lost = threading.Thread(target=lambda: ends.append(f.status('late.test', 80)))
        lost.start()
        time.sleep(2)
        assert f.outside() == [], f.outside()
        slow.join()
        lost.join()
        assert [e[0] for e in ends] == [4, 4] and max(e[1] for e in ends) < 15, ends
        # UDP: there and back, not into the home network
        c = f.open('', 0, kind=2)
        for data in (b'x', BLOCK[:1200], BLOCK[:3000]):
            c.sendall(knetc.frame('192.168.1.1', 53, b'no') + knetc.frame(SITE, u.port, data))
            assert knetc.read_frame(c) == (SITE, u.port, EXIT.encode() + b'|' + data)
        c.close()
        # a DNS connection: many questions at once, each with its own answer; no IPv6 addresses
        c = f.open('', 0, kind=4)
        asked = [question('site.test' if i % 2 else f'no{i}.test', 1) for i in range(40)] + [question('site.test', 28)]
        c.sendall(b''.join(framed(q) for q in asked))
        got = {}
        for _ in asked:
            r = answer_of(c)
            got[r[:2]] = r
        for i, q in enumerate(asked):
            r = got[q[:2]]
            assert r[12:len(q)] == q[12:] and (r.endswith(socket.inet_aton(SITE)) if i % 2 else r[7] == 0), (i, r)
        c.close()
        # without the tunnel nothing works, at once and without another way
        port, secret = s.t.port, s.t.secret
        s.t.p.kill()
        s.t.p.wait()
        time.sleep(0.5)
        b = [f.status(SITE, s.site.port), f.status('new.test', 80)]
        assert b[0][0] in (1, 4) and b[1][0] in (1, 4), b
        assert f.outside() == [], f.outside()
        # the next one with the same port and secret: it goes on
        old, os.urandom = os.urandom, lambda n: secret if n == 32 else old(n)
        try:
            s.t = Tunnel(s.v.conf(), args=['--port', port])
        finally:
            os.urandom = old
        s.t.state(2, 12)
        assert s.t.port == port
        assert f.status('site.test', s.site.port)[0] == 0 and f.status('cut.test', s.site.port)[0] == 0
        assert f.alive()
    print(f'ok practice server and tunnel: 20 MB in {a:.1f} s; names, UDP and DNS go through the tunnel; what must not be reached is refused; '
          f'no socket of its own leaves; without the tunnel it fails after {b[0][1]:.1f} and {b[1][1]:.1f} s, and with the next one it goes on')


def far_away():
    """A server 400 ms away with a bad line: names and connections still come, a hundred at once too."""
    with Stage('far', names={f'n{i}.test': SITE for i in range(100)}) as s:
        s.v.trouble('both', delay=200, loss=0.01)
        a, took = s.f.status('n0.test', s.site.port)
        assert a == 0, a
        ends = []
        threads = [threading.Thread(target=lambda i=i: ends.append(s.f.status(f'n{i}.test', s.site.port))) for i in range(1, 100)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert [e[0] for e in ends] == [0] * 99, ends
    print(f'ok 400 ms away and 1% lost: a name and a connection in {took:.1f} s, of a hundred at once the slowest {max(e[1] for e in ends):.1f} s')


def forged():
    """tls: somebody answers in the place of 1.1.1.1. His certificate is refused, he hears no name, and nobody else is asked."""
    with Stage('forged', 'tls', names={'site.test': SITE}) as s:
        heard, tried = [], []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(s.f.dir / 'cert.pem', s.f.dir / 'key.pem')
        liar = socket.create_server(('127.77.9.9', 0))

        def lie():
            while True:
                c, _ = liar.accept()
                tried.append(1)
                try:
                    with context.wrap_socket(c, server_side=True) as t:
                        heard.append(t.recv(999))
                except OSError:
                    pass
        threading.Thread(target=lie, daemon=True).start()
        for a in ('1.1.1.1', '9.9.9.9'):
            s.v.map(f'{a}:853', '%s:%d' % liar.getsockname())
        r = s.f.status('site.test', s.site.port)
        assert r[0] == 4 and r[1] < 15, r
        assert tried and not any(heard), (tried, heard)
        assert s.names() == [], s.names()
        assert s.f.outside() == [], s.f.outside()
        assert s.f.status(SITE, s.site.port)[0] == 0
    print(f'ok over TLS a forged name server is refused ({len(tried)} tries), hears nothing, and nobody else is asked; the name fails after {r[1]:.1f} s')


def lines():
    """tls: questions share lines that stay open. (In the clear here, see build.sh.)"""
    known = {f'n{i}.test': SITE for i in range(300)} | {'cut.test': SITE}
    with Stage('lines', exe=os.environ.get('TUN_FRONT') or OUT / 'front.exe', names={'cut.test': SITE, 'n1.test': SITE}) as s:
        one, two = Lines('127.77.9.1', known, cut=['cut.test']), Lines('127.77.9.2', known, cut=['cut.test'])
        s.v.map('1.1.1.1:853', one.at)
        s.v.map('9.9.9.9:853', two.at)
        f = s.f
        assert f.status('n0.test', s.site.port)[0] == 0
        # cut short: taken as it is. The tunnel's own name server, whose people could forge it, hears nothing
        assert f.status('cut.test', s.site.port)[0] == 0
        c = f.open('', 0, kind=4)
        q = question('cut.test')
        c.sendall(framed(q))
        r = answer_of(c)
        assert r[:2] == q[:2] and r[2] & 2, r
        time.sleep(1)
        assert s.names() == [] and 'cut.test' in one.asked + two.asked, s.names()
        # many names over the same two lines
        for i in range(1, 200):
            c.sendall(framed(question(f'n{i}.test')))
        assert all(answer_of(c).endswith(socket.inet_aton(SITE)) for i in range(1, 200))
        assert len(one.lines) == len(two.lines) == 1, (len(one.lines), len(two.lines))
        # a line that ends is opened again, and the name that came just then is answered
        for x in one.lines + two.lines:
            x.shutdown(socket.SHUT_RDWR)
        assert f.status('n201.test', s.site.port)[0] == 0
        # one of the two says nothing more: the other is asked
        one.silent = True
        a = [f.status(f'n{i}.test', s.site.port) for i in range(210, 214)]
        assert [r for r, _ in a] == [0] * 4 and max(took for _, took in a) < 6, a
        two.silent = True
        b = f.status('n220.test', s.site.port)
        assert b[0] == 4 and b[1] < 15, b
        assert s.names() == [], s.names()
        c.close()
    print(f'ok over TLS 200 names share two lines; one cut short is taken as it is and never asked at the tunnel\'s own name server; a line that ends is '
          f'opened again; one server silent: {max(took for _, took in a):.1f} s, both: a failure after {b[1]:.1f} s')


if __name__ == '__main__':
    run_parts('front', [by_tunnel, far_away, forged, lines])
