# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Stands in for `knet tunnel`: the same standard input and output, and the inner link,
which connects straight to the test sites on 127.77.x.y. Its source address there is the
address of the server in the file, so a site can see which server was used, and that it
was not home.

The process that knet starts is relay.exe (relay.kry), which passes its input and output
on to here, into the test's own process: KNET_TUNNEL = program(). Each one is a Tunnel.

<KNET_TEST>\\tunnel.mode (JSON) says how servers behave, by address:
    "up"             answers (also without an entry)     "up 800"   after that many ms
    "lame"           lets us in and answers names, but passes no connection on ("lame 800" too)
    "dead"           never answers, or stops answering: silent for 10 s, then state 3
    "gone"           the same, but state 3 comes at once
    "refuse <why>"   the server says no                  "crash"    the process ends
"*" is for all without an entry of their own, "six": true gives the tunnel IPv6.
<KNET_TEST>\\tunnel.log gets a line of JSON for each start, change and end.
"""
import hashlib
import json
import os
import re
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from beside import add_line

# several pretend internets fit next to each other, in the loop build 127.77.x to 127.80.x
NET = '127.' + os.environ.get('KNET_TEST_NET', '77')
NAMES = NET + '.73.53'


def named(a):
    """::1 to ::255 are the tunnel's own name servers."""
    return a[:15] == b'\0' * 15 and a[15] > 0


def pack16(ip):
    return b'\0' * 10 + b'\xff\xff' + socket.inet_aton(ip) if '.' in ip else socket.inet_pton(socket.AF_INET6, ip)


def text(a):
    if named(a):
        return NAMES
    return socket.inet_ntoa(a[12:]) if a[:12] == b'\0' * 10 + b'\xff\xff' else socket.inet_ntop(socket.AF_INET6, a)


def need(s, n):
    b = b''
    while len(b) < n:
        k = s.recv(n - len(b))
        if not k:
            return None
        b += k
    return b


def cut(s):
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('hh', 1, 0))
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    s.close()


class Tunnel:
    def __init__(self, s):
        self.s, self.f = s, s.makefile('rb')
        who = self.f.readline().decode().rstrip('\n').split('\t')
        self.pid, self.folder, self.arg = int(who[0]), who[1], dict(zip(who[2::2], who[3::2]))
        self.answers = threading.Event()
        self.state, self.over, self.last, self.server = 1, False, {}, ''
        self.lame = False
        self.open = set()
        self.listener = None

    def say(self, line):
        try:
            self.s.sendall(line.encode() + b'\n')
        except OSError:
            pass

    def log(self, what, **more):
        add_line(os.path.join(self.folder, 'tunnel.log'), json.dumps({'t': time.time(), 'pid': self.pid, 'what': what, **more}))

    def modes(self):
        try:
            with open(os.path.join(self.folder, 'tunnel.mode'), encoding='utf-8') as f:
                self.last = json.loads(f.read() or '{}')
        except FileNotFoundError:
            self.last = {}
        except (OSError, ValueError):
            pass  # it is being written
        return self.last

    def finish(self, how):
        """All of it ends, as when a process ends. The relay ends with its connection."""
        if self.over:
            return
        self.over = True
        self.log(how, server=self.server)
        self.answers.set()
        for x in [self.listener, *self.open, self.s]:
            if x:
                cut(x)

    # --- the inner link ---------------------------------------------------------------

    def track(self, s):
        self.open.add(s)
        if self.over:
            cut(s)
        return s

    def drop(self, s):
        cut(s)
        self.open.discard(s)

    def pipe(self, a, b):
        try:
            while True:
                d = a.recv(65536)
                self.answers.wait()
                if not d:
                    b.shutdown(socket.SHUT_WR)
                    return
                b.sendall(d)
        except OSError:
            self.drop(a)
            self.drop(b)

    def connection(self, c):
        try:
            self.serve(c)
        except OSError:
            self.drop(c)

    def no(self, c, status):
        try:
            c.sendall(bytes([status]))
        except OSError:
            pass
        c.close()
        self.open.discard(c)

    def serve(self, c):
        head = need(c, 53)
        if not head or head[:32] != self.secret:
            return self.drop(c)
        kind, a, port = head[32], text(head[35:51]), struct.unpack('>H', head[51:])[0]
        if kind == 3:
            if self.state != 2:
                return self.no(c, 8)
            c.sendall(b'\0' + pack16('10.9.0.2') + (pack16('fd00::2') if self.modes().get('six') else b'\0' * 16))
            c.close()
            return self.open.discard(c)
        # a silent server: the connection takes too long; no tunnel: said at once
        while not self.answers.wait(0.05):
            if self.state != 2:
                return self.no(c, 8)
        if kind == 1:
            if port == 853 and a in ('1.1.1.1', '9.9.9.9'):
                # names over TLS; the test build asks them in the clear (build.py)
                a = NAMES
            until = time.time() + 10
            while self.lame and a != NAMES:
                if self.state != 2 or time.time() > until:
                    return self.no(c, 4 if self.state == 2 else 8)
                time.sleep(0.05)
            s = self.track(socket.socket())
            s.settimeout(5)
            try:
                s.bind((self.server, 0))
                s.connect((a, port))
            except OSError as e:
                self.drop(s)
                return self.no(c, 4 if isinstance(e, TimeoutError) else 1)
            s.settimeout(None)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            c.sendall(b'\0')
            back = threading.Thread(target=self.pipe, args=(s, c), daemon=True)
            back.start()
            self.pipe(c, s)
            back.join()
            self.drop(s)
            return self.drop(c)
        u = self.track(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        u.bind((self.server, 0))
        c.sendall(b'\0')

        own = {}

        def back():
            while True:
                try:
                    d, f = u.recvfrom(65536)
                    # a name server is heard under the address it was asked at
                    c.sendall(struct.pack('>H', len(d)) + own.get(f[0], pack16(f[0])) + struct.pack('>H', f[1]) + d)
                except ConnectionResetError:
                    continue
                except OSError:
                    return
        threading.Thread(target=back, daemon=True).start()
        try:
            while h := need(c, 20):
                n = struct.unpack('>H', h[:2])[0]
                d = need(c, n) if n else b''
                if named(h[2:18]):
                    own[NAMES] = h[2:18]
                if self.answers.is_set():
                    u.sendto(d, (text(h[2:18]), struct.unpack('>H', h[18:])[0]))
        except OSError:
            pass
        self.drop(u)
        self.drop(c)

    def listen(self):
        while True:
            try:
                c, _ = self.listener.accept()
            except OSError:
                return
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=self.connection, args=(self.track(c),), daemon=True).start()

    # --- its life ------------------------------------------------------------------------

    def end(self):
        try:
            while self.f.read(100):
                pass
        except (OSError, ValueError):
            pass
        self.finish('end')

    def run(self):
        head = self.f.read(44)
        if len(head) < 44:
            return self.s.close()
        self.secret = head[:32]
        n, u, p = struct.unpack('>IHH', head[36:44])
        conf, user, password = (self.f.read(k).decode() if k else '' for k in (n, u, p))
        m = re.search(r'(?m)^remote (\S+) (\d+)|^Endpoint *= *(\S+):(\d+)', conf)
        self.server = m[1] or m[3]
        cert = re.search(r'(?s)<cert>.*</cert>', conf)
        self.log('start', server=self.server, kind=head[32], names=head[33], user=user, password=password, conf=conf, args=self.arg,
                 cert=hashlib.sha256(cert[0].encode()).hexdigest() if cert else '')
        self.listener = socket.socket()
        try:
            self.listener.bind(('127.0.0.1', int(self.arg.get('--port', 0))))
        except OSError:
            self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(200)
        threading.Thread(target=self.end, daemon=True).start()
        threading.Thread(target=self.listen, daemon=True).start()
        self.say(f'port {self.listener.getsockname()[1]}')
        self.say('state 1')
        began, heard, far, reach, since = time.time(), 0, 0, None, 0
        while not self.over:
            modes = self.modes()
            word, _, more = modes.get(self.server, modes.get('*', 'up')).partition(' ')
            t = time.time()
            if word == 'crash':
                return self.finish('crash')
            if word == 'refuse' and self.state != 4:
                self.say('state 4 ' + more)
                self.log('refused', server=self.server)
                self.state = 4
            if self.state == 4:
                pass
            elif word in ('up', 'lame') and t - began >= int(more or 0) / 1000:
                heard = t
                if self.state != 2:
                    self.say(f'net 10.9.0.2 {"fd00::2" if modes.get("six") else "-"} {NAMES}')
                    self.say('state 2')
                    self.log('up', server=self.server)
                    self.state, far, reach, since = 2, 0, None, t
                self.answers.set()
                if self.lame != (word == 'lame'):
                    self.lame, since = word == 'lame', t
                # that nothing gets through is known only after a while
                if reach != (not self.lame) and (not self.lame or t - since > 0.5):
                    reach = not self.lame
                    self.say(f'reach {int(reach)}')
                    self.log('reach', server=self.server, yes=reach)
                if t - far > 1:
                    far = t
                    self.say('far 42')
            else:
                self.answers.clear()
                if self.state == 2 and (word == 'gone' or t - heard > 10):
                    self.say('state 3 The server does not answer.')
                    self.log('lost', server=self.server)
                    self.state = 3
            time.sleep(0.03)
        self.answers.set()


def program(relay):
    """What KNET_TUNNEL is set to: relay.exe and the port of this process."""
    door = socket.socket()
    door.bind(('127.0.0.1', 0))
    door.listen(20)

    def run():
        while True:
            s, _ = door.accept()
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=lambda s=s: Tunnel(s).run(), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return f'"{relay}" {door.getsockname()[1]}'
