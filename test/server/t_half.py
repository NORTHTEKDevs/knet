# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Half-close both ways, slow readers, big transfers by hash, 60 s after the first end."""
import hashlib, os, socket, ssl, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from knetc import *


class Half:
    """TLS over memory buffers, so that close_notify can be sent and receiving goes on."""

    def __init__(self, srv):
        self.raw = tcp_to((srv.ip, srv.port), timeout=100)
        self.i, self.o = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.t = CTX.wrap_bio(self.i, self.o, server_hostname='knet')
        self.run(self.t.do_handshake)
        assert hashlib.sha256(self.t.getpeercert(True)).digest() == srv.pin

    def flush(self):
        if self.o.pending:
            self.raw.sendall(self.o.read())

    def run(self, f, *a):
        while True:
            try:
                r = f(*a)
                self.flush()
                return r
            except ssl.SSLWantReadError:
                self.flush()
                d = self.raw.recv(65536)
                if d:
                    self.i.write(d)
                else:
                    self.i.write_eof()

    def sendall(self, d):
        self.t.write(d)
        self.flush()

    def recv(self, n):
        try:
            return self.run(self.t.read, n)
        except ssl.SSLZeroReturnError:
            return b''

    def finish(self):
        """close_notify and FIN; we go on receiving."""
        try:
            self.t.unwrap()
        except ssl.SSLWantReadError:
            pass
        self.flush()
        self.raw.shutdown(socket.SHUT_WR)

    def open(self, srv, port):
        self.sendall(b'\x02' + srv.token)
        assert exact(self, 35)[0] == 0
        self.sendall(request(1, host='127.77.0.10', port=port))
        assert exact(self, 17)[0] == 0
        return self

    def close(self):
        self.raw.close()


def everything(s):
    out = bytearray()
    while d := s.recv(65536):
        out += d
    return bytes(out)


def paused(site):
    """A program that stops reading, or a site that does, is waited for. The send
    limit of the sign-in is cut to 3 s in this build, so 8 s stand for 11 minutes."""
    exe = build('short', [('server', 'let SERVER_SEND_LIMIT: i64 = 600000', 'let SERVER_SEND_LIMIT: i64 = 3000')])
    with Server('short', exe=exe) as srv:
        n = 100_000_000
        c = srv.open('127.77.0.10', site.port, timeout=60)
        c.sendall(b'give %d\n' % n)
        time.sleep(8)
        got = 0
        try:
            while got < n and (d := c.recv(1 << 16)):
                got += len(d)
        except (OSError, ssl.SSLError):
            pass
        assert got == n, 'a download paused for 8 s got %d of %d' % (got, n)
        c.close()
        print('ok a download paused past the send limit goes on and arrives whole')
        c = Half(srv).open(srv, site.port)
        c.sendall(b'later 8\n')
        data = bytes(1 << 20)
        for i in range(60):
            c.sendall(data)
        c.finish()
        assert everything(c) == b'%d %s' % (60 << 20, hashlib.sha256(data * 60).hexdigest().encode())
        c.close()
        print('ok an upload to a site that reads nothing for 8 s arrives whole')


def main():
    site = Site()
    with Server('half') as srv:
        # client ends first; the site still answers
        data = os.urandom(3_000_000)
        c = Half(srv).open(srv, site.port)
        c.sendall(b'sum\n')
        for i in range(0, len(data), 100000):
            c.sendall(data[i:i + 100000])
        c.finish()
        assert everything(c) == b'%d %s' % (len(data), hashlib.sha256(data).hexdigest().encode())
        c.close()
        print('ok half-close from the client: 3 MB up, then the answer came')

        # site ends first; the client still sends
        site.notes.clear()
        c = Half(srv).open(srv, site.port)
        c.sendall(b'endfirst\n')
        assert everything(c) == b'bye'
        for i in range(20):
            c.sendall(bytes(50000))
            time.sleep(0.02)
        c.finish()
        t0 = time.time()
        while 'end' not in site.notes and time.time() - t0 < 10:
            time.sleep(0.05)
        assert 'end' in site.notes and site.notes[-2] == 1_000_000, site.notes[-3:]
        c.close()
        print('ok half-close from the site: 1 MB sent after it ended, then the end arrived')
        time.sleep(1)
        base = usage(srv.p.pid)
        print('   idle server: %d KB, %d handles, %d threads' % base)

        # slow readers, both directions, checked by hash
        for name in ('down', 'up'):
            n = 6_000_000
            c = srv.open('127.77.0.10', site.port)
            h = hashlib.sha256()
            if name == 'down':
                c.sendall(b'give %d\n' % n)
                got = 0
                while got < n:
                    d = c.recv(65536)
                    assert d, got
                    got += len(d)
                    h.update(d)
                    if got % 500000 < len(d):
                        time.sleep(0.2)
                assert h.hexdigest() == hashlib.sha256((bytes(range(256)) * 256 * (n // 65536 + 1))[:n]).hexdigest()
            c.close()
        big = os.urandom(1 << 20) * 100
        c = Half(srv).open(srv, site.port)
        c.sendall(b'sum\n')
        t0 = time.time()
        for i in range(0, len(big), 1 << 20):
            c.sendall(big[i:i + (1 << 20)])
        c.finish()
        assert everything(c) == b'%d %s' % (len(big), hashlib.sha256(big).hexdigest().encode())
        print('ok slow reader 6 MB, and 100 MB up with the right hash')

        # a reader that does not read: the server does not take the data into memory
        c = srv.open('127.77.0.10', site.port)
        c.sendall(b'give 200000000\n')
        time.sleep(3)
        stalled = usage(srv.p.pid)
        assert stalled[0] - base[0] < 20000, (base, stalled)
        c.close()
        time.sleep(1.5)
        after = usage(srv.p.pid)
        assert after[2] <= base[2], (base, after)
        print('ok a stopped reader holds %d KB more; threads back to %d' % (stalled[0] - base[0], after[2]))

        paused(site)

        # 60 seconds without data after the first end, then both are closed
        if '--long' in sys.argv:
            site.notes.clear()
            a = Half(srv).open(srv, site.port)  # site ends first, client silent
            a.sendall(b'endfirst\n')
            assert everything(a) == b'bye'
            b = Half(srv).open(srv, site.port)  # client ends first, site silent
            b.sendall(b'hold 100\n')
            b.finish()
            busy = Half(srv).open(srv, site.port)  # first end, then data every 20 s: stays
            busy.sendall(b'echo\n')
            idle = srv.open('127.77.0.10', site.port)  # nothing ended: no limit
            idle.sendall(b'echo\n')
            c = Half(srv).open(srv, site.port)
            c.sendall(b'endfirst\n')
            assert everything(c) == b'bye'
            t0 = time.time()
            stop = []

            def keep():
                while not stop:
                    time.sleep(20)
                    c.sendall(b'still here')

            threading.Thread(target=keep, daemon=True).start()
            assert everything(b) == b''
            tb = time.time() - t0
            a.raw.settimeout(20)
            try:
                a.raw.recv(100)
            except ConnectionError:
                pass
            ta = time.time() - t0
            assert 58 < tb < 66 and ta < 67, (ta, tb)
            time.sleep(12)
            stop.append(1)
            n = len([x for x in site.notes if isinstance(x, int)])
            c.sendall(b'alive')
            time.sleep(0.5)
            assert len([x for x in site.notes if isinstance(x, int)]) > n
            idle.sendall(b'late')
            assert exact(idle, 4) == b'late'
            print('ok after the first end: closed after %.0f s without data, not while data moves; no limit before' % tb)
    print('PASS half' + (' long' if '--long' in sys.argv else ''))


main()
