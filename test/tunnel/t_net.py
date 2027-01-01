# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Connections through `knet tunnel` to sites behind a VPN server (vpnd): bytes both ways, every kind
of end, trouble on the way, the server's moods.

    t_net.py [wg|udp|tcp] [parts]      WireGuard, OpenVPN over UDP, OpenVPN over TCP"""
import asyncio, hashlib, inspect, pathlib, statistics, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from tun import *
from testsite import BLOCK, TcpSite, UdpSite, closed_port, sha256

KIND = sys.argv.pop(1) if len(sys.argv) > 1 and sys.argv[1] in ('wg', 'udp', 'tcp') else 'wg'
# far.kry never connects to 127.x: these stand for the sites on loopback
SITE, PLACE = '5.77.1.5', '5.77.1.6'
# whom the tunnel calls to see whether anything gets through: all of them are one site here
DOORS = '9.9.9.9', '1.1.1.1', '8.8.8.8'
EXIT = '127.77.201.1'
LINGER = struct.pack('hh', 1, 0)


class Stage:
    """A server, the tunnel to it, a site at SITE and one at PLACE whose visitors `serve(conn)` serves,
    or `async serve(reader, writer)` during `crowd`."""
    def __init__(self, serve=None, up=True, **options):
        self.v = Vpnd.wg(exit=EXIT, **options) if KIND == 'wg' else Vpnd.ovpn(exit=EXIT, **options)
        self.site = TcpSite('127.77.1.5')
        self.v.map(SITE, '127.77.1.5')
        self.v.map(PLACE, '127.77.1.6')
        self.doors = TcpSite('127.77.1.7')
        for a in DOORS:
            self.v.map(a + ':443', self.doors.at)
        self.place = listener('127.77.1.6')
        self.serve, self.got = serve, []
        if not inspect.iscoroutinefunction(serve):
            threading.Thread(target=self.accept, daemon=True).start()
        self.t = Tunnel(*file_for(self.v))
        if up:
            self.t.state(2, 12)

    def accept(self):
        while True:
            try:
                conn, _ = self.place.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(conn,), daemon=True).start()

    def one(self, conn):
        with conn:
            try:
                self.got.append(self.serve(conn))
            except OSError as e:
                self.got.append(e)

    def served(self, n, limit=10):
        """What `serve` gave back for the first n visitors."""
        end = time.time() + limit
        while len(self.got) < n:
            assert time.time() < end, f'{len(self.got)} of {n} visitors after {limit} s'
            time.sleep(0.01)
        return self.got

    def open(self, port=None, limit=20):
        """A connection to the site, or with port 0 to the place."""
        s, status = self.t.inner(1, PLACE if port == 0 else SITE, self.place.getsockname()[1] if port == 0 else self.site.port, limit)
        assert status == 0, f'status {status}'
        return s

    def get(self, n, limit=60):
        """n bytes from the site; how many seconds it took."""
        a = time.perf_counter()
        with self.open(limit=limit) as s:
            s.sendall(b'GET %d\n' % n)
            have, digest = read_all(s)
        assert have == n and digest == sha256(n), f'{have} of {n} bytes, or wrong ones'
        return time.perf_counter() - a

    def put(self, n, limit=60):
        a = time.perf_counter()
        with self.open(limit=limit) as s:
            s.sendall(b'PUT %d\n' % n)
            write(s, n)
            line = s.recv(100)
        assert line.decode().strip() == sha256(n), line
        return time.perf_counter() - a

    def crowd(self, job, n, at_once):
        """Runs `async job(i, open)` for i below n, so many at once, all in one thread: a thread for
        each would measure Python. Returns what the jobs gave back."""
        head = self.t.secret + bytes([1, 0, 0]) + ip16(PLACE) + struct.pack('>H', self.place.getsockname()[1])

        async def connect():
            while True:
                try:
                    r, w = await asyncio.open_connection('127.0.0.1', self.t.port)
                    break
                except OSError as e:
                    # asyncio picks its port before it connects, and Windows may still keep that one for
                    # an earlier connection to the same place
                    if e.winerror not in (52, 10048):
                        raise
            w.write(head)
            status = await r.readexactly(1)
            assert status == b'\0', f'status {status[0]}'
            return r, w

        async def main():
            async with await asyncio.start_server(self.serve, sock=self.place, backlog=512):
                turns = asyncio.Semaphore(at_once)

                async def one(i):
                    async with turns:
                        return await job(i, connect)
                return await asyncio.gather(*[one(i) for i in range(n)])
        return asyncio.run(main())

    def states(self):
        with self.t.news:
            return [line for _, line in self.t.lines if line.startswith('state ')]

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        try:
            self.t.end() if kind is None else self.t.p.kill()
        finally:
            self.site.close()
            self.doors.close()
            self.place.close()
            self.v.close()


def listener(ip, port=0):
    s = socket.socket()
    s.bind((ip, port))
    # a positive number is cut to 200, and Python makes 0 of a negative one
    assert ctypes.WinDLL('ws2_32').listen(s.fileno(), -1024) == 0
    return s


def file_for(v):
    """The file for this server, and its kind. Riseup gives an IPv6 address that leads nowhere, which
    knet's own file for it ignores, and so does this one."""
    return (v.conf(), 1) if v.kind == 'wg' else (v.profile(KIND) + '\npull-filter ignore "ifconfig-ipv6"\n', 2)


def read_all(s):
    n, digest = 0, hashlib.sha256()
    while True:
        d = s.recv(1 << 18)
        if not d:
            return n, digest.hexdigest()
        n += len(d)
        digest.update(d)


def exactly(s, n):
    d = b''
    while len(d) < n:
        more = s.recv(n - len(d))
        assert more, f'the end after {len(d)} of {n} bytes'
        d += more
    return d


def write(s, n):
    while n:
        part = memoryview(BLOCK)[:n]
        s.sendall(part)
        n -= len(part)


def at_once(*jobs):
    """Runs them side by side; the first error of any."""
    errors, results = [], [None] * len(jobs)

    def run(i, job):
        try:
            results[i] = job()
        except BaseException as e:
            errors.append(e)
    threads = [threading.Thread(target=run, args=(i, j), daemon=True) for i, j in enumerate(jobs)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    if errors:
        raise errors[0]
    return results


class Flow:
    """UDP on the inner link."""
    def __init__(self, t):
        self.s, status = t.inner(2)
        assert status == 0, status
        self.have = b''

    def send(self, addr, port, data):
        self.s.sendall(struct.pack('>H', len(data)) + ip16(addr) + struct.pack('>H', port) + data)

    def receive(self, limit=3):
        """(address, port, data), or None."""
        self.s.settimeout(limit)
        while len(self.have) < 20 or len(self.have) < 20 + int.from_bytes(self.have[:2], 'big'):
            try:
                d = self.s.recv(1 << 18)
            except TimeoutError:
                return None
            assert d, 'the flow has ended'
            self.have += d
        n = int.from_bytes(self.have[:2], 'big')
        frame, self.have = self.have[:20 + n], self.have[20 + n:]
        return frame[2:18], int.from_bytes(frame[18:20], 'big'), frame[20:]


# --- bytes ---------------------------------------------------------------------------------------

def whole():
    """Down and up, small and large, alone and at once: every byte is right."""
    with Stage() as s:
        with s.open() as c:
            c.sendall(b'WHO\n')
            assert c.recv(99).split()[0].decode() == EXIT
        for n in (0, 1, 1379, 1380, 1381, 65536, 1_000_000):
            s.get(n)
            s.put(n)
        a = time.time()
        at_once(*[lambda: s.get(40_000_000), lambda: s.put(40_000_000)] * 2)
        a = time.time() - a
        assert s.states() == ['state 1', 'state 2'], s.states()
    print(f'ok down and up with the right bytes, 160 MB in four connections at once in {a:.1f} s; the site sees the server')


def many():
    """300 small connections at once."""
    async def serve(r, w):
        await r.readline()
        w.write(BLOCK[:20_000])
        await w.drain()
        w.close()

    async def job(i, connect):
        a = time.perf_counter()
        r, w = await connect()
        w.write(b'GET\n')
        d = await r.read(-1)
        w.close()
        assert d == BLOCK[:20_000], len(d)
        return time.perf_counter() - a
    with Stage(serve) as s:
        before = s.t.usage()
        a = time.time()
        took = s.crowd(job, 300, 300)
        a = time.time() - a
        s.v.wait(lambda f: f['stack']['connections'] == 0, 10, 'the connections to end')
        time.sleep(0.3)
        after = s.t.usage()
        assert after[1] <= before[1] + 2, (before, after)
        # a table that is full or an answer that got lost would take 31
        assert a < 20, a
    print(f'ok 300 connections at once: {a:.2f} s, the slowest {max(took):.2f} s, handles {before[1]} then {after[1]}')


def slow_reader():
    """A program that reads slowly: the far side waits for it, others do not."""
    with Stage() as s:
        n = 120_000_000
        with s.open() as c:
            c.sendall(b'GET %d\n' % n)
            digest, have, end = hashlib.sha256(), 0, time.time() + 4
            while time.time() < end:
                d = c.recv(65536)
                digest.update(d)
                have += len(d)
                time.sleep(0.05)
            most = s.t.usage()[0]
            fast = s.get(30_000_000)
            most = max(most, s.t.usage()[0])
            while True:
                d = c.recv(1 << 18)
                if not d:
                    break
                digest.update(d)
                have += len(d)
        assert have == n and digest.hexdigest() == sha256(n), have
        assert fast < 20, f'the other connection took {fast:.1f} s'
        # what may wait in the tunnel's process: the window of one connection and a little
        assert most < 45_000, f'{most} KB'
    print(f'ok a slow reader: the process keeps {most // 1024} MB at most, another connection got 30 MB in {fast:.1f} s meanwhile, then the rest came')


def slow_site():
    """A site that reads slowly: the program is made to wait."""
    n, pushed = 60_000_000, [0]

    def serve(conn):
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        digest, have, end = hashlib.sha256(), 0, time.time() + 4
        while have < n:
            d = conn.recv(65536 if time.time() < end else 1 << 18)
            digest.update(d)
            have += len(d)
            if time.time() < end:
                ahead.append(pushed[0] - have)
                time.sleep(0.05)
        conn.sendall(digest.hexdigest().encode())
        return have
    ahead = []
    with Stage(serve) as s:
        with s.open(0) as c:
            def push():
                while pushed[0] < n:
                    at = pushed[0] % len(BLOCK)
                    part = memoryview(BLOCK)[at:at + min(65536, n - pushed[0])]
                    c.sendall(part)
                    pushed[0] += len(part)
            t = threading.Thread(target=push, daemon=True)
            t.start()
            time.sleep(3)
            most = s.t.usage()[0]
            fast = s.put(30_000_000)
            t.join()
            assert c.recv(99).decode() == sha256(n)
        assert fast < 20, f'the other connection took {fast:.1f} s'
        assert most < 45_000, f'{most} KB'
        assert max(ahead) < 40_000_000, max(ahead)
    print(f'ok a slow site: at most {max(ahead) / 1e6:.0f} MB are on their way, the process keeps {most // 1024} MB, another connection sent 30 MB in {fast:.1f} s')


# --- ends ----------------------------------------------------------------------------------------

def ends():
    """Half-close both ways, a reset both ways, a program that goes away."""
    def serve(conn):
        word = conn.recv(5)
        if word == b'HALF\n':
            n, digest = read_all(conn)
            conn.sendall(f'{n} {digest}'.encode())
            return n
        if word == b'FRST\n':
            write(conn, 300_000)
            conn.shutdown(socket.SHUT_WR)
            return read_all(conn)
        if word == b'RSET\n':
            conn.sendall(b'x' * 1000)
            conn.recv(1)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER)
            return 'reset'
        # until the other side goes
        while conn.recv(65536):
            pass
        return 'end'
    with Stage(serve) as s:
        # the program ends its side first and still gets the answer
        with s.open(0) as c:
            c.sendall(b'HALF\n')
            write(c, 3_000_000)
            c.shutdown(socket.SHUT_WR)
            assert c.recv(200).decode() == f'3000000 {sha256(3_000_000)}'
            assert c.recv(1) == b''
        # the site ends its side first and still gets what the program sends
        with s.open(0) as c:
            c.sendall(b'FRST\n')
            assert read_all(c) == (300_000, sha256(300_000))
            time.sleep(0.5)
            write(c, 2_000_000)
        assert s.served(2)[1] == (2_000_000, sha256(2_000_000)), s.got
        # the site resets: that is no peaceful end
        with s.open(0) as c:
            c.sendall(b'RSET\n')
            assert exactly(c, 1000) == b'x' * 1000
            c.sendall(b'!')
            a = time.time()
            try:
                assert False, f'{c.recv(1)} instead of a reset'
            except ConnectionResetError:
                a = time.time() - a
            assert a < 1, a
        s.served(3)
        # the program resets, or is gone in the middle of a download
        c = s.open(0)
        c.sendall(b'WAIT\n')
        time.sleep(0.2)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER)
        c.close()
        assert isinstance(s.served(4)[3], ConnectionResetError), s.got
        c = s.open(0)
        c.sendall(b'WAIT\n')
        c.close()
        assert s.served(5)[4] == 'end', s.got
        for i in range(20):
            c = s.open()
            c.sendall(b'GET 50000000\n')
            c.recv(1000)
            c.close()
        s.v.wait(lambda f: f['stack']['connections'] == 0, 10, 'the connections to end')
    print('ok half-close both ways, a reset both ways, programs that go away in the middle')


def refusals():
    """Everything that does not lead to a connection."""
    with Stage() as s:
        for a in ('8.8.8.8', '8.8.4.4', '9.9.9.10', '149.112.112.112'):
            s.v.way(a, {'8.8.8.8': 'silent', '8.8.4.4': 'refuse', '9.9.9.10': 'unreachable', '149.112.112.112': 'prohibited'}[a])
        for addr, port, want in ((SITE, closed_port(), 1), ('8.8.4.4', 80, 1), ('9.9.9.10', 80, 1), ('149.112.112.112', 80, 1),
                                 ('2001:db8::1', 80, 5), ('127.0.0.1', 80, 5), ('0.0.0.0', 80, 5)):
            a = time.time()
            status = s.t.inner(1, addr, port)[1]
            assert status == want and time.time() - a < 1, (addr, status, time.time() - a)
        # a slow reader of the answer still gets it
        c = s.t.inner(1, SITE, closed_port(), wait=False)[0]
        time.sleep(1)
        assert c.recv(9) == b'\1'
        a = time.time()
        status = s.t.inner(1, '8.8.8.8', 80, limit=70)[1]
        a = time.time() - a
        assert status == 4 and 25 < a < 65, (status, a)
        assert s.states() == ['state 1', 'state 2'], s.states()
    print(f'ok refused, unreachable, forbidden, no IPv6: said at once; a silent host: given up after {a:.0f} s, and the tunnel stays up')


# --- UDP -----------------------------------------------------------------------------------------

def datagrams():
    """UDP both ways, of every size, in many flows, to two places from one flow."""
    with Stage(up=False) as s, UdpSite('127.77.1.5') as a, UdpSite('127.77.1.6') as b:
        s.t.state(2, 12)
        f = Flow(s.t)
        for n in (0, 1, 1200, 1392, 1393, 4000, 9000):
            f.send(SITE, a.port, BLOCK[:n])
            assert f.receive() == (ip16(SITE), a.port, EXIT.encode() + b'|' + BLOCK[:n]), n
        f.send(SITE, a.port, b'a')
        f.send(PLACE, b.port, b'b')
        assert {f.receive()[:2] for _ in range(2)} == {(ip16(SITE), a.port), (ip16(PLACE), b.port)}
        # many at once: what comes back is what was sent
        flows = [Flow(s.t) for _ in range(100)]
        for i, g in enumerate(flows):
            for j in range(10):
                g.send(SITE, a.port, b'%d %d' % (i, j))
        for i, g in enumerate(flows):
            back = {g.receive()[2] for _ in range(10)}
            assert back == {b'%s|%d %d' % (EXIT.encode(), i, j) for j in range(10)}, back
            g.s.close()
        # one flow in a hurry: three thousand full ones
        c = time.time()
        got, sent = 0, 0
        while got < 3000:
            while sent < 3000 and sent - got < 200:
                f.send(SITE, a.port, struct.pack('>I', sent) + BLOCK[:1200])
                sent += 1
            back = f.receive(1)
            if back is None:
                break
            assert back[2][len(EXIT) + 5:] == BLOCK[:1200]
            got += 1
        c = time.time() - c
        assert got > 2900, got
        # nobody there: nothing, and the flow lives on
        f.send(SITE, closed_port(), b'x')
        f.send(SITE, a.port, b'still')
        assert f.receive()[2].endswith(b'|still')
        f.s.close()
        # a frame in two halves, a wrong address, a destination that cannot be
        g = Flow(s.t)
        frame = struct.pack('>H', 4) + ip16(SITE) + struct.pack('>H', a.port) + b'half'
        g.s.sendall(frame[:11])
        time.sleep(0.1)
        g.s.sendall(frame[11:])
        assert g.receive()[2].endswith(b'|half')
        g.send('127.0.0.1', a.port, b'no')
        g.send('2001:db8::1', a.port, b'no')
        g.send(SITE, a.port, b'yes')
        assert g.receive()[2].endswith(b'|yes')
        g.s.close()
    print(f'ok UDP from 0 to 9000 bytes, 100 flows at once, {got} of 3000 full datagrams back in {c:.2f} s')


def dns_question(name, kind=1):
    q = b''.join(bytes([len(w)]) + w.encode() for w in name.split('.')) + b'\0'
    return os.urandom(2) + b'\1\0\0\1\0\0\0\0\0\0' + q + bytes([0, kind, 0, 1])


def names():
    """The tunnel's own name server, asked under the address ::1, by UDP and by TCP."""
    with Stage(names={'site.test': '5.77.1.5'}) as s:
        f = Flow(s.t)
        q = dns_question('site.test')
        f.send('::1', 53, q)
        addr, port, answer = f.receive()
        assert addr == ip16('::1') and port == 53 and answer[:2] == q[:2] and answer.endswith(socket.inet_aton('5.77.1.5')), (addr, answer)
        q = dns_question('nothing.test')
        f.send('::1', 53, q)
        answer = f.receive()[2]
        assert answer[:2] == q[:2] and answer[3] & 15 == 3, answer
        c, status = s.t.inner(1, '::1', 53)
        assert status == 0, status
        q = dns_question('site.test')
        c.sendall(struct.pack('>H', len(q)) + q)
        n = int.from_bytes(exactly(c, 2), 'big')
        assert exactly(c, n).endswith(socket.inet_aton('5.77.1.5'))
        c.close()
    print("ok the tunnel's name server by UDP and by TCP, under the address that was asked")


# --- trouble -------------------------------------------------------------------------------------

def far_and_lossy():
    """A server on the other side of the world with a bad line: 200 ms, 1% of the packets lost."""
    with Stage() as s:
        s.v.trouble('both', delay=100, loss=0.01)
        time.sleep(0.5)
        down, up, first = at_once(lambda: s.get(2_000_000, 90), lambda: s.put(2_000_000, 90), lambda: s.get(1))
        assert s.states() == ['state 1', 'state 2'], s.states()
        assert max(down, up) < 60, (down, up)
        # then nothing happens, and how far it is is measured now and then
        s.v.trouble('both', delay=100)
        if KIND == 'wg':
            end = time.time() + 40
            while (far := int([l for _, l in s.t.lines if l.startswith('far ')][-1].split()[1])) < 200:
                assert time.time() < end, s.t.lines
                time.sleep(0.2)
        else:
            # there the server's own pings say that it is alive, so it is measured when the tunnel begins
            t = Tunnel(*file_for(s.v))
            far = int(t.wait('far ', 15).split()[1])
            t.end()
        assert 200 <= far < 300, far
    print(f'ok 200 ms and 1% lost: 2 MB down in {down:.1f} s and up in {up:.1f} s at the same time, one byte in {first:.2f} s; far {far}')


def silent(seconds):
    """The server says nothing for a while, in the middle of a download and an upload. The far side of
    a download tries again after longer and longer pauses, so that it may take as long again as the
    silence did until it goes on; what the tunnel itself needs is seen by a new connection."""
    with Stage() as s:
        s.v.trouble('both', rate=40, queue=100)

        def quiet():
            time.sleep(2)
            s.v.trouble('both', silent=True)
            time.sleep(seconds)
            s.v.trouble('both', rate=40, queue=100)
            back = time.time()
            s.t.state(2, 15)
            s.get(1)
            return back, time.time() - back
        n = 10_000_000
        ended = [0, 0]
        # after a long silence an OpenVPN server has a new session for us and may know nothing of what
        # went through the old one: far.kry finds that out when it asks, after 75 s without a word
        goes_on = KIND == 'wg' or seconds < 15

        def job(i, f):
            try:
                f(n, 110 if goes_on else seconds + 10)
            except (OSError, AssertionError):
                if goes_on:
                    raise
            ended[i] = time.time()
        back, fresh = at_once(quiet, lambda: job(0, s.get), lambda: job(1, s.put))[0]
        took = [e - back for e in ended]
        assert min(took) > 0, 'it was over before'
        return took, fresh, s.states(), list(s.t.lines)


def silent_shortly():
    took, fresh, states, _ = silent(5)
    assert states == ['state 1', 'state 2'], states
    assert max(took) < 30 and fresh < 8, (took, fresh)
    print(f'ok the server silent for 5 s: never down; a new connection {fresh:.1f} s after it, the transfers from before end {took[0]:.1f} (down) and {took[1]:.1f} s (up) after it')


def silent_for_long():
    took, fresh, states, lines = silent(30)
    # it may be 1 for a moment before it is 3
    said = [x[:7] for x in states if x != 'state 1'][:3]
    assert said == ['state 2', 'state 3', 'state 2'] and states[-1] == 'state 2', states
    at = [a for a, l in lines if l.startswith('state 3')][0] - [a for a, l in lines if l == 'state 2'][0] - 2
    assert at < 16, at
    assert fresh < 12 and (KIND != 'wg' or took[0] < 80 and took[1] < 30), (took, fresh)
    print(f'ok the server silent for 30 s: state 3 {at:.1f} s after it began; a new connection {fresh:.1f} s after it'
          + (f', the transfers from before end {took[0]:.1f} (down) and {took[1]:.1f} s (up) after it' if KIND == 'wg' else ''))


def passes_nothing():
    """A server that is still there, as its pings or its new keys say, but passes nothing on any more: that
    is no way out, and is said. Then it passes on again."""
    def passes(on):
        s.v.echo(on)
        s.v.names({'.': None if on else {'silent': True}})
        for a in (SITE, *DOORS):
            s.v.way(a, 'real' if on else 'silent')
        s.v.way('others', 'unreachable' if on else 'silent')

    def asks():
        f = None
        while not stop[0]:
            try:
                f = f or Flow(s.t)
                f.send(SITE, 9, b'?')
            except (OSError, AssertionError):
                f = None
            time.sleep(0.5)
    stop, dead = [False], 'state 3 The server lets us in, but nothing comes back through the tunnel.'
    with Stage(**({'clients': 2} if KIND == 'wg' else {'ping': 1})) as s:
        s.get(1000)
        time.sleep(6)
        assert s.states() == ['state 1', 'state 2'], s.states()
        passes(False)
        at, a = len(s.t.lines), time.time()
        threading.Thread(target=asks, daemon=True).start()
        try:
            s.t.wait('state 1', 15, at)
            one = time.time() - a
            waits = s.t.inner(1, SITE, s.site.port, limit=30, wait=False)[0]
            s.t.wait(dead, 25, at)
            three = time.time() - a
            assert waits.recv(9) == b'\x08', 'who waits for a connection is told'
            tries = s.v.facts().get('clients_total', 1) - 1
            assert tries < 6, tries
            # one that begins now is let in, and finds out
            u = Tunnel(s.v.conf(2), 1) if KIND == 'wg' else Tunnel(*file_for(s.v))
            try:
                u.wait(dead, 20)
                said = [l for _, l in u.lines if l.startswith('state ')]
                assert said == ['state 1', 'state 2', dead.replace('3', '1'), dead], said
            finally:
                u.p.kill()
            said = [l for _, l in s.t.lines[at:] if l.startswith('state ')]
            assert not any(l.startswith('state 2') for l in said) and said[-1] == dead, said
            passes(True)
            a = time.time()
            s.t.state(2, 20)
            back = time.time() - a
            assert s.get(1000, 20) < 5
        finally:
            stop[0] = True
    print(f'ok a server that still answers but passes nothing on: state 1 after {one:.1f} s, 3 after {three:.1f} s and never 2 meanwhile'
          + (f' ({tries} new sessions)' if KIND != 'wg' else '') + f'; one that begins there says the same; it passes on again: up after {back:.1f} s')


def no_further():
    """A server that lets us in and answers names, but no connection gets through it: it is up, and that
    it leads nowhere is said. Then it leads somewhere again."""
    def passes(on, how='silent'):
        for a in (SITE, PLACE, *DOORS):
            s.v.way(a, 'real' if on else how)

    def reach(n, limit, at, t=None):
        a = time.time()
        (t or s.t).wait(f'reach {n}', limit, at)
        return time.time() - a
    with Stage(**({'clients': 2} if KIND == 'wg' else {})) as s:
        first = reach(1, 2, 0)
        time.sleep(1)  # the other two may arrive a moment later
        calls = len(s.doors.visitors)
        assert 1 <= calls <= 3, calls
        # while programs get their answers nobody is called
        for _ in range(12):
            s.get(1000)
            time.sleep(0.5)
        assert len(s.doors.visitors) == calls, s.doors.visitors
        passes(False)
        at = len(s.t.lines)
        waits = s.t.inner(1, SITE, s.site.port, limit=60, wait=False)[0]
        noticed = reach(0, 14, at)
        u = Tunnel(s.v.conf(2), 1) if KIND == 'wg' else Tunnel(*file_for(s.v))
        try:
            u.state(2, 12)
            begins = reach(0, 7, 0, u)
        finally:
            u.p.kill()
        passes(True)
        back = reach(1, 14, at)
        waits.close()
        # somebody on the way says no to everybody
        passes(False, 'refuse')
        time.sleep(1)
        at = len(s.t.lines)
        assert s.t.inner(1, SITE, s.site.port)[1] == 1
        refused = reach(0, 16, at)
        # who answers a program is proof enough
        s.v.way(SITE, 'real')
        at = len(s.t.lines)
        s.get(1000)
        proof = reach(1, 1, at)
        assert s.states() == ['state 1', 'state 2'], s.states()
    print(f'ok a server that passes no connection on: said {begins:.1f} s after it came up, {noticed:.1f} s after a program asked in vain '
          f'({refused:.1f} s when it refuses all), and never down; that it leads somewhere again {back:.1f} s later, or with the first '
          f'program that gets an answer ({proof * 1000:.0f} ms); at the start {first * 1000:.0f} ms')


def only_sends():
    """A program that only sends, to somebody who never answers: the server is asked now and then whether
    it is there, answers, and nothing is torn down. Nor when its name server does not know that answer."""
    with Stage(**({} if KIND == 'wg' else {'ping': 1})) as s, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as deaf:
        deaf.bind(('127.77.1.5', 0))
        f = Flow(s.t)

        def send(seconds):
            end = time.time() + seconds
            while time.time() < end:
                f.send(SITE, deaf.getsockname()[1], BLOCK[:500])
                time.sleep(0.1)

        def asked():
            return sum(x['name'] in ('', '.') for x in s.v.facts()['names'])
        send(24)
        n = asked()
        s.v.names({'.': {'silent': True}})
        send(14)
        assert s.states() == ['state 1', 'state 2'], s.states()
        assert 4 <= n <= 7, f'{n} questions in 24 s'
        assert s.v.facts().get('clients_total', 1) == 1 and s.v.facts()['clients'][0]['handshakes'] == 1, s.v.facts()['clients']
        assert s.get(1000) < 2
    print(f'ok a program that only sends for 38 s: asked {n} times in the first 24 s, always answered, the same session all the time')


def restarted():
    """The server is started again and knows nobody any more."""
    with Stage() as s:
        s.get(1_000_000)
        time.sleep(1)
        c = s.open()
        s.v.forget()
        a = time.time()
        s.get(1000, 30)
        a = time.time() - a
        # the old connection does not hang for ever: it goes on or it ends
        c.settimeout(30)
        try:
            c.sendall(b'WHO\n')
            old = 'goes on' if c.recv(99) else 'has ended'
        except ConnectionError:
            old = 'is reset'
        c.close()
        s.t.state(2, 1)
        assert a < 20, a
    print(f'ok the server was started again: a new connection works {a:.1f} s later, one from before {old}')


def new_keys():
    """The server wants new keys again and again while the line is full."""
    with Stage() as s:
        stop = [False]
        asked = []

        def nag():
            while not stop[0]:
                time.sleep(0.7)
                asked.append(s.v.renegotiate())

        def load():
            try:
                return at_once(lambda: s.get(200_000_000), lambda: s.put(60_000_000))
            finally:
                stop[0] = True
        down, up = at_once(load, nag)[0]
        assert s.states() == ['state 1', 'state 2'], s.states()
        # the last one may have been asked for when the load was over: it is on its way
        assert len(asked) >= 2, asked
        shakes = s.v.wait(lambda f: f['clients'][0]['handshakes'] >= 3, 10, 'the new keys')['clients'][0]['handshakes']
    print(f'ok new keys {shakes} times under load: 200 MB down in {down:.1f} s and 60 MB up in {up:.1f} s')


def killed():
    """The process is ended in the middle: the programs notice at once."""
    with Stage() as s:
        s.v.trouble('both', rate=40)
        c, f = s.open(), Flow(s.t)
        c.sendall(b'GET 50000000\n')
        c.recv(1000)
        s.t.p.kill()
        a = time.time()
        for x in (c, f.s):
            x.settimeout(3)
            try:
                while x.recv(1 << 18):
                    pass
            except ConnectionError:
                pass
        a = time.time() - a
        assert a < 1, a
    print(f'ok the process was killed: its connections end after {a * 1000:.0f} ms')


# --- OpenVPN only ----------------------------------------------------------------------------------

def login():
    """A server that wants a user and a password: none, the wrong ones, the right ones."""
    with Vpnd.ovpn(preset='vpngate', user='vpn:vpn', exit=EXIT) as v:
        none = Tunnel(v.profile(KIND), 2, wait=False)
        wrong = Tunnel(v.profile(KIND), 2, 'vpn', 'secret')
        right = Tunnel(v.profile(KIND), 2, 'vpn', 'vpn')
        try:
            said = [t.wait('state 4 ', 20) for t in (none, wrong)]
            assert [t.p.wait(5) for t in (none, wrong)] == [2, 2]
            assert all(x.endswith('.') and 'password' in x for x in said), said
            right.state(2, 15)
            right.end()
            # it said goodbye; over TCP the end of the connection says it
            v.wait(lambda f: f['exits'] == 1 or KIND == 'tcp' and not any(c['up'] for c in f['clients']), 3, 'the goodbye')
        finally:
            for t in (none, wrong, right):
                t.p.kill()
    print(f'ok login: "{said[0][8:]}", "{said[1][8:]}", and with the right one it is up; the server is told when we leave')


def next_server():
    """A file with several servers: one that says nothing, one that is not there, one that works."""
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(('127.0.0.1', 0))
    with Vpnd.ovpn(exit=EXIT) as v:
        text = v.profile(KIND)
        line = next(x for x in text.splitlines() if x.startswith('remote '))
        others = f'remote 127.0.0.1 {silent.getsockname()[1]} udp\nremote 127.0.0.1 {free_udp()} udp\n'
        t = Tunnel(text.replace(line, others + ' '.join(line.split()[:3]) + ' ' + KIND), 2)
        try:
            a = t.state(2, 20)
            t.end()
        finally:
            t.p.kill()
        assert 3.5 < a < 12, a
    print(f'ok of three servers in the file the first says nothing and the second is not there: up with the third after {a:.1f} s')


def told():
    """The server says that it starts again, or gives us another address."""
    with Stage() as s:
        time.sleep(1)
        c = s.open()
        before = s.v.facts()['clients_total']
        a = time.time()
        assert s.v.restart() == 1
        s.v.wait(lambda f: f['clients_total'] > before and any(x['up'] for x in f['clients']), 15, 'the next session')
        s.t.state(2, 15)
        s.get(1000, 20)
        a = time.time() - a
        c.close()
        c = s.open()
        at = len(s.t.lines)
        s.v.fresh()
        s.v.forget()
        s.t.wait('net 10.42.', 40, at)
        s.t.state(2, 15)
        s.get(1000, 20)
        # what belonged to the old address is over
        c.settimeout(5)
        try:
            c.sendall(b'WHO\n')
            assert c.recv(99) == b'', 'the old address still answers'
        except ConnectionError:
            pass
        c.close()
        nets = [l for _, l in s.t.lines if l.startswith('net ')]
        assert nets[-1] not in nets[:-1], nets
    print(f'ok told that the server starts again: works again after {a:.1f} s; another address: said, and connections of the old one end')


# --- how many, how quick -------------------------------------------------------------------------

def thousands():
    """Connections one after another, eight at a time: nothing is left of them."""
    async def serve(r, w):
        try:
            while await r.read(100):
                w.write(b'y' * 3000)
        except OSError:
            pass
        w.close()

    async def job(i, connect):
        r, w = await connect()
        w.write(b'x')
        # some do not wait for what they asked for
        if i % 8 != 1:
            await r.readexactly(3000)
        # most end by a reset: nothing of those stays in Windows' tables
        if i % 6:
            w.transport.abort()
        else:
            w.close()
            await w.wait_closed()
    with Stage(serve) as s:
        def settled():
            s.v.wait(lambda f: f['stack']['connections'] == 0, 10, 'the connections to end')
            time.sleep(0.5)
            return s.t.usage()
        s.crowd(job, 500, 8)
        before = settled()
        s.place = listener('127.77.1.6')
        a = time.time()
        s.crowd(job, 2500, 8)
        a = time.time() - a
        after = settled()
        assert after[1] <= before[1] + 2 and after[0] < before[0] + 400, (before, after)
        s.get(1000)
    print(f'ok 3000 connections one after another ({2500 / a:.0f} each second): {before[0]} KB and {before[1]} handles after 500 of them, {after[0]} KB and {after[1]} at the end')


def old_ports():
    """A site that ends the connections itself remembers each for a minute, and takes a call from the
    same port for a part of the old one, whatever is said to it: no port is used again so soon. The
    next tunnel with the same address knows nothing of that: where it meets such a port it calls from
    another."""
    async def serve(r, w):
        await r.readline()
        w.write(b'y' * 100)
        await w.drain()
        w.close()

    async def job(i, connect):
        a = time.perf_counter()
        r, w = await connect()
        a = time.perf_counter() - a
        w.write(b'GET\n')
        d = await r.read(-1)
        w.close()
        assert d == b'y' * 100, len(d)
        return a
    with Stage(serve) as s:
        port = s.place.getsockname()[1]
        a = time.time()
        slowest = max(s.crowd(job, 3000, 8))
        a = time.time() - a
        # who meets an old connection and does not know what to do waits for half a minute
        assert slowest < 3, slowest
        text = f'ok 3000 connections that the site ends ({3000 / a:.0f} each second), none waits longer than {slowest:.2f} s'
        if KIND == 'wg':
            s.t.end()
            s.t = Tunnel(*file_for(s.v))
            s.t.state(2, 12)
            s.place = listener('127.77.1.6', port)
            slowest = max(s.crowd(job, 1000, 8))
            assert slowest < 3, slowest
            text += f', and none of 1000 from the next tunnel longer than {slowest:.2f} s'
    print(text)


def how_quick():
    """What a new connection takes on top of the way there and back."""
    with Stage() as s, UdpSite('127.77.1.5') as u:
        f = Flow(s.t)

        def echo():
            a = time.perf_counter()
            f.send(SITE, u.port, b'x')
            assert f.receive()
            return (time.perf_counter() - a) * 1000

        def connect():
            a = time.perf_counter()
            c = s.open()
            a = (time.perf_counter() - a) * 1000
            c.close()
            return a
        near = statistics.median(echo() for _ in range(50)), statistics.median(connect() for _ in range(50))
        s.v.trouble('both', delay=40)
        far = statistics.median(echo() for _ in range(15)), statistics.median(connect() for _ in range(15))
        # more than the way there and back, but nothing near a second one
        assert far[1] - far[0] < 30, far
        f.s.close()
    print(f'ok a new connection takes {near[1]:.2f} ms (a datagram there and back {near[0]:.2f}), '
          f'with 80 ms to the server {far[1]:.1f} ms (a datagram {far[0]:.1f})')


def speed():
    """One download and one upload of 300 MB with nothing else going on."""
    n, text = 300_000_000, []
    with Stage() as s:
        for what, f in (('down', s.get), ('up', s.put)):
            a = s.t.usage()[2]
            took = f(n, 100)
            text.append(f'{what} {n * 8 / took / 1e6:.0f} Mbit/s ({s.t.usage()[2] - a:.2f} s of processor in {took:.2f})')
            # up over a TCP server is not ours here: between two programs of one machine
            # Windows keeps no more than 64 KB under way (a real way gets a window of its own)
            assert took < (45 if KIND == 'tcp' and what == 'up' else 24), f'{what}: {took:.1f} s'
    print(f'ok {KIND}: 300 MB in one connection ' + ', '.join(text))


if __name__ == '__main__':
    # the slowest first
    parts = [silent_for_long, passes_nothing, no_further, only_sends, far_and_lossy, refusals, thousands, old_ports, silent_shortly, restarted, slow_reader,
             slow_site, whole, many, ends, datagrams, names, killed]
    # a WireGuard client begins with new keys by itself, every two minutes
    run_parts(f'net {KIND}', parts if KIND == 'wg' else [new_keys, login, next_server, told] + parts, [how_quick, speed], [KIND])
