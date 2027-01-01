# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The stranger's and the user's side, run in the cli namespace of the test machine.

    python3 -I cli.py <pairing code> basic|refuse|strangers|soak|idle|speed
"""
import concurrent.futures, hashlib, ipaddress, os, random, socket, ssl, struct, subprocess, sys, threading, time
sys.path.insert(0, '/root/t')
from knetc import *

code, part = sys.argv[1], sys.argv[2]
pin, token, host, port = read_code(code)
srv = Server.__new__(Server)
srv.pin, srv.token, srv.ip, srv.port = pin, token, host, port
V4, V6, SITE = '45.90.2.2', '2620:fe99:e::2', 7000
fails = []


def check(what, good, more=''):
    print('%s %s %s' % ('ok  ' if good else 'FAIL', what, more), flush=True)
    if not good:
        fails.append(what)


def status(host_, port_=SITE, **kw):
    with srv.signin() as s:
        return srv.ask(s, 1, host=host_, port=port_, **kw)[0]


def line(s):
    b = b''
    while d := s.recv(4096):
        b += d
    return b


def who(host_, exit=NONE, family=0):
    with srv.signin() as s:
        st = srv.ask(s, 1, exit=exit, family=family, host=host_, port=SITE)[0]
        if st:
            return 'status %d' % st
        s.sendall(b'who\n')
        return line(s).decode().replace('::ffff:', '')


def same(a, b):
    try:
        return ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return False


def main_pid():
    return int(subprocess.run(['systemctl', 'show', '-p', 'MainPID', '--value', 'knet'],
                              capture_output=True, text=True).stdout)


def used():
    """(resident KB, threads, open files, KB the whole service is charged, kernel included)"""
    pid = main_pid()
    st = dict(x.split(':', 1) for x in open('/proc/%d/status' % pid).read().splitlines())
    cg = subprocess.run(['systemctl', 'show', '-p', 'MemoryCurrent', '--value', 'knet'],
                        capture_output=True, text=True).stdout.strip()
    return (int(st['VmRSS'].split()[0]), int(st['Threads']), len(os.listdir('/proc/%d/fd' % pid)),
            int(cg) // 1024 if cg.isdigit() else -1)


def show(what):
    u = used()
    print('     %-24s resident %6d KB, %4d threads, %4d files, service %6d KB' % ((what,) + u), flush=True)
    return u


class Half:
    """TLS over memory buffers: close_notify can be sent and receiving goes on."""

    def __init__(self):
        self.raw = tcp_to((srv.ip, srv.port), timeout=100)
        self.i, self.o = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.t = CTX.wrap_bio(self.i, self.o, server_hostname='knet')
        self.run(self.t.do_handshake)
        assert hashlib.sha256(self.t.getpeercert(True)).digest() == pin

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
                self.i.write(d) if d else self.i.write_eof()

    def sendall(self, d):
        self.t.write(d)
        self.flush()

    def recv(self, n):
        try:
            return self.run(self.t.read, n)
        except ssl.SSLZeroReturnError:
            return b''

    def finish(self):
        try:
            self.t.unwrap()
        except ssl.SSLWantReadError:
            pass
        self.flush()
        self.raw.shutdown(socket.SHUT_WR)

    def open(self, host_):
        self.sendall(b'\x02' + token)
        assert exact(self, 35)[0] == 0
        self.sendall(request(1, host=host_, port=SITE))
        assert exact(self, 17)[0] == 0
        return self


def dns_msg(ident, name, kind=1):
    q = b''.join(bytes([len(x)]) + x.encode() for x in name.split('.'))
    return struct.pack('>HHHHHH', ident, 0x0100, 1, 0, 0, 0) + q + b'\0' + struct.pack('>HH', kind, 1)


def dns(name, kind=1, ns=''):
    with srv.signin() as s:
        st = srv.ask(s, 4, host=ns)[0]
        if st:
            return st, b''
        s.settimeout(10)
        m = dns_msg(4321, name, kind)
        s.sendall(struct.pack('>H', len(m)) + m)
        return 0, exact(s, struct.unpack('>H', exact(s, 2))[0])


def udp_ask(s, ip, data=b'ping'):
    s.sendall(frame(ip, 7001, data))
    h = exact(s, 20)
    n = struct.unpack('>H', h[:2])[0]
    return atext(h[2:18]), exact(s, n)


BLOCK = bytes(range(256)) * 256


def give(mb):
    n = mb << 20
    with srv.open(V6, SITE) as s:
        s.sendall(b'give %d\n' % n)
        h, got, buf, t0 = hashlib.sha256(), 0, bytearray(1 << 16), time.time()
        while got < n:
            k = s.recv_into(buf)
            if not k:
                break
            h.update(memoryview(buf)[:k])
            got += k
        took = time.time() - t0
    want = hashlib.sha256(BLOCK * (n >> 16)).hexdigest()
    return got == n and h.hexdigest() == want, mb * 8.388608 / took


def put(mb):
    """Sends, ends its direction, and the site's hash comes back through the half-closed tunnel."""
    s = Half().open(V6)
    s.sendall(b'sum\n')
    h, t0 = hashlib.sha256(), time.time()
    for _ in range(mb * 16):
        h.update(BLOCK)
        s.sendall(BLOCK)
    s.finish()
    got = b''
    while d := s.recv(4096):
        got += d
    took = time.time() - t0
    return got == b'%d %s' % (mb << 20, h.hexdigest().encode()), mb * 8.388608 / took


def basic():
    s = srv.signin()
    w = s.welcome
    flags, bits, prefix = w['flags'], w['bits'], atext(w['prefix'])
    print('     welcome: flags %d, prefix %s/%d, public4 %s' % (flags, prefix, bits, atext(w['public4'])))
    check('sign in; echo', srv.ask(s, 3)[0] == 0 and srv.ask(s, 3)[0] == 0)
    s.close()
    me = who(V6)
    check('TCP to the site over IPv6', same(me, '2620:fe99:f::2'), me)
    me = who('web.test')
    check('TCP by name (server resolves with resolv.conf)', same(me, '2620:fe99:f::2') or same(me, '45.90.1.2'), me)
    me = who('v4only.test')
    check('IPv4-only site', same(me, '45.90.1.2'), me)
    me = who(V4)
    check('IPv4 literal', same(me, '45.90.1.2'), me)
    check('family 6 on an IPv4-only site is status 5', status('v4only.test', family=6) == 5)
    if flags & 2:
        net = ipaddress.ip_network((w['prefix'], bits))
        addrs = set()
        while len(addrs) < 200:
            addrs.add(net[random.randrange(1, net.num_addresses)])
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            seen = list(pool.map(lambda a: (a, who(V6, exit=a.packed)), addrs))
        good = sum(same(x, str(a)) for a, x in seen)
        check('200 generated addresses, each seen by the site', good == 200,
              '%d of 200 in %.0f s %s' % (good, time.time() - t0, [x for a, x in seen if not same(x, str(a))][:2]))
        a = net[random.randrange(1, net.num_addresses)]
        me = who('v4only.test', exit=a.packed)
        check('generated address with an IPv4-only site falls back to the server IPv4', same(me, '45.90.1.2'), me)
        check('name with both: IPv6 first from the generated address', same(who('web.test', exit=a.packed), str(a)))
        check('a source outside the prefix is refused', status(V6, exit=a16('2620:fe99:f::2')) == 3
              and status(V6, exit=a16('2620:fe99:c::77')) == 3)
    else:
        check('no generating: a generated source is refused', status(V6, exit=a16('2620:fe99:f:0:1::5')) == 3)
        a = None
    with srv.open('', 0, kind=2) as u:
        u.settimeout(5)
        for ip in (V6, V4):
            src, d = udp_ask(u, ip)
            check('UDP %s' % ip, src == ip and d.endswith(b' ping'), d.decode())
        u.sendall(frame(V6, 7001, os.urandom(1200)))
        check('UDP 1200 bytes', len(exact(u, 20 + 1201)) > 0)
    if a:
        with srv.open('', 0, kind=2, exit=a.packed) as u:
            u.settimeout(5)
            src, d = udp_ask(u, V6)
            check('UDP from a generated address', same(d.decode().split()[0], str(a)), d.decode())
    st, r = dns('web.test', 28)
    check('DNS by the server own name server', st == 0 and socket.inet_pton(socket.AF_INET6, V6) in r, 'status %d, %d bytes' % (st, len(r)))
    st, r = dns('big.test')
    check('DNS cut short over UDP comes whole by TCP', st == 0 and len(r) > 3000 and not r[2] & 2, '%d bytes' % len(r))
    if a:
        check('DNS while a generated address is set', dns('web.test')[0] == 0)
    st, r = dns('web.test', 1, V4)
    check('DNS by a named public name server', st == 0 and socket.inet_aton(V4) in r)
    with srv.open(V6, SITE) as c:
        c.sendall(b'echo\nhello')
        check('TCP echo both ways', exact(c, 5) == b'hello')
    h = Half().open(V6)
    h.sendall(b'endfirst\n')
    got = b''
    while d := h.recv(4096):
        got += d
    h.sendall(b'x' * 100000)
    h.finish()
    check('half-close: the site ends first, we go on sending', got == b'bye')
    good, speed = put(200)
    check('200 MB up, hash answered after our end (half-close)', good, '%.0f Mbit/s' % speed)
    good, speed = give(200)
    check('200 MB down with the right hash', good, '%.0f Mbit/s' % speed)


def refuse():
    mine = [x.split()[3].split('/')[0] for x in subprocess.run(
        ['nsenter', '-t', '1', '-n', 'ip', '-o', 'addr', 'show'], capture_output=True, text=True).stdout.splitlines()]
    print('     own addresses of the server:', ' '.join(mine))
    hosts = mine + [
        '127.0.0.1', '127.1.2.3', '0.0.0.0', '::1', '::', '169.254.169.254', 'fd00:ec2::254', '10.0.2.2', '10.1.2.3',
        '172.16.0.1', '192.168.1.1', '100.64.0.1', 'fe80::1', 'fc00::1', 'ff02::1', '::ffff:127.0.0.1',
        '::ffff:45.90.1.2', '64:ff9b::7f00:1', '2002:7f00:1::1', '168.63.129.16', '224.0.0.1', '255.255.255.255',
        'localhost', 'lo.test', 'meta.test', 'own.test', 'own4.test', 'lan.test']
    with srv.signin() as s:
        w = s.welcome
    if w['bits']:
        net = ipaddress.ip_network((w['prefix'], w['bits']))
        hosts += [str(net[0]), str(net[1]), str(net[random.randrange(net.num_addresses)])]
    wrong = []
    with srv.signin() as s:
        for h in hosts:
            for p in (22, 80, port):
                st = srv.ask(s, 1, host=h, port=p)[0]
                if st != 3:
                    wrong.append((h, p, st))
    check('TCP refused with status 3: %d hosts, ports 22, 80 and %d' % (len(hosts), port), not wrong, str(wrong[:5]))
    wrong = [(h, st) for h in ('127.0.0.1', '169.254.169.254', '10.0.2.3', '::1', '2620:fe99:f::2', '45.90.1.2')
             for st in [dns('x.test', 1, h)[0]] if st != 3]
    check('a name server there is refused too', not wrong, str(wrong))
    with srv.open('', 0, kind=2) as u:
        for h in hosts:
            if not h.endswith('.test') and h != 'localhost':
                u.sendall(frame(h.split('%')[0], 7009, b'no'))
        u.settimeout(5)
        src, d = udp_ask(u, V6)
        check('UDP frames to all of them, then the session still works', d.endswith(b' ping'))


def stranger(i, sources, done):
    src = sources[i % len(sources)]
    kind = i % 4
    t0 = time.time()
    try:
        raw = tcp_to((srv.ip, srv.port), src, 30)
        if kind == 0:  # silent
            got = raw.recv(100)
        elif kind == 1:  # garbage
            raw.sendall(os.urandom(2000))
            while raw.recv(4096):
                pass
            got = b''
        elif kind == 2:  # one byte a second
            for b in b'\x16\x03\x01\x7f\xff' + bytes(60):
                raw.sendall(bytes([b]))
                raw.settimeout(1)
                try:
                    if not raw.recv(100):
                        break
                except socket.timeout:
                    pass
            got = b''
        else:  # a wrong token over good TLS
            s = CTX.wrap_socket(raw, server_hostname='knet')
            s.sendall(b'\x02' + os.urandom(32))
            got = s.recv(100)
            raw = s
        done.append((kind, time.time() - t0, got))
        raw.close()
    except (OSError, ssl.SSLError):
        done.append((kind, time.time() - t0, b''))


def works():
    t0 = time.time()
    with srv.open(V6, SITE) as c:
        c.sendall(b'echo\nx')
        assert exact(c, 1) == b'x'
    return time.time() - t0


def strangers():
    # the server's address over IPv4 too, so that the strangers have many addresses
    works()
    base = show('before')
    srv6 = srv.ip
    srv.ip = '45.90.1.2'
    works()
    srv.ip = srv6
    for name, n, sources in (('300 from 100 addresses', 300, ['45.90.3.%d' % i for i in range(10, 110)]),
                             ('300 from 40 addresses', 300, ['45.90.3.%d' % i for i in range(120, 160)]),
                             ('300 from one address', 300, ['45.90.3.200'])):
        done, peak, times = [], [0, 0, 0, 0], []
        srv_ip, srv.ip = srv.ip, '45.90.1.2'
        ts = [threading.Thread(target=stranger, args=(i, sources, done)) for i in range(n)]
        for t in ts:
            t.start()
        srv.ip = srv_ip
        end = time.time() + 45
        while time.time() < end and any(t.is_alive() for t in ts):
            peak = [max(a, b) for a, b in zip(peak, used())]
            times.append(works())
            time.sleep(0.5)
        for t in ts:
            t.join()
        answered = [d for d in done if d[2] and d[0] != 1]
        longest = max(d[1] for d in done)
        check('%s: all closed, none answered' % name, len(done) == n and not answered and longest < 25,
              'longest %.1f s, answered %d' % (longest, len(answered)))
        check('%s: the user is served meanwhile' % name, times and max(times) < 5,
              '%d connections, slowest %.2f s' % (len(times), max(times or [99])))
        print('     most: resident %d KB, %d threads, %d files, service %d KB' % tuple(peak))
        check('%s: bounded' % name, peak[1] <= base[1] + 300 and peak[0] < base[0] + 60000)
        time.sleep(3)
    works()
    time.sleep(1)
    after = show('afterwards')
    check('threads and files back to where they were', after[1] <= base[1] + 1 and after[2] <= base[2] + 1)


def one(i):
    kind = i % 10
    if kind == 1:
        with srv.open('', 0, kind=2) as c:
            c.settimeout(10)
            udp_ask(c, V6, b'u')
    elif kind == 2:
        assert dns('big.test' if i % 3 == 0 else 'web.test')[0] == 0
    elif kind == 3:
        with srv.signin() as c:
            assert srv.ask(c, 1, host='no-%d.test' % (i % 40), port=80)[0] == 2
            assert srv.ask(c, 1, host='127.0.0.1', port=80)[0] == 3
    else:
        with srv.open('v4only.test' if kind == 4 else V6, SITE) as c:
            c.sendall(b'echo\nabc')
            assert exact(c, 3) == b'abc'


def soak():
    def round_(a, b):
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(one, range(a, b)))
        time.sleep(1)
        one(0)
        time.sleep(1)
    round_(0, 60)
    before = show('after 60')
    t0 = time.time()
    round_(60, 1500)
    middle = show('after 1,500')
    round_(1500, 3060)
    after = show('after 3,060')
    print('     %.0f s' % (time.time() - t0))
    check('memory flat over 3,000 connections', after[0] - middle[0] < 2000 and middle[0] - before[0] < 8000)
    check('threads and files flat', after[1] <= before[1] + 2 and after[2] <= before[2] + 2)


def idle():
    one(0)
    time.sleep(1)
    base = show('before')
    held = []
    def add(n):
        with concurrent.futures.ThreadPoolExecutor(6) as pool:
            held.extend(pool.map(lambda i: srv.signin(timeout=30), range(n)))
    for total in (500, 2048):
        add(total - len(held))
        time.sleep(3)
        u = show('%d idle signed in' % total)
        check('%d idle signed-in connections' % total, u[1] >= total,
              '%.1f KB resident each, %.1f KB charged to the service each' % ((u[0] - base[0]) / total, (u[3] - base[3]) / total))
    with srv.signin(timeout=30) as extra:
        check('number 2049 is told the server is full', srv.ask(extra, 3)[0] == 6)
    check('the first and last still answer', srv.ask(held[0], 3)[0] == 0 and srv.ask(held[-1], 3)[0] == 0)
    for c in held:
        c.close()
    time.sleep(5)
    works()
    time.sleep(2)
    u = show('after closing')
    check('threads and files back', u[1] <= base[1] + 2 and u[2] <= base[2] + 2)


def speed():
    works()
    for f, name in ((give, 'down'), (put, 'up')):
        r = [f(100) for _ in range(3)]
        print('     %s: %s Mbit/s' % (name, ' '.join('%.0f' % x[1] for x in r)), all(x[0] for x in r))
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            t0 = time.time()
            r = list(pool.map(f, [50] * 4))
        print('     %s, 4 at once: %.0f Mbit/s together' % (name, 4 * 50 * 8.388608 / (time.time() - t0)))
    pid = main_pid()
    cpu = lambda: sum(map(int, open('/proc/%d/stat' % pid).read().rsplit(')', 1)[1].split()[11:13])) / 100
    a = cpu()
    t0 = time.time()
    for i in range(300):
        works()
    print('     300 connections one after another: %.1f s, server CPU %.2f s' % (time.time() - t0, cpu() - a))
    a = cpu()
    give(400)
    print('     server CPU for 400 MB down: %.2f s' % (cpu() - a))


def closed(s, wait=3):
    s.settimeout(wait)
    try:
        return s.recv(1) == b''
    except socket.timeout:
        return False
    except OSError:
        return True


def evict():
    """Idle strangers never keep the user out, also from the user's own address."""
    held = []
    for i in range(8):
        held.append(tcp_to((srv.ip, srv.port), timeout=30))
        time.sleep(0.05)
    t = works()
    check('8 idle from the user own address: signs in', t < 2, '%.2f s' % t)
    check('the oldest of them was closed for it', closed(held[0], 2) and not closed(held[7], 0.5))
    for s in held:
        s.close()
    time.sleep(9)
    held = []
    for i in range(8):
        held.append(srv.tls(timeout=30))
        time.sleep(0.05)
    t = works()
    check('8 silent after TLS: signs in, the oldest closed', t < 2 and closed(held[0], 2), '%.2f s' % t)
    for s in held:
        s.close()
    time.sleep(9)
    held = [tcp_to(('45.90.1.2', srv.port), '45.90.3.%d' % (10 + i % 100), 30) for i in range(300)]
    time.sleep(1)
    t = works()
    check('300 idle from 100 addresses: a new address signs in', t < 2, '%.2f s' % t)
    wrong = []
    for i in range(20):
        s = srv.tls(timeout=30)
        s.sendall(b'\x02' + os.urandom(32))
        wrong.append(s)
    t = works()
    check('20 wrong tokens from the user own address: not shut out', t < 2, '%.2f s' % t)
    for s in held + wrong:
        s.close()


def helpers():
    """A name server that cuts every answer and is silent over TCP."""
    one(0)
    time.sleep(1)
    base = show('before')
    socks = []
    for i in range(40):
        s = srv.signin(timeout=30)
        assert srv.ask(s, 4)[0] == 0
        socks.append(s)
    top = 0
    for r in range(8):
        for s in socks:
            m = dns_msg(100 + r, 'silent.test')
            s.sendall(struct.pack('>H', len(m)) + m)
        time.sleep(0.2)
        top = max(top, used()[1])
    time.sleep(1)
    top = max(top, used()[1])
    check('40 DNS connections, 64 helpers in all', top <= base[1] + 40 * 2 + 64 + 4, 'threads %d -> %d' % (base[1], top))
    for s in socks:
        s.close()
    time.sleep(8)
    works()
    time.sleep(1)
    check('threads back', show('afterwards')[1] <= base[1] + 1)


def pause():
    """A download that is not read for eleven minutes."""
    n = 100 << 20
    with srv.open(V6, SITE) as s:
        s.settimeout(60)
        s.sendall(b'give %d\n' % n)
        time.sleep(660)
        h, got = hashlib.sha256(), 0
        while got < n and (d := s.recv(1 << 16)):
            h.update(d)
            got += len(d)
    check('a download paused for 11 minutes arrives whole', got == n and h.hexdigest() == hashlib.sha256(BLOCK * (n >> 16)).hexdigest(),
          '%d of %d' % (got, n))


{'evict': evict, 'helpers': helpers, 'pause': pause, 'basic': basic, 'refuse': refuse, 'strangers': strangers, 'soak': soak, 'idle': idle, 'speed': speed}[part]()
print('%s: %d failed %s' % (part, len(fails), fails if fails else ''))
sys.exit(1 if fails else 0)
