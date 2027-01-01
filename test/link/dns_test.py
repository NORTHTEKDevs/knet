# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""link.kry's DNS against a fake name server: cache, blocks, only6, many at
once, lost and forged answers, broken messages."""
import os, shutil, socket, struct, sys, threading, time, random
from common import *
from pump_side import *
from fake_dns import FakeDns, answer, rr, qname, wname

class FakeHome:
    """The home network's name server: plain DNS on 127.0.0.1."""
    def __init__(self):
        self.asked = []
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.bind(('127.0.0.1', 0))
        self.port = self.u.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def count(self, name):
        return self.asked.count(name)

    def serve(self):
        while True:
            try:
                q, a = self.u.recvfrom(4096)
            except OSError:
                continue
            name, end = qname(q)
            kind = struct.unpack('>H', q[end:end + 2])[0]
            self.asked.append(name.lower())
            data = {1: bytes([10, 1, 1, 1]), 28: socket.inet_pton(socket.AF_INET6, 'fd00::1'), 12: wname('host.lan')}[kind]
            self.u.sendto(answer(q, [rr(name, kind, data)]), a)

for n in ('helper.log',):
    if os.path.exists(os.path.join(tmp, n)):
        os.remove(os.path.join(tmp, n))
certs = os.path.join(tmp, 'cert')
shutil.rmtree(certs, ignore_errors=True)
os.makedirs(certs)
d = Driver('linkdns.exe')
try:
    d('cert ' + certs)
    fake = FakeDns(os.path.join(certs, 'cert.pem'), os.path.join(certs, 'key.pem'))
    d(f'pool {fake.port} {os.path.join(certs, "cert.pem")} {"11" * 32}')
    d('dnsset server 0')
    port, secret = secret_of(d)
    c = Dns(port, secret)

    r = c.ask('WWW.Ok.Test', 1)
    check(r[1] == 0 and r[3] == 'WWW.Ok.Test' and len(r[4]) == 1 and r[4][0][0] == 1, 'an A answer, spelled as asked', r)
    first = r[4]
    r = c.ask('www.ok.test', 28)
    check(r[1] == 0 and r[4][0][0] == 28, 'an AAAA answer', r)
    r = c.ask('www.OK.test', 1)
    check(r[4] == first and r[3] == 'www.OK.test' and fake.count('www.ok.test', 1) == 1, 'the second time comes from the cache', (r, fake.count('www.ok.test', 1)))
    check(fake.log[0][4] == '', 'the server\'s own name server: no host in the request', fake.log[0])

    # blocked
    check(d('rule 2 ads.ok.test 3') != '0', 'a block rule')
    trackers = os.path.join(tmp, 'trackers.txt')
    open(trackers, 'w').write('0.0.0.0 track.ok.test\n')
    check(d('trackers ' + trackers) == '1', 'a tracker list')
    for name in ('ads.ok.test', 'x.ads.ok.test', 'track.ok.test'):
        r = c.ask(name, 1)
        check(r[1] == 0 and r[4] == [(1, bytes(4))] and fake.count(name) == 0, f'blocked: {name}', (r, fake.count(name)))
    r = c.ask('ads.ok.test', 28)
    check(r[4] == [(28, bytes(16))], 'blocked AAAA', r)
    r = c.ask('use-application-dns.net', 1)
    check(r[1] == 3 and not r[4] and fake.count('use-application-dns.net') == 0, 'browsers: no such name', r)

    r = c.ask('cname.ok.test', 1)
    check([k for k, _ in r[4]] == [5, 1], 'a chain of names', r)

    # out of order, many at once
    names = [f'ooo{i}.ok.test' for i in range(500)]
    t = time.time()
    for i, n in enumerate(names):
        c.send(query(n, 1, i + 1000))
    got = {}
    order = []
    for _ in names:
        r = parse(c.recv())
        got[r[0]] = r
        order.append(r[0])
    took = time.time() - t
    right = all(got.get(i + 1000, (0, 9, 0, ''))[3] == n and got[i + 1000][1] == 0 for i, n in enumerate(names))
    check(right and len(got) == 500, '500 questions at once, each its own answer', len(got))
    check(order != sorted(order), 'they came back out of order')
    used = len({e[3] for e in fake.log})
    check(used <= 4, f'at most 4 connections ({used})')
    ids = [e[2] for e in fake.log if e[0].startswith('ooo')]
    check(ids != [struct.pack('>H', i + 1000) for i in range(500)] and len(set(ids)) > 450, 'ids of our own')
    print(f'     500 in {took:.2f} s')

    # the same question from several at once goes out once
    conns = [Dns(port, secret) for _ in range(5)]
    for x in conns:
        x.send(query('slow-same.ok.test', 1, 7))
    rs = [parse(x.recv()) for x in conns]
    check(all(r[1] == 0 and r[4] for r in rs) and fake.count('slow-same.ok.test') == 1, 'five ask the same: one question out', fake.count('slow-same.ok.test'))

    # lost
    t = time.time()
    r = c.ask('lost-once.ok.test')
    took = time.time() - t
    check(r[1] == 0 and r[4] and 1.8 < took < 3 and fake.count('lost-once.ok.test') == 2, 'a lost answer: asked again after 2 s', (r, took))
    t = time.time()
    r = c.ask('lost-always.ok.test')
    took = time.time() - t
    check(r[1] == 2 and 5.8 < took < 7.5 and fake.count('lost-always.ok.test') >= 2, 'never answered: SERVFAIL after 6 s', (r, took, fake.count('lost-always.ok.test')))

    # forged
    r = c.ask('forged.ok.test')
    check(r[1] == 0 and r[4] and r[4][0][1] != bytes([6, 6, 6, 6]) and r[3] == 'forged.ok.test', 'forged answers are passed over', r)
    r = c.ask('forged-only.ok.test')
    check(r[1] == 2 and not r[4], 'only forged answers: SERVFAIL', r)
    r = c.ask('broken.ok.test')
    check(r[1] == 0 and r[4], 'broken answers before the real one', r)

    # broken questions
    c.send(struct.pack('>HHHHHH', 5, 0x0100, 2, 0, 0, 0) + wname('a.test') + struct.pack('>HH', 1, 1))
    r = parse(c.recv())
    check(r[0] == 5 and r[1] == 2, 'two questions: SERVFAIL', r)
    c.send(b'\x00\x09\x01\x00')
    c.send(b'')
    c.send(query('www.ok.test', 1, 6, flags=0x8180))     # a response: nothing back
    c.send(random.randbytes(2000))
    seen = []
    c.s.settimeout(1)
    try:
        while True:
            seen.append(parse_id := c.recv()[:2])
    except (socket.timeout, TimeoutError):
        pass
    c.s.settimeout(15)
    check(b'\x00\x06' not in seen, 'a response is not answered', seen)
    r = c.ask('after-junk.ok.test')
    check(r[1] == 0 and r[4], 'still answering after junk', r)

    # the far end closes, or goes silent
    t = time.time()
    r = c.ask('drop.ok.test')
    check(r[1] == 0 and r[4] and time.time() - t < 1.5, 'the connection closed: asked again at once on another', (r, time.time() - t))
    before = fake.conns
    r = c.ask('mute.ok.test')
    r2 = c.ask('after-mute.ok.test')
    check(r2[1] == 0 and r2[4] and fake.conns > before, 'a silent connection is dropped', (r, r2, fake.conns, before))

    # long answers: cut for UDP, whole for TCP
    r = c.ask('big.ok.test')
    check(r[2] and not r[4] and r[3] == 'big.ok.test', 'UDP: cut, with the TC bit', (r[2], len(r[4])))
    l = socket.socket()
    l.bind(('127.0.0.53', 53))
    l.listen(1)
    t53 = socket.create_connection(('127.0.0.53', 53))
    tc = Dns(port, secret, program_port=t53.getsockname()[1])
    r = tc.ask('big.ok.test')
    check(not r[2] and len(r[4]) == 100, 'TCP: the whole answer', (r[2], len(r[4])))
    t53.close()
    l.close()

    # link_lookup
    r = d('lookup look.ok.test').split()
    check(r[0] == '2' and r[1].startswith('93.184.') and r[2].startswith('2606:2800:'), 'lookup: IPv4 then IPv6', r)
    check(d('lookup lost-always.ok.test') == '0', 'lookup of a name that gets no answer')
    r = d('lookup a..b')
    check(r == '0', 'lookup of nonsense', r)

    # generated addresses: A is empty when the name has IPv6
    d('dnsset server 1')
    c = Dns(port, secret)
    c.send(query('slow-both.ok.test', 1, 1))
    c.send(query('slow-both.ok.test', 28, 2))
    t = time.time()
    rs = {r[0]: r for r in (parse(c.recv()), parse(c.recv()))}
    took = time.time() - t
    check(rs[1][1] == 0 and not rs[1][4] and rs[2][4] and rs[2][4][0][0] == 28, 'dual stack: empty A, real AAAA', rs)
    check(fake.count('slow-both.ok.test', 28) == 1 and took < 1.8, 'A and AAAA go out together, AAAA once', (fake.count('slow-both.ok.test', 28), took))
    r = c.ask('v4only.ok.test', 1)
    check(r[4] and r[4][0][0] == 1, 'IPv4 only: the A answer', r)
    r = c.ask('v4only.ok.test', 28)
    check(r[1] == 0 and not r[4], 'IPv4 only: empty AAAA', r)

    # its IPv6 address does not work (the stand-in flow refuses all)
    r = c.ask('broken6.ok.test', 28)
    v6 = socket.inet_ntop(socket.AF_INET6, r[4][0][1])
    check(not c.ask('broken6.ok.test', 1)[4], 'empty A before the failure')
    s = inner(port, secret, 1, v6, 443)
    check(read(s, 1) == b'\x01', 'the connection to it fails')
    s.close()
    r = c.ask('broken6.ok.test', 1)
    check(r[4] and r[4][0][0] == 1, 'after the failure: the A answer again', r)

    d('dnsset 9.9.9.9 0')
    c = Dns(port, secret)
    c.ask('other-server.ok.test')
    check(fake.log[-1][4] == '9.9.9.9', 'another name server goes into the request', fake.log[-1])
    before = fake.count('www.ok.test', 1)
    c.ask('www.ok.test', 1)
    c.ask('www.ok.test', 1)
    check(fake.count('www.ok.test', 1) == before + 1, 'what the old one said is not used any more, what the new one says is', (before, fake.count('www.ok.test', 1)))
    # the tunnel is down
    d(f'pool 1 {os.path.join(certs, "cert.pem")} {"11" * 32}')
    d('dnsset server 0')
    c = Dns(port, secret)
    t = time.time()
    for i in range(200):
        c.send(query(f'down{i}.ok.test', 1, i + 1))
    rs = [parse(c.recv()) for _ in range(200)]
    took = time.time() - t
    check(all(r[1] == 2 for r in rs) and took < 7, 'no tunnel: 200 questions all SERVFAIL, none hangs', (sum(r[1] == 2 for r in rs), took))
    check(fake.count('down0.ok.test') == 0, 'and nothing was asked anywhere')
    print(f'     all 200 failed after {took:.2f} s')
    d(f'pool {fake.port} {os.path.join(certs, "cert.pem")} {"11" * 32}')
    time.sleep(0.6)
    r = c.ask('back.ok.test')
    check(r[1] == 0 and r[4], 'the tunnel is back: answers again', r)

    # ---- names that go around the tunnel ------------------------------------
    home = FakeHome()
    d(f'home 127.0.0.1 {home.port}')
    d('dnsset server 0 1')
    c = Dns(port, secret)
    d('rule 2 direct.example.test 2')
    for name in ('direct.example.test', 'nas', 'printer.lan', 'tv.local', 'pi.home', 'box.internal', 'hub.home.arpa',
                 '7.1.168.192.in-addr.arpa', '4.3.2.10.in-addr.arpa', '1.0.20.172.in-addr.arpa', '9.9.254.169.in-addr.arpa',
                 '0.' * 29 + 'd.f.ip6.arpa', '0.' * 29 + '8.e.f.ip6.arpa'):
        r = c.ask(name, 12 if name.endswith('arpa') and name != 'hub.home.arpa' else 1)
        check(r[1] == 0 and home.count(name) == 1 and fake.count(name) == 0,
              f'asked at home, not through the tunnel: {name[-30:]}', (r, home.count(name), fake.count(name)))
    for name in ('far.example.test', 'lan.example.test', '8.8.8.8.in-addr.arpa', '1.0.32.172.in-addr.arpa'):
        r = c.ask(name, 12 if name.endswith('arpa') else 1)
        check(home.count(name) == 0 and fake.count(name) == 1, f'through the tunnel, not at home: {name}', (r, home.count(name), fake.count(name)))
    r = c.ask('Direct.Example.Test', 1)
    check(r[4] and r[4][0][1] == bytes([10, 1, 1, 1]) and r[3] == 'Direct.Example.Test' and home.count('direct.example.test') == 1,
          'the second time from the cache, spelled as asked', (r, home.count('direct.example.test')))

    # the rule changes: what the other side said is not used
    d('rule 2 direct.example.test 1')
    r = c.ask('direct.example.test', 1)
    check(r[4] and r[4][0][1][:2] == bytes([93, 184]) and fake.count('direct.example.test') == 1,
          'no longer direct: asked through the tunnel, not the home answer', (r, fake.count('direct.example.test')))
    d('rule 2 direct.example.test 2')
    r = c.ask('direct.example.test', 1)
    check(r[4] and r[4][0][1] == bytes([10, 1, 1, 1]) and home.count('direct.example.test') == 2,
          'direct again: asked at home, not the tunnel answer', (r, home.count('direct.example.test')))
    d('dnsset server 0 0')
    c = Dns(port, secret)
    r = c.ask('nas', 1)
    check(fake.count('nas') == 1 and home.count('nas') == 1, 'home network not direct: through the tunnel, not the home answer', (r, fake.count('nas'), home.count('nas')))

    # generated addresses must not empty the A answer of a direct name
    d('dnsset server 1 1')
    c = Dns(port, secret)
    d('rule 2 six.example.test 2')
    r = c.ask('six.example.test', 1)
    check(r[4] == [(1, bytes([10, 1, 1, 1]))], 'generated addresses: a direct name with IPv6 keeps its IPv4', r)
    r = c.ask('six.example.test', 28)
    check(r[4] and r[4][0][0] == 28, 'and has its IPv6', r)

    # the rule finds the connection that follows
    d('rule 2 learn.example.test 2')
    c.ask('learn.example.test', 1)
    check(d('nameof 10.1.1.1') == 'learn.example.test', 'the address is remembered with the name', d('nameof 10.1.1.1'))

    # link_lookup follows the same split
    r = d('lookup direct.example.test')
    check(r == '2 10.1.1.1 fd00::1', 'lookup of a direct name: asked at home', r)
    r = d('lookup far2.example.test')
    check(r.startswith('2 93.184.') and home.count('far2.example.test') == 0, 'lookup of another: through the tunnel', r)

    # ---- a way out without IPv6 ---------------------------------------------
    # the name server still set for generated addresses (server 1 1)
    d('dnssix 0')
    t = time.time()
    r = c.ask('nosix.example.test', 28)
    check(r[1] == 0 and not r[4] and r[3] == 'nosix.example.test' and fake.count('nosix.example.test') == 0 and time.time() - t < 0.5,
          'no IPv6: an empty good answer at once, nothing asked', (r, fake.count('nosix.example.test'), time.time() - t))
    r = c.ask('nosix.example.test', 1)
    check(r[1] == 0 and r[4] and r[4][0][0] == 1 and fake.count('nosix.example.test', 28) == 0,
          'and its A answer stays, also with generated addresses', (r, fake.count('nosix.example.test', 28)))
    r = c.ask('www.ok.test', 28)
    r2 = c.ask('www.ok.test', 28)
    check(r[1] == 0 and not r[4] and not r2[4], 'no IPv6: nothing from the cache either', (r, r2))
    r = c.ask('ads.ok.test', 28)
    check(r[4] == [(28, bytes(16))], 'no IPv6: a blocked name stays blocked', r)
    for name in ('direct.example.test', 'nas'):
        r = c.ask(name, 28)
        check(r[4] and r[4][0][1] == socket.inet_pton(socket.AF_INET6, 'fd00::1'), f'no IPv6: a name asked at home keeps its IPv6: {name}', r)
    d('dnsset server 0 1')
    c = Dns(port, secret)
    r = c.ask('still-off.example.test', 28)
    check(not r[4] and fake.count('still-off.example.test') == 0, 'no IPv6 stays when the name server is set again', r)
    d('dnssix 1')
    r = c.ask('nosix.example.test', 28)
    check(r[1] == 0 and r[4] and r[4][0][0] == 28 and fake.count('nosix.example.test', 28) == 1, 'IPv6 again: asked and answered', r)
    d('dnsset server 1 1')

    # the tunnel is down
    d(f'pool 1 {os.path.join(certs, "cert.pem")} {"11" * 32}')
    d('dnssix 0')
    t = time.time()
    r = c.ask('down6.example.test', 28)
    check(r[1] == 0 and not r[4] and time.time() - t < 0.5, 'tunnel down, no IPv6: the empty answer does not wait', (r, time.time() - t))
    d('dnssix 1')
    d('dnsset server 0 1')
    c = Dns(port, secret)
    d('rule 2 down.example.test 2')
    t = time.time()
    r = c.ask('down.example.test', 1)
    check(r[1] == 0 and r[4] == [(1, bytes([10, 1, 1, 1]))] and time.time() - t < 2, 'tunnel down: a direct name is answered', (r, time.time() - t))
    r = d('lookup down.example.test')
    check(r.startswith('2 10.1.1.1'), 'tunnel down: lookup of a direct name', r)
    r = c.ask('far3.example.test', 1)
    check(r[1] == 2 and home.count('far3.example.test') == 0, 'tunnel down: another name fails and is not asked at home', (r, home.count('far3.example.test')))
    check(c.ask('nas2', 1)[1] == 0 and home.count('nas2') == 1, 'tunnel down: a home name is answered')
    d(f'pool {fake.port} {os.path.join(certs, "cert.pem")} {"11" * 32}')

    # which program has a port: what rules by program go by
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(('127.0.0.1', 0))
    u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u6.bind(('::1', 0))
    me = os.path.basename(sys.executable).lower()
    for x, what in ((u, 'IPv4'), (u6, 'IPv6')):
        r = d(f'udppid {x.getsockname()[1]}')
        check(r.lower() == me, f'the program with a UDP port ({what})', r)
    l = socket.socket()
    l.bind(('127.0.0.1', 0))
    l.listen(1)
    t = socket.create_connection(l.getsockname())
    r = d(f'tcppid {t.getsockname()[1]} {l.getsockname()[1]}')
    check(r.lower() == me, 'the program with a TCP port', r)
    check(d.alive(), 'the program is still there')
finally:
    d.close()
done()
