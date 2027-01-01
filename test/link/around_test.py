# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""around.kry: the real adapter's address and name servers (read only), and
questions to fake name servers on this PC."""
import os, socket, struct, subprocess, sys, threading, time
from common import *
from fake_dns import answer, rr, qname, wname

class Home:
    """A name server on `ip`, UDP and TCP on the same port. What it does is in
    .how; it notes what it was asked."""
    def __init__(self, ip, port=0, how='good'):
        self.how, self.asked, self.tcp = how, [], 0
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.bind((ip, port))
        self.port = self.u.getsockname()[1]
        self.t = socket.socket()
        self.t.bind((ip, self.port))
        self.t.listen(8)
        threading.Thread(target=self.udp, daemon=True).start()
        threading.Thread(target=self.accept, daemon=True).start()

    def reply(self, q):
        name, end = qname(q)
        kind = struct.unpack('>H', q[end:end + 2])[0]
        low = name.lower()
        self.asked.append((low, kind))
        if low.startswith('many'):
            return answer(q, [rr(name, 1, bytes([10, 2, i >> 8, i & 255])) for i in range(100)] if kind == 1 else [])
        data = bytes([10, 1, 1, 1]) if kind == 1 else socket.inet_pton(socket.AF_INET6, 'fd00::1')
        return answer(q, [rr(name, kind, data)])

    def udp(self):
        while True:
            try:
                q, a = self.u.recvfrom(4096)
                r = self.reply(q)
                if self.how == 'mute':
                    continue
                if self.how == 'refuses':
                    r = q[:2] + b'\x81\x85' + q[4:6] + bytes(6) + q[12:]
                if self.how == 'forges':
                    evil = answer(q, [rr(qname(q)[0], 1, bytes([6, 6, 6, 6]))])
                    self.u.sendto(bytes([evil[0] ^ 1]) + evil[1:], a)              # another id
                    other = q[:12] + wname('evil.test') + q[-4:]
                    self.u.sendto(answer(other, [rr('evil.test', 1, bytes([6, 6, 6, 6]))]), a)  # another question
                    x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    x.sendto(evil, a)                                              # another port
                    x.close()
                    time.sleep(0.2)
                if len(r) > 512:
                    r = r[:2] + bytes([r[2] | 2, r[3]]) + q[4:6] + bytes(6) + q[12:]   # cut short
                self.u.sendto(r, a)
            except OSError:
                pass

    def accept(self):
        while True:
            c, _ = self.t.accept()
            try:
                n = struct.unpack('>H', c.recv(2))[0]
                q = c.recv(n)
                self.tcp += 1
                r = self.reply(q)
                c.sendall(struct.pack('>H', len(r)) + r)
            except (OSError, struct.error):
                pass
            c.close()

def powershell(text):
    return subprocess.run(['powershell', '-NoProfile', '-Command', text], capture_output=True, text=True,
                          creationflags=NO_WINDOW).stdout.split()

d = Driver()
try:
    # the real adapter, only read
    src = d('source 1.1.1.1')
    mine = powershell('(Get-NetIPAddress -AddressState Preferred).IPAddress')
    check(src != 'no' and src in mine and not src.startswith(('127.', '10.99.')), 'the source for the internet is an address of this PC', (src == 'no'))
    check(d('source 1.1.1.1') == src and d('source 9.9.9.9') == src, 'remembered, one for the family')
    check(d('source 127.0.0.1') == '0.0.0.0' or d('source 127.0.0.1') == '::', 'this PC: no binding', d('source 127.0.0.1'))
    got = d('homedns').split()
    real = powershell('(Get-DnsClientServerAddress).ServerAddresses')
    check(int(got[0]) >= 1 and all(x in real for x in got[1:]), "the name servers are the adapter's", (got[0], len(real)))
    check(not any(x.startswith(('fe80', 'fec0', '10.99.')) for x in got[1:]), 'no link-local ones, none of knet')
    if os.environ.get('KNET_INTERNET') == '1':
        r = d('resolve example.com').split()
        check(int(r[0]) >= 1 and '.' in r[1], 'a real name, asked from the real address', r[0])
    else:
        print('skip a real name from the real name servers: it needs the internet (KNET_INTERNET=1)')

    a = Home('127.0.0.1')
    d(f'home 127.0.0.1 {a.port}')
    r = d('resolve two.example.test')
    check(r == '2 10.1.1.1 fd00::1', 'resolve: IPv4 first, then IPv6', r)
    check(d('resolve 192.0.2.7') == '1 192.0.2.7' and d('resolve [2001:db8::7]') == '1 2001:db8::7', 'an address is itself')
    r = d('resolve many.example.test').split()
    check(r[0] == '64' and a.tcp >= 1, 'a cut answer is asked again by TCP', (r[0], a.tcp))
    a.how = 'forges'
    r = d('resolve forged.example.test')
    check(r == '2 10.1.1.1 fd00::1', 'wrong id, question or port: passed over', r)

    a.how = 'mute'
    t = time.time()
    r = d('resolve lost.example.test')
    took = time.time() - t
    check(r == '0' and 2.5 < took < 4.5, 'no answer: nothing after 3 s', (r, took))

    b = Home('127.0.0.2', a.port)
    d(f'home 127.0.0.1,127.0.0.2 {a.port}')
    r = d('resolve second.example.test')
    check(r.startswith('2 ') and ('second.example.test', 1) in b.asked, 'the second server when the first is silent', r)
    a.how = 'refuses'
    r = d('resolve third.example.test')
    check(r.startswith('2 '), 'and when the first refuses', r)

    d('home 10.255.255.1 53')
    t = time.time()
    r = d('resolve nowhere.example.test')
    check(r == '0' and time.time() - t < 8, 'a server that is not there', (r, time.time() - t))
    check(d.alive(), 'the program is still there')
finally:
    d.close()
done()
