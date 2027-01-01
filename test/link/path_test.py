# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The real packet path without the adapter: the packet harness (it plays
Windows) -> pump.exe -> link -> flow -> pool -> server -> a site on 127.77.0.10.
"""
import ctypes, os, shutil, socket, struct, subprocess, sys, threading, time
from ctypes import wintypes
from common import *
from pump_side import parse, query
from fake_dns import answer, rr, qname

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from beside import SoakLock, free_port, time_waits

SITE, TWO = '127.77.0.10', '127.77.0.11'
peers = []

def site_tcp(host, port=0):
    l = socket.socket()
    l.bind((host, port))
    l.listen(256)
    def serve(c):
        try:
            while True:
                x = c.recv(65536)
                if not x:
                    break
                c.sendall(x)
        except OSError:
            pass
        c.close()
    def accept():
        while True:
            c, a = l.accept()
            peers.append(a[0])
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    return l.getsockname()[1]

def site_udp(host, port=0):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((host, port))
    def serve():
        while True:
            try:
                x, a = u.recvfrom(65535)
                peers.append(a[0])
                u.sendto(x, a)
            except OSError:
                pass
    threading.Thread(target=serve, daemon=True).start()
    return u.getsockname()[1]

asked = []
def name_server():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(('127.77.0.53', 53))
    def serve():
        while True:
            try:
                q, a = u.recvfrom(4096)
            except OSError:
                continue
            name, end = qname(q)
            kind = struct.unpack('>H', q[end:end + 2])[0]
            asked.append((name.lower(), kind))
            records = []
            if kind == 1:
                records = [rr(name, 1, socket.inet_aton(TWO if name.lower().startswith('two') else SITE))]
                if name.lower().startswith('big'):
                    records = [rr(name, 1, bytes([93, 1, i >> 8, i & 255])) for i in range(100)]
            u.sendto(answer(q, records), a)
    threading.Thread(target=serve, daemon=True).start()

class Harness:
    def __init__(self, port, secret):
        exe = os.path.join(here, 'harness', 'target', 'release', 'linkharness.exe')
        self.p = subprocess.Popen([exe, os.path.join(here, 'pump.exe'), str(port), secret.hex()],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, creationflags=NO_WINDOW)
    def __call__(self, line):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()
    def close(self):
        self.p.stdin.close()
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()

class Mem(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('faults', wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in
        ('peak_ws', 'ws', 'q1', 'q2', 'q3', 'q4', 'pagefile', 'peak_pagefile', 'private')]

def cost(pid):
    """(private KB, handles) of a process of ours."""
    k = ctypes.WinDLL('kernel32')
    k.OpenProcess.restype = wintypes.HANDLE
    h = wintypes.HANDLE(k.OpenProcess(0x1000, False, pid))
    m = Mem(cb=ctypes.sizeof(Mem))
    n = wintypes.DWORD()
    k.K32GetProcessMemoryInfo(h, ctypes.byref(m), m.cb)
    k.GetProcessHandleCount(h, ctypes.byref(n))
    k.CloseHandle(h)
    return m.private // 1024, n.value

if os.path.exists(os.path.join(tmp, 'helper.log')):
    os.remove(os.path.join(tmp, 'helper.log'))
folder = os.path.join(tmp, 'server')
shutil.rmtree(folder, ignore_errors=True)
os.makedirs(folder)

tport, uport = site_tcp(SITE), site_udp(SITE)
site_tcp(TWO, tport), site_udp(TWO, uport)
name_server()
sport = free_port()
many = int(sys.argv[1]) if len(sys.argv) > 1 else 0
d = Driver(extra=[folder])
h = None
turn = SoakLock()
try:
    r = d(f'server {folder} {sport}')
    check(r.startswith('0 '), 'the practice server is up and the pool signed in', r)
    from pump_side import secret_of
    port, secret = secret_of(d)
    d('dnsset 127.77.0.53 0')
    h = Harness(port, secret)

    r = h(f'tcp {SITE}:{tport} 1000 1')
    check(r == '1 ok', 'TCP through the whole path', r)
    check(peers and peers[-1].startswith('127.77.'), 'the site sees a generated address', peers[-1:])
    r = h(f'tcp {SITE}:{tport} 4000000 1')
    check(r == '1 ok', '4 MB each way, half-close, every byte compared', r)
    r = h(f'tcp {SITE}:{tport} 100 20')
    check(r == '20 ok', '20 connections in a row', r)
    check(len(set(peers)) > 15, 'a new address for each connection', len(set(peers)))

    r = h(f'udp {SITE}:{uport} 10,1200,1372,1')
    check(r == 'ok ok ok ok', 'UDP datagrams, up to a full packet', r)

    r = h('dns ' + query('site.ok.test', 1, 77).hex())
    p = parse(bytes.fromhex(r)) if r != 'none' else None
    check(p and p[0] == 77 and p[4] == [(1, socket.inet_aton(SITE))], 'DNS over UDP through the server', p or r)
    r = h('dnstcp ' + query('tcp.ok.test', 1, 78).hex())
    p = parse(bytes.fromhex(r)) if r != 'none' else None
    check(p and p[0] == 78 and p[4], 'DNS over TCP', p or r)
    r = h('dns ' + query('big.ok.test', 1, 79).hex())
    p = parse(bytes.fromhex(r)) if r != 'none' else None
    check(p and p[2] and not p[4], 'a long answer over UDP is cut', p and (p[2], len(p[4])))
    # a real Windows connection with the same port to port 53, as Windows' own
    # TCP would be in its table
    l53 = socket.socket()
    l53.bind(('127.0.0.53', 53))
    l53.listen(1)
    t53 = socket.create_connection(('127.0.0.53', 53))
    r = h(f'dnstcp {query("big.ok.test", 1, 80).hex()} {t53.getsockname()[1]}')
    t53.close()
    l53.close()
    p = parse(bytes.fromhex(r)) if r != 'none' else None
    check(p and not p[2] and len(p[4]) == 100, 'and whole over TCP', p and (p[2], len(p[4])))

    for where, what in (('127.0.0.1', 'loopback'), ('10.99.0.7', "the adapter's own network")):
        r = h(f'tcp {where}:{sport} 10 1')
        check(r == '0 reset', f'refused: {what}', r)
    # the server's address is what link_up was told
    d('up 203.0.113.9 443 1 1 1')
    r = h('tcp 203.0.113.9:443 10 1')
    check(r == '0 reset', 'refused: the server itself', r)

    # a rule by site works for an address learned from DNS
    r = h(f'tcp {SITE}:{tport} 10 1')
    check(r == '1 ok', 'before the rule', r)
    d('rule 2 site.ok.test 3')
    h('dns ' + query('site.ok.test', 1, 81).hex())
    r = h(f'tcp {SITE}:{tport} 10 1')
    check(r in ('0 reset', '1 ok'), 'after the rule (see next line)', r)
    # the address was last asked as tcp.ok.test or site.ok.test; block both
    d('rule 2 tcp.ok.test 3')
    r = h(f'tcp {SITE}:{tport} 10 1')
    check(r == '0 reset', 'blocked by the name the address was asked under', r)
    d('rule 2 site.ok.test 1')
    d('rule 2 tcp.ok.test 1')

    # two sites on one address, and only one of them may be reached from home
    d('home 127.77.0.53 53')
    d('rule 2 two.home.test 2')
    def from_home():
        got = []
        for r in (h(f'tcp {TWO}:{tport} 10 1'), h(f'udp {TWO}:{uport} 10')):
            got.append(r in ('1 ok', 'ok') and not peers[-1].startswith('127.77.'))
        return got
    h('dns ' + query('two.home.test', 1, 82).hex())
    check(from_home() == [True, True], 'a site set to direct is reached from home, TCP and UDP', peers[-2:])
    h('dns ' + query('two.other.test', 1, 83).hex())
    check(from_home() == [False, False], 'another site on its address is not', peers[-2:])
    h('dns ' + query('two.home.test', 1, 84).hex())
    check(d(f'nameof {TWO}') == 'two.home.test' and from_home() == [False, False], 'also when the direct one was asked last: nobody can tell which one is meant', peers[-2:])
    d('rule 2 two.other.test 2')
    check(from_home() == [True, True], 'both direct: from home again', peers[-2:])
    d('rule 2 two.home.test 1')
    d('rule 2 two.other.test 1')

    if many:
        turn.__enter__()
        tw = time_waits()
        if tw < 2000:
            marks = []
            done_ = 0
            for step in (200, 300, 500, 500, 500):
                t = time.time()
                r = h(f'tcp {SITE}:{tport} 2000 {step}')
                done_ += step
                time.sleep(0.5)
                private, handles = cost(d.p.pid)
                marks.append((done_, private, handles))
                print(f'     {done_} flows: {r}, private {private} KB, handles {handles}, {step / (time.time() - t):.0f}/s', flush=True)
                check(r == f'{step} ok', f'{done_} flows', r)
                if done_ >= many:
                    break
            a, b = marks[1], marks[-1]
            check(b[1] - a[1] < 2048, 'memory flat from 500 flows to the end', (a, b))
            check(b[2] - a[2] < 20, 'handles flat', (a, b))
        turn.__exit__()
finally:
    turn.__exit__()
    if h:
        h.close()
    d.close()
done()
