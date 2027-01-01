# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""`knet tunnel` by itself against one real Riseup gateway: how long until it is up, which
country a site sees, how fast it is. A tool for the one who tunes far.kry and ovpn.kry.

    python -u test/live/tunnel_live.py [--exe <knet.exe>] [--where Paris] [--tcp] [--mb 40] [--many 4] [--up 8]

One connection to one gateway at a time (Riseup lives on donations). Prints no address,
no key and no certificate. The client certificate is an anonymous one that Riseup hands
to everybody; it is asked for once and kept in test/out for its short life."""
import argparse
import json
import os
import pathlib
import random
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE.parent / 'out'
ap = argparse.ArgumentParser()
ap.add_argument('--exe', default=str(HERE.parents[1] / '.tools' / 'out' / 'knet.exe'))
ap.add_argument('--where', default='Paris')
ap.add_argument('--tcp', action='store_true')
ap.add_argument('--port', type=int, default=1194)
ap.add_argument('--mb', type=int, default=40)
ap.add_argument('--many', type=int, default=4)
ap.add_argument('--up', type=int, default=8)
ap.add_argument('--host', default='', help='the beginning of a gateway\'s name instead of any one of the city')
a = ap.parse_args()


def fetch(url):
    with urllib.request.urlopen(url, timeout=20, context=CA) as r:
        return r.read().decode()


CA = ssl.create_default_context()
OUT.mkdir(exist_ok=True)
kept = OUT / 'riseup-cert.pem'
if not kept.exists() or time.time() - kept.stat().st_mtime > 5 * 86400:
    kept.write_text(fetch('https://api.black.riseup.net/3/cert'))
cert_text = kept.read_text()


def pem(text, *kinds):
    out = ''
    for k in kinds:
        a0, z = '-----BEGIN %s-----' % k, '-----END %s-----' % k
        while a0 in text:
            i, j = text.index(a0), text.index(z) + len(z)
            out += text[i:j] + '\n'
            text = text[:i] + text[j:]
    return out


ca = fetch('https://black.riseup.net/ca.crt')
eip = json.loads(fetch('https://api.black.riseup.net/3/config/eip-service.json'))
fits = [g for g in eip['gateways'] if g['location'] == a.where and g['host'].startswith(a.host)]
g = random.choice(fits)
conf = '\n'.join(['client', 'dev tun', 'nobind', 'remote %s %d %s' % (g['ip_address'], a.port, 'tcp' if a.tcp else 'udp'),
                  'cipher AES-256-GCM', 'data-ciphers AES-256-GCM', 'auth SHA512', 'remote-cert-tls server',
                  'pull-filter ignore "ifconfig-ipv6"', '<ca>', ca.strip(), '</ca>',
                  '<cert>', pem(cert_text, 'CERTIFICATE').strip(), '</cert>',
                  '<key>', pem(cert_text, 'RSA PRIVATE KEY', 'PRIVATE KEY', 'EC PRIVATE KEY').strip(), '</key>', '']).encode()
print('gateway', g['host'].split('.')[0], g['location'], 'TCP' if a.tcp else 'UDP')

secret = os.urandom(32)
p = subprocess.Popen([a.exe, 'tunnel', '--parent', str(os.getpid())], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
t0 = time.time()
p.stdin.write(secret + bytes([2, 0, 0, 0]) + struct.pack('>IHH', len(conf), 0, 0) + conf)
p.stdin.flush()
said, up, port, names = [], threading.Event(), [0], []


def listen():
    for line in p.stdout:
        line = line.decode('utf-8', 'replace').strip()
        said.append((time.time() - t0, line))
        w = line.split(' ')
        if w[0] == 'port':
            port[0] = int(w[1])
        elif w[0] == 'net' and w[3] != '-':
            names[:] = w[3].split(',')
        elif line.startswith('state 2'):
            up.set()
        if w[0] != 'net':
            print('  %6.2f s  %s' % (time.time() - t0, line), flush=True)
    up.set()


threading.Thread(target=listen, daemon=True).start()


def a16(text):
    return socket.inet_pton(socket.AF_INET6, text if ':' in text else '::ffff:' + text)


def inner(kind, addr='', to=0, limit=20):
    s = socket.create_connection(('127.0.0.1', port[0]), limit)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(secret + bytes([kind, 0, 0]) + (a16(addr) if addr else bytes(16)) + struct.pack('>H', to))
    b = s.recv(1)
    if b != b'\0':
        raise OSError('status %r' % b)
    return s


def exact(s, n):
    b = b''
    while len(b) < n:
        m = s.recv(n - len(b))
        if not m:
            raise EOFError
        b += m
    return b


def lookup(name):
    s = inner(2)
    q = os.urandom(2) + b'\1\0\0\1\0\0\0\0\0\0' + b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0\0\1\0\1'
    for server in names + ['9.9.9.9']:
        s.sendall(struct.pack('>H', len(q)) + a16(server) + struct.pack('>H', 53) + q)
        s.settimeout(3)
        try:
            n = struct.unpack('>H', exact(s, 2))[0]
            r = exact(s, 18 + n)[18:]
        except (socket.timeout, TimeoutError):
            continue
        i = len(q)
        for _ in range(struct.unpack('>H', r[6:8])[0]):
            i += 2 if r[i] >= 192 else r.index(0, i) - i + 1
            kind, _, _, size = struct.unpack('>HHIH', r[i:i + 10])
            if kind == 1:
                s.close()
                return socket.inet_ntoa(r[i + 10:i + 14])
            i += 10 + size
    raise OSError('no answer for ' + name)


def https(host, request, body=b'', most=1 << 40, limit=90):
    """(seconds to the first byte, seconds in all, bytes, the answer)"""
    t = time.time()
    s = ssl.create_default_context().wrap_socket(inner(1, lookup(host), 443), server_hostname=host)
    s.settimeout(limit)
    size = 'Content-Length: %d\r\n' % len(body) if body else ''
    s.sendall(('%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: curl/8\r\n%s\r\n' % (request, host, size)).encode())
    if body:
        s.sendall(body)
    first, n, data = 0, 0, []
    while n < most:
        b = s.recv(262144)
        if not b:
            break
        first = first or time.time() - t
        n += len(b)
        if n < 200000:
            data.append(b)
    s.close()
    return first, time.time() - t, n, b''.join(data)


bad = 0
try:
    if not up.wait(30) or not any(x[1].startswith('state 2') for x in said):
        print('FAIL it does not come up')
        sys.exit(1)
    first, took, n, d = https('www.cloudflare.com', 'GET /cdn-cgi/trace')
    seen = dict(x.split('=', 1) for x in d.decode('latin-1').split('\r\n\r\n', 1)[-1].split('\n') if '=' in x)
    print('a site sees the country', seen.get('loc'), 'after %.2f s' % took)
    if a.mb:
        first, took, n, d = https('h3.speed.cloudflare.com', 'GET /__down?bytes=%d' % (a.mb * 1000000))
        good = n >= a.mb * 1000000
        bad += not good
        print('%s one connection   %5.1f MB in %5.1f s: %4.0f Mbit/s, first byte after %.2f s'
              % ('ok  ' if good else 'FAIL', n / 1e6, took, n * 8 / took / 1e6, first))
    if a.many:
        got = []
        each = a.mb * 1000000 // a.many
        t = time.time()
        ts = [threading.Thread(target=lambda: got.append(https('h3.speed.cloudflare.com', 'GET /__down?bytes=%d' % each)[2])) for _ in range(a.many)]
        [x.start() for x in ts]
        [x.join() for x in ts]
        t = time.time() - t
        good = len(got) == a.many and min(got) >= each
        bad += not good
        print('%s %d connections     %5.1f MB in %5.1f s: %4.0f Mbit/s' % ('ok  ' if good else 'FAIL', a.many, sum(got) / 1e6, t, sum(got) * 8 / t / 1e6))
    if a.up:
        body = os.urandom(1000000) * a.up
        first, took, n, d = https('h3.speed.cloudflare.com', 'POST /__up', body)
        good = b' 200 ' in d[:20]
        bad += not good
        print('%s upload           %5.1f MB in %5.1f s: %4.0f Mbit/s' % ('ok  ' if good else 'FAIL', a.up, took, a.up * 8 / took))
finally:
    p.stdin.close()
    try:
        print('ended with', p.wait(5))
    except subprocess.TimeoutExpired:
        p.kill()
        print('FAIL it did not end by itself')
        bad += 1
sys.exit(1 if bad else 0)
