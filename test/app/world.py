# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The pretend internet of free_test.py and ways_test.py, on 127.77.0.0/16 (with
KNET_TEST_NET=78 on 127.78.0.0/16, and so on up to 80): sites
that remember who came, a name server, the free servers and the lists of them.
Home is 127.0.0.1: whoever is seen from there came around the tunnel."""
import base64
import hashlib
import http.server
import json
import os
import re
import socket
import struct
import threading
import time

import fake_tunnel
import lib
from fake_tunnel import NET

HOME = '127.0.0.1'
NAMES = NET + '.73.53'
SITE = NET + '.0.10'
# who came: (time, address, path) at a site, (time, address, name, how) at the name server
came, asked = [], []
TUNNEL = fake_tunnel.program(lib.BUILD / 'relay.exe')


# --- sites ---------------------------------------------------------------------

def pattern(n):
    """n bytes that are different at every place."""
    return b''.join(hashlib.sha256(i.to_bytes(8, 'big')).digest() for i in range((n + 31) // 32))[:n]


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        came.append((time.time(), self.client_address[0], self.path))
        try:
            if self.path == '/stream':
                # goes on until somebody ends it
                self.send_response(200)
                self.send_header('Connection', 'close')
                self.end_headers()
                while True:
                    self.wfile.write(b'x' * 1000)
                    time.sleep(0.05)
            # /bytes/<n>: that many, else the address the site sees
            body = pattern(int(self.path[7:])) if self.path.startswith('/bytes/') else self.client_address[0].encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def do_POST(self):
        came.append((time.time(), self.client_address[0], self.path))
        h, left = hashlib.sha256(), int(self.headers['Content-Length'])
        try:
            while left > 0 and (d := self.rfile.read(min(left, 65536))):
                h.update(d)
                left -= len(d)
            body = h.hexdigest().encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    def log_message(self, *a):
        pass


class Web(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 200

    def handle_error(self, *a):
        pass


def reply(d, who, how):
    """The name server's answer: shop.example is the site, other names are not there."""
    i, labels = 12, []
    while d[i]:
        labels.append(d[i + 1:i + 1 + d[i]].decode())
        i += 1 + d[i]
    name, kind = '.'.join(labels), struct.unpack('>H', d[i + 1:i + 3])[0]
    asked.append((time.time(), who, name, how))
    ip = SITE if name == 'shop.example' and kind == 1 else None
    rr = b'\xc0\x0c\0\1\0\1\0\0\0\x05\0\4' + socket.inet_aton(ip) if ip else b''
    return d[:2] + struct.pack('>HHHHH', 0x8180 if name.endswith('.example') else 0x8183, 1, 1 if ip else 0, 0, 0) + d[12:i + 5] + rr


def name_server():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((NAMES, 53))
    while True:
        try:
            d, a = u.recvfrom(4096)
        except ConnectionResetError:
            continue
        u.sendto(reply(d, a[0], 'server'), a)


def name_server_tls():
    """1.1.1.1 and 9.9.9.9, where the test build asks in the clear what goes over TLS."""
    def serve(c, who):
        try:
            while n := fake_tunnel.need(c, 2):
                d = reply(fake_tunnel.need(c, struct.unpack('>H', n)[0]), who, 'tls')
                c.sendall(struct.pack('>H', len(d)) + d)
        except (OSError, TypeError):
            pass
        c.close()
    s = socket.socket()
    s.bind((NAMES, 853))
    s.listen(50)
    while True:
        c, a = s.accept()
        threading.Thread(target=serve, args=(c, a[0]), daemon=True).start()


def fetch(k, host=SITE, path='/', limit=15):
    """The address a site saw, asked for through the proxy of knet. None: no answer, or one that was
    cut off, as when the tunnel ended meanwhile."""
    try:
        with socket.create_connection(('127.0.0.1', k.proxy), limit) as s:
            s.settimeout(limit)
            s.sendall(f'GET http://{host}:{web.server_port}{path} HTTP/1.1\r\nHost: {host}:{web.server_port}\r\nConnection: close\r\n\r\n'.encode())
            d = b''
            while part := s.recv(65536):
                d += part
    except OSError:
        return None
    head, _, body = d.partition(b'\r\n\r\n')
    size = re.search(rb'(?i)\ncontent-length: (\d+)', head)
    return body.decode() if b' 200 ' in head.split(b'\r\n')[0] and size and len(body) == int(size[1]) else None


class Stream:
    """A download that is open: .bytes so far, .over once it ended."""

    def __init__(self, k):
        self.bytes, self.over = 0, False
        self.s = socket.create_connection(('127.0.0.1', k.proxy), 10)
        self.s.sendall(f'GET http://{SITE}:{web.server_port}/stream HTTP/1.1\r\nHost: {SITE}\r\n\r\n'.encode())
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        try:
            while d := self.s.recv(65536):
                self.bytes += len(d)
        except OSError:
            pass
        self.over = True


class Hammer:
    """Asks for a site again and again, from four threads, whatever happens."""

    def __init__(self, k):
        self.k, self.on, self.got = k, True, []
        self.threads = [threading.Thread(target=self.run, args=(i,), daemon=True) for i in range(4)]
        for t in self.threads:
            t.start()

    def run(self, i):
        while self.on:
            host = 'shop.example' if i == 0 else SITE
            r = fetch(self.k, host, '/hammer', 5)
            self.got.append((time.time(), r))
            time.sleep(0.05)

    def stop(self):
        self.on = False
        for t in self.threads:
            t.join(8)
        return self.got


def from_home():
    """What came around the tunnel, at the sites and at the name server."""
    return [x for x in came + asked if x[1] == HOME]


# --- certificates that say when they end, and nothing else -----------------------

def der(tag, *parts):
    body = b''.join(parts)
    n = len(body)
    size = bytes([n]) if n < 128 else (b'\x81' + bytes([n]) if n < 256 else b'\x82' + struct.pack('>H', n))
    return bytes([tag]) + size + body


def pem(label, body):
    t = base64.b64encode(body).decode()
    return f'-----BEGIN {label}-----\n' + '\n'.join(t[i:i + 64] for i in range(0, len(t), 64)) + f'\n-----END {label}-----\n'


def certificate(days):
    def when(t):
        return der(0x17, time.strftime('%y%m%d%H%M%SZ', time.gmtime(t)).encode())
    kind = der(0x30, der(6, b'\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b'), b'\5\0')
    who = der(0x30, der(0x31, der(0x30, der(6, b'\x55\4\3'), der(0x0c, b'test'))))
    body = der(0x30, der(0xa0, der(2, b'\2')), der(2, b'\1' + os.urandom(8)), kind, who,
               der(0x30, when(time.time() - 86400), when(time.time() + days * 86400)), who, der(0x30, kind, der(3, b'\0' + os.urandom(64))))
    return pem('CERTIFICATE', der(0x30, body, kind, der(3, b'\0' + os.urandom(64))))


def private_key():
    return pem('RSA PRIVATE KEY', der(0x30, der(2, b'\0'), der(2, b'\1' + os.urandom(200))))


# --- the free servers --------------------------------------------------------------

# Riseup's: address, city, country, ms until it answers "are you there"
RISEUP = [(NET + '.33.1', 'Paris', 'FR', 20), (NET + '.33.2', 'Paris', 'FR', 40), (NET + '.33.3', 'Paris', 'FR', 50),
          (NET + '.31.1', 'Amsterdam', 'NL', 80), (NET + '.31.2', 'Amsterdam', 'NL', 90),
          (NET + '.10.1', 'Miami', 'US', 150)]
# one more in Miami, quicker than all of them: only in the list when a test puts it there
NEAR = (NET + '.10.9', 'Miami', 'US', 5)
# volunteers': address, port, tcp, country, name, operator
RELAYS = [(NET + '.81.1', 995, True, 'JP', 'Japan', 'somebody'), (NET + '.81.2', 1195, False, 'JP', 'Japan', 'Daiyuu Nobori_ Japan. Academic Use Only.'),
          (NET + '.82.1', 1194, True, 'KR', 'Korea Republic of', 'nobody'),
          # in a country that Riseup has too: never to be used
          (NET + '.33.99', 443, True, 'FR', 'France', 'stranger')]
# addresses that do not answer the question before the tunnel either
mute = set()
# every free server that was asked anything outside a tunnel
knocks = []


def answer(address, ms):
    """What an OpenVPN server says to the first packet of a client."""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((address, 1194 if ms is not None else 1195))
    while True:
        try:
            d, a = u.recvfrom(2048)
        except ConnectionResetError:
            continue
        knocks.append(address)
        if len(d) >= 14 and d[0] >> 3 == 7 and address not in mute:
            time.sleep((ms or 1) / 1000)
            u.sendto(b'\x40' + os.urandom(8) + b'\1' + b'\0' * 4 + d[1:9] + b'\0' * 4, a)


def door(address, port):
    """A relay over TCP. It waits for the visitor to speak or to leave, as a real one does:
    a connection that is closed at once counts as refused."""
    def hold(c):
        c.settimeout(5)
        try:
            c.recv(1)
        except OSError:
            pass
        c.close()
    s = socket.socket()
    s.bind((address, port))
    s.listen(50)
    while True:
        c, _ = s.accept()
        knocks.append(address)
        threading.Thread(target=hold, args=(c,), daemon=True).start()


def lists(folder, riseup=RISEUP, relays=RELAYS, days=30):
    """The answers of the two services, for free.kry. Returns the certificate."""
    folder.mkdir(parents=True, exist_ok=True)
    places = {city: {'country_code': code, 'name': city, 'hemisphere': 'N', 'timezone': '+1'} for _, city, code, _ in riseup}
    service = {'gateways': [{'capabilities': {'transport': [{'type': 'openvpn', 'protocols': ['tcp', 'udp'], 'ports': ['1194']}]},
                             'host': f'vpn{i}.test', 'ip_address': ip, 'location': city} for i, (ip, city, _, _) in enumerate(riseup)],
               'locations': places, 'openvpn_configuration': {'auth': 'SHA1', 'cipher': 'AES-256-GCM', 'data-ciphers': 'AES-256-GCM'},
               'serial': 3, 'version': 3}
    cert = certificate(days)
    rows = ['*vpn_servers', '#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64']
    for i, (ip, port, tcp, code, name, who) in enumerate(relays):
        conf = f'dev tun\nproto {"tcp" if tcp else "udp"}\nremote {ip} {port}\ncipher AES-128-CBC\nauth SHA1\nclient\n<ca>\n{certificate(999)}</ca>\n<cert>\n{certificate(999)}</cert>\n<key>\n{private_key()}</key>\n'
        rows.append(f'public-vpn-{i},{ip},100,10,{50000000 + i},{name},{code},5,1000,10,1000,2weeks,{who},,{base64.b64encode(conf.encode()).decode()}')
    for name, text in (('eip-service.json', json.dumps(service)), ('cert', private_key() + cert), ('ca.crt', certificate(999)),
                       ('vpngate.csv', '\r\n'.join(rows + ['*', '']))):
        # never half written for the one who reads it
        (folder / (name + '.new')).write_text(text, newline='')
        os.replace(folder / (name + '.new'), folder / name)
    return cert


web = Web((SITE, 0), Site)
for job in [(web.serve_forever,), (name_server,), (name_server_tls,)] + [(answer, ip, ms) for ip, _, _, ms in RISEUP + [NEAR]] + [(door, r[0], r[1]) if r[2] else (answer, r[0], None) for r in RELAYS]:
    threading.Thread(target=job[0], args=job[1:], daemon=True).start()


# --- the tunnel's stand-in ------------------------------------------------------------

def behave(k, **how):
    """tunnel.mode of this knet: how servers behave from now on. a1_1='dead' is
    the address that ends in 1.1 (or the whole address as the name), all='dead' every one without an entry."""
    k.how = {('*' if n == 'all' else n if n == 'six' or '.' in n else NET + '.' + n[1:].replace('_', '.')): v for n, v in how.items()}
    lib.tell(k, json.dumps(k.how), 'tunnel.mode')


def tunnels(k, what=None):
    """The lines of tunnel.log, but for one that is being written."""
    try:
        rows = [json.loads(x) for x in (k.dir / 'tunnel.log').read_text(encoding='utf-8').split('\n')[:-1]]
    except FileNotFoundError:
        return []
    return [r for r in rows if what is None or r['what'] == what]


def running(k):
    """The process ids of the tunnels that run now."""
    return [r['pid'] for r in tunnels(k, 'start') if lib.alive(r['pid'])]


def most_at_once(k):
    """How many tunnels there were at the same time, at most."""
    now, most = set(), 0
    for r in tunnels(k):
        if r['what'] == 'start':
            now.add(r['pid'])
        elif r['what'] in ('end', 'crash'):
            now.discard(r['pid'])
        most = max(most, len(now))
    return most
