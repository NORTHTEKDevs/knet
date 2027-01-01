# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The test as the packet process: inner connections to link.kry."""
import socket, struct, threading
from common import *
from fake_dns import wname, qname

def mapped(ip):
    return bytes(10) + b'\xff\xff' + socket.inet_aton(ip) if ':' not in ip else socket.inet_pton(socket.AF_INET6, ip)

def secret_of(d):
    """Starts link and learns the port and secret the way the helper does."""
    port = int(d('start'))
    d('dry ' + bat())
    mode('approve')
    d('ask')
    d.wait_state('on')
    p, secret = secret_from_log()
    assert p == port
    return port, secret

def inner(port, secret, kind, addr, dport, program_port=1):
    s = socket.create_connection(('127.0.0.1', port))
    s.settimeout(15)
    s.sendall(secret + bytes([kind]) + struct.pack('>H', program_port) + mapped(addr) + struct.pack('>H', dport))
    return s

def read(s, n):
    b = b''
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x:
            raise EOFError
        b += x
    return b

def query(name, kind, qid, flags=0x0100):
    return struct.pack('>HHHHHH', qid, flags, 1, 0, 0, 0) + wname(name) + struct.pack('>HH', kind, 1)

def parse(m):
    """(id, rcode, truncated, question name, [(type, data)])"""
    qid, flags, qd, an, ns, ar = struct.unpack('>HHHHHH', m[:12])
    name, at, out = '', 12, []
    if qd:
        name, at = qname(m)
        at += 4
    for _ in range(an):
        if m[at] >= 192:
            at += 2
        else:
            _, at = qname(m, at)
        kind, _, ttl, size = struct.unpack('>HHIH', m[at:at + 10])
        out.append((kind, m[at + 10:at + 10 + size]))
        at += 10 + size
    return qid, flags & 15, bool(flags & 512), name, out

class Dns:
    def __init__(self, port, secret, program_port=1):
        self.s = inner(port, secret, 4, '10.99.0.1', 53, program_port)
        assert read(self.s, 1) == b'\0'
        self.next = 100

    def send(self, m):
        self.s.sendall(struct.pack('>H', len(m)) + m)

    def recv(self):
        return read(self.s, struct.unpack('>H', read(self.s, 2))[0])

    def ask(self, name, kind=1, flags=0x0100):
        self.next += 1
        self.send(query(name, kind, self.next, flags))
        r = parse(self.recv())
        assert r[0] == self.next, (r, self.next)
        return r
