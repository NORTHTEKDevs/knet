# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The far end of the DNS connections: the tunnel's request and reply, then
len(2) | message, over TLS. What it does is chosen by the name's first label."""
import random, socket, ssl, struct, threading, time

def qname(m, at=12):
    labels = []
    while m[at]:
        labels.append(m[at + 1:at + 1 + m[at]].decode())
        at += 1 + m[at]
    return '.'.join(labels), at + 1

def wname(n):
    return b''.join(bytes([len(x)]) + x.encode() for x in n.split('.')) + b'\0'

def rr(name, kind, data, ttl=300):
    return wname(name) + struct.pack('>HHIH', kind, 1, ttl, len(data)) + data

def answer(q, records=None, rcode=0, soa=True):
    name, end = qname(q)
    kind = struct.unpack('>H', q[end:end + 2])[0]
    low = name.lower()
    if records is None:
        n = sum(map(ord, low)) % 250 + 1
        for c in low.split('.')[0]:
            n = (n * 7 + ord(c)) % 65000
        v4 = bytes([93, 184, n >> 8, n & 255])
        v6 = bytes.fromhex('26062800' + '0' * 20) + struct.pack('>I', n + 1)[2:] + b'\0' * 0
        v6 = v6[:14] + struct.pack('>H', n + 1)
        records = []
        if kind == 1:
            records = [rr(name, 1, v4)]
            if low.startswith('big'):
                records = [rr(name, 1, bytes([93, 1, i >> 8, i & 255])) for i in range(100)]
            if low.startswith('cname'):
                records = [rr(name, 5, wname('end.' + name)), rr('end.' + name, 1, v4)]
        if kind == 28 and 'v4only' not in low:
            records = [rr(name, 28, v6)]
    authority = b''
    if not records and soa:
        authority = rr('test', 6, wname('ns.test') + wname('a.test') + struct.pack('>IIIII', 1, 2, 3, 4, 60))
    head = q[:2] + struct.pack('>HHHHH', 0x8180 | rcode, 1, len(records), 1 if authority else 0, 0)
    return head + q[12:end + 4] + b''.join(records) + authority

class FakeDns:
    def __init__(self, cert, key):
        self.log = []          # (name, type, id, connection, host, time)
        self.conns = 0
        self.seen = {}
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.l = socket.socket()
        self.l.bind(('127.0.0.1', 0))
        self.l.listen(64)
        self.port = self.l.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            c, _ = self.l.accept()
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def count(self, name, kind=None):
        return sum(1 for e in self.log if e[0].lower() == name and (kind is None or e[1] == kind))

    def serve(self, raw):
        try:
            c = self.ctx.wrap_socket(raw, server_side=True)
            f = c.makefile('rb')
            head = f.read(19)
            host = f.read(head[18]).decode()
            f.read(2)
            self.conns += 1
            me = self.conns
            c.sendall(bytes([0]) + bytes(16))
            lock = threading.Lock()
            mute = False
            def send(m):
                with lock:
                    c.sendall(struct.pack('>H', len(m)) + m)
            while True:
                size = f.read(2)
                if len(size) < 2:
                    return
                q = f.read(struct.unpack('>H', size)[0])
                name, end = qname(q)
                kind = struct.unpack('>H', q[end:end + 2])[0]
                low = name.lower()
                self.log.append((name, kind, q[:2], me, host, time.time()))
                key = (low, kind)
                self.seen[key] = self.seen.get(key, 0) + 1
                first = self.seen[key] == 1
                label = low.split('.')[0]
                if mute or label.startswith('lost-always') or (label.startswith('lost-once') and first):
                    continue
                if label.startswith('mute') and first:
                    mute = True
                    continue
                if label.startswith('drop') and first:
                    c.shutdown(socket.SHUT_RDWR)
                    return
                if label.startswith('forged'):
                    bad_id = bytes([q[0] ^ 0x55, q[1]])
                    evil = [rr(name, kind, bytes([6, 6, 6, 6]) if kind == 1 else bytes(15) + b'\6')]
                    send(bad_id + answer(q, evil)[2:])
                    other = q[:12] + wname('evil.' + name) + q[end:end + 4]
                    send(answer(other, [rr('evil.' + name, 1, bytes([6, 6, 6, 6]))]))
                    wrong_type = q[:end] + struct.pack('>H', 16) + q[end + 2:]
                    send(answer(wrong_type, []))
                    send(q)                                  # a question, not an answer
                    if label.startswith('forged-only'):
                        continue
                    time.sleep(0.2)
                if label.startswith('broken'):
                    for junk in (b'', q[:2], q[:2] + b'\x81\x80' + b'\xff' * 40, answer(q)[:-3], random.randbytes(300)):
                        send(junk)
                if label.startswith('ooo'):
                    threading.Timer(random.random() * 0.3, send, [answer(q)]).start()
                elif label.startswith('slow'):
                    threading.Timer(1.0, send, [answer(q)]).start()
                else:
                    send(answer(q))
        except (OSError, ssl.SSLError, IndexError, ValueError):
            pass
