# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A small OpenVPN client for study: handshake, keys, push reply, data channel. No adapter: packets are made by hand."""
import os, socket, ssl, struct, hashlib, hmac, time, sys, json, base64, csv, io, re, tempfile, select
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    AESGCM = None
def p_hash(h, secret, seed, n):
    out, a = b'', seed
    while len(out) < n:
        a = hmac.new(secret, a, h).digest(); out += hmac.new(secret, a + seed, h).digest()
    return out[:n]
def prf(secret, label, seed, n):
    half = (len(secret) + 1) // 2
    a = p_hash('md5', secret[:half], label + seed, n); b = p_hash('sha1', secret[-half:], label + seed, n)
    return bytes(x ^ y for x, y in zip(a, b))
class Ovpn:
    def __init__(self, host, port, tcp, ca, cert, key, cipher, auth, ciphers, user=None, limit=12, seclevel=None, verify=True):
        self.tcp, self.cipher, self.auth = tcp, cipher, auth
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        self.s.settimeout(limit); t = time.time(); self.s.connect((host, port)); self.rtt_connect = time.time() - t
        self.buf = b''; self.sid = os.urandom(8); self.rsid = None; self.tx = 0; self.rx = 0; self.acks = []; self.sent = {}; self.early = {}
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False
        if seclevel is not None: ctx.set_ciphers('ALL:@SECLEVEL=%d' % seclevel); ctx.minimum_version = ssl.TLSVersion.TLSv1
        if verify: ctx.load_verify_locations(cadata=ca)
        else: ctx.verify_mode = ssl.CERT_NONE
        if cert:
            d = tempfile.mkdtemp(); p = os.path.join(d, 'c.pem'); open(p, 'w').write(cert + '\n' + key); ctx.load_cert_chain(p); os.remove(p); os.rmdir(d)
        self.i, self.o = ssl.MemoryBIO(), ssl.MemoryBIO(); self.t = ctx.wrap_bio(self.i, self.o, server_side=False)
        self.limit = limit; self.ciphers = ciphers; self.user = user
    def raw(self, p): self.s.sendall(struct.pack('>H', len(p)) + p if self.tcp else p)
    def get(self, wait):
        end = time.time() + wait
        while True:
            if self.tcp and len(self.buf) >= 2:
                n = struct.unpack('>H', self.buf[:2])[0]
                if len(self.buf) >= 2 + n: p = self.buf[2:2 + n]; self.buf = self.buf[2 + n:]; return p
            left = end - time.time()
            if left <= 0: return None
            r, _, _ = select.select([self.s], [], [], left)
            if not r: return None
            d = self.s.recv(65536)
            if not self.tcp: return d
            if not d: raise EOFError('closed')
            self.buf += d
    def ctl(self, op, payload=b'', ackonly=False):
        a, self.acks = self.acks[:4], self.acks[4:]
        h = bytes([op << 3]) + self.sid + bytes([len(a)]) + b''.join(struct.pack('>I', x) for x in a) + (self.rsid if a else b'')
        if not ackonly:
            h += struct.pack('>I', self.tx); self.sent[self.tx] = (time.time(), h[:1] + self.sid + b'\0' + struct.pack('>I', self.tx) + payload); self.tx += 1
        self.raw(h + payload)
    def pump(self, wait):
        """one packet in; control payload goes to TLS, data packets are returned"""
        p = self.get(wait)
        if not self.tcp:
            for k, (t, q) in list(self.sent.items()):
                if time.time() - t > 1.5: self.raw(q); self.sent[k] = (time.time(), q)
        if not p: return None
        op = p[0] >> 3
        if op in (6, 9): return p
        n = p[9]; at = 10
        for k in range(n): self.sent.pop(struct.unpack('>I', p[at + 4 * k:at + 4 * k + 4])[0], None)
        at += 4 * n + (8 if n else 0)
        if op == 5: return None
        pid = struct.unpack('>I', p[at:at + 4])[0]; body = p[at + 4:]
        if op == 8: self.rsid = p[1:9]
        self.acks.append(pid)
        if pid >= self.rx: self.early[pid] = body
        while self.rx in self.early:
            b = self.early.pop(self.rx); self.rx += 1
            if b: self.i.write(b)
        return None
    def flush(self):
        d = self.o.read()
        for k in range(0, len(d), 1100): self.ctl(4, d[k:k + 1100])
        if self.acks: self.ctl(5, ackonly=True)
    def tlsread(self, end):
        while time.time() < end:
            try:
                d = self.t.read(65536); self.flush(); return d
            except ssl.SSLWantReadError: self.flush(); self.pump(1)
        raise TimeoutError('no answer on the control channel')
    def start(self):
        t0 = time.time(); self.ctl(7); end = t0 + self.limit
        while self.rsid is None:
            if time.time() > end: raise TimeoutError('no answer to the first packet')
            self.pump(1)
        self.rtt = time.time() - t0
        while True:
            try: self.t.do_handshake(); self.flush(); break
            except ssl.SSLWantReadError: self.flush(); self.pump(1)
            if time.time() > end: raise TimeoutError('TLS did not finish')
        self.tls = (self.t.version(), self.t.cipher()[0]); self.server_cert = self.t.getpeercert(True)
        pm, r1, r2 = os.urandom(48), os.urandom(32), os.urandom(32)
        z = lambda x: struct.pack('>H', len(x) + 1) + x + b'\0'
        opt = f"V4,dev-type tun,link-mtu 1551,tun-mtu 1500,proto {'TCPv4_CLIENT' if self.tcp else 'UDPv4'},cipher {self.cipher},auth {self.auth},keysize {128 if '128' in self.cipher else 256},key-method 2,tls-client".encode()
        info = f'IV_VER=2.6.12\nIV_PLAT=win\nIV_TCPNL=1\nIV_MTU=1600\nIV_NCP=2\nIV_CIPHERS={self.ciphers}\nIV_PROTO={2|4|8|16}\n'.encode()
        u, pw = self.user or ('', '')
        self.t.write(b'\0\0\0\0\x02' + pm + r1 + r2 + z(opt) + (z(u.encode()) + z(pw.encode()) if self.user else b'\0\0\0\0') + z(info)); self.flush()
        d = self.tlsread(end)
        while len(d) < 71: d += self.tlsread(end)
        s1, s2 = d[5:37], d[37:69]; n = struct.unpack('>H', d[69:71])[0]; self.server_options = d[71:71 + n - 1].decode()
        rest = d[71 + n:]
        self.t.write(b'PUSH_REQUEST\0'); self.flush(); asked = time.time(); push = ''
        while True:
            m = self.tlsread(end + 8).decode('utf-8', 'replace').strip('\0')
            if 'PUSH_REPLY' in m: push = m; 
            if push and 'push-continuation 2' not in m: break
            if 'AUTH_FAILED' in m: raise PermissionError(m)
        self.push = push; o = [x.strip() for x in push.split(',')]
        self.opt = {}
        for x in o[1:]: k, _, v = x.partition(' '); self.opt.setdefault(k, []).append(v)
        if 'cipher' in self.opt: self.cipher = self.opt['cipher'][0]
        self.peer = int(self.opt['peer-id'][0]) if 'peer-id' in self.opt else None
        if 'tls-ekm' in ' '.join(self.opt.get('key-derivation', []) + self.opt.get('protocol-flags', [])): raise NotImplementedError('ekm: python cannot export')
        master = prf(pm, b'OpenVPN master secret', r1 + s1, 48)
        k = prf(master, b'OpenVPN key expansion', r2 + s2 + self.sid + self.rsid, 256)
        self.ck, self.ch, self.sk, self.sh = k[:64], k[64:128], k[128:192], k[192:256]
        self.klen = 16 if '128' in self.cipher else 32; self.out = 0; self.took = time.time() - t0
        self.ip = self.opt['ifconfig'][0].split()[0]
        return self
    def seal(self, p):
        self.out += 1; pid = struct.pack('>I', self.out)
        head = struct.pack('>I', 9 << 27 | self.peer) if self.peer is not None else bytes([6 << 3])
        if 'GCM' in self.cipher:
            ad = head + pid if self.peer is not None else pid
            c = AESGCM(self.ck[:self.klen]).encrypt(pid + self.ch[:8], p, ad); return head + pid + c[-16:] + c[:-16]
        iv = os.urandom(16); q = pid + p; n = 16 - len(q) % 16; q += bytes([n]) * n
        e = Cipher(algorithms.AES(self.ck[:self.klen]), modes.CBC(iv)).encryptor(); c = iv + e.update(q) + e.finalize()
        h = {'SHA1': 'sha1', 'SHA256': 'sha256', 'SHA512': 'sha512'}[self.auth]
        return head + hmac.new(self.ch[:hashlib.new(h).digest_size], c, h).digest() + c
    def open(self, d):
        n = 4 if d[0] >> 3 == 9 else 1; head, b = d[:n], d[n:]
        if 'GCM' in self.cipher:
            pid, tag, c = b[:4], b[4:20], b[20:]; return AESGCM(self.sk[:self.klen]).decrypt(pid + self.sh[:8], c + tag, head + pid if n == 4 else pid)
        h = {'SHA1': 'sha1', 'SHA256': 'sha256', 'SHA512': 'sha512'}[self.auth]; hl = hashlib.new(h).digest_size
        mac, iv, c = b[:hl], b[hl:hl + 16], b[hl + 16:]
        assert hmac.compare_digest(mac, hmac.new(self.sh[:hl], b[hl:], h).digest()), 'bad mac'
        e = Cipher(algorithms.AES(self.sk[:self.klen]), modes.CBC(iv)).decryptor(); q = e.update(c) + e.finalize(); return q[4:-q[-1]]
    def data(self, wait):
        end = time.time() + wait
        while time.time() < end:
            p = self.pump(max(0.01, end - time.time()))
            if self.acks: self.ctl(5, ackonly=True)
            if p: return self.open(p)
        return None
    def bye(self):
        try: self.t.write(b'EXIT\0'); self.flush()
        except Exception: pass
        self.s.close()
def csum(b):
    if len(b) & 1: b += b'\0'
    s = sum(struct.unpack('>%dH' % (len(b) // 2), b)); s = (s >> 16) + (s & 65535); s += s >> 16; return ~s & 65535
def ip4(src, dst, proto, body):
    h = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(body), os.getpid() & 65535, 0x4000, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack('>H', csum(h)) + h[12:] + body
def dns(v, server, name, wait=5):
    q = os.urandom(2) + struct.pack('>HHHHH', 0x100, 1, 0, 0, 0) + b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0\0\1\0\1'
    sp = 20000 + os.getpid() % 20000; u = struct.pack('>HHHH', sp, 53, 8 + len(q), 0) + q
    t = time.time(); v.raw(v.seal(ip4(v.ip, server, 17, u)))
    while time.time() - t < wait:
        p = v.data(wait - (time.time() - t))
        if p and p[0] >> 4 == 4 and p[9] == 17 and p[20 + 0:22] == b'\0\x35' and p[28:30] == q[:2]:
            r = p[28:]; return [socket.inet_ntoa(r[i + 12:i + 16]) for i in range(12, len(r) - 15) if r[i] == 0xc0 and r[i + 2:i + 6] == b'\0\1\0\1' and r[i + 10:i + 12] == b'\0\4'], time.time() - t
    return None, None
