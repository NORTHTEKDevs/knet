# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""An OpenVPN server in Python, written from the protocol's description and not
from src/ovpn.kry, that keeps the rules or breaks them. It has no sockets: a
packet goes in, packets come out. Data keys only by the old derivation: Python
has no TLS exporter."""
import base64, collections, hashlib, hmac, os, random, ssl, struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from core import *

SOFT, CONTROL, ACK, DATA1, RESET_C, RESET_S, DATA2, RESET_C3, CONTROL_WKC = 3, 4, 5, 6, 7, 8, 9, 10, 11
PING = bytes.fromhex("2a187bf3641eb4cb07ed2d0a981fc748")
OCC = bytes.fromhex("287f346bd4ef7a812d56b8d3afc5459c")
PUSH = "PUSH_REPLY,route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 60,ifconfig 10.8.0.2 255.255.255.0"
IP = "10.8.0.2"
HASH = {"SHA1": "sha1", "SHA256": "sha256", "SHA384": "sha384", "SHA512": "sha512"}


def p_hash(h, secret, seed, n):
    out, a = b"", seed
    while len(out) < n:
        a = hmac.new(secret, a, h).digest()
        out += hmac.new(secret, a + seed, h).digest()
    return out[:n]


def prf(secret, label, seed, n):
    half = (len(secret) + 1) // 2
    return bytes(x ^ y for x, y in zip(p_hash("md5", secret[:half], label + seed, n), p_hash("sha1", secret[-half:], label + seed, n)))


def ctr(key, iv, data):
    c = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return c.update(data) + c.finalize()


def static_key(key):
    h = key.hex()
    return "-----BEGIN OpenVPN Static key V1-----\n" + "\n".join(h[i:i + 32] for i in range(0, 512, 32)) + "\n-----END OpenVPN Static key V1-----\n"


def v2_key(key, wrapped):
    t = base64.b64encode(key + wrapped).decode()
    return "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n" + "\n".join(t[i:i + 64] for i in range(0, len(t), 64)) + "\n-----END OpenVPN tls-crypt-v2 client key-----\n"


class Key:
    def __init__(self, server, id):
        self.id, self.next_in, self.next_out, self.acks, self.early = id, 0, 0, [], {}
        self.i, self.o = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = server.context.wrap_bio(self.i, self.o, server_side=True)
        self.ready = self.said = False
        self.message, self.text = b"", b""
        self.keys = None
        self.sent, self.seen = 0, set()
        self.r = os.urandom(64)
        self.unanswered = {}


class Server:
    """wrap: None, ("tls-auth", key, direction of the server or None),
    ("tls-crypt", key) or ("tls-crypt-v2", key, wrapped key, cookie: it keeps
    nothing of the first packet). pushes: what it answers to PUSH_REQUEST, text
    or bytes, or a function that says so from the client's message."""

    def __init__(self, pem, authority, wrap=None, auth="SHA1", cipher="AES-256-GCM", comp=None, peer=7, pushes=None, tls12=False, options=None, keep_quiet=(), piece=1100, minimum=None):
        self.authority, self.wrap, self.auth, self.cipher, self.comp, self.peer = authority, wrap, auth, cipher, comp, peer
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(pem)
        if tls12:
            self.context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.pushes = [PUSH + (",peer-id %d" % peer if peer is not None else "") + ",cipher " + cipher] if pushes is None else pushes
        self.options = options if options is not None else "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto UDPv4,cipher %s,auth [null-digest],keysize 256,key-method 2,tls-server" % cipher
        self.quiet = set(keep_quiet)  # "reset", "tls", "key", "push": what it does not answer
        self.stamps, self.strays, self.lossy, self.logins = set(), 0, False, []
        self.piece = piece
        self.fresh()

    def fresh(self):
        self.sid, self.peer_sid = os.urandom(8), None
        self.keys, self.now = {}, None
        self.stamp, self.time = 0, int(time.time())
        self.heard, self.client = [], None

    def file(self, lines="", tcp=False, more=""):
        t = "client\ndev tun\nproto %s\nremote 192.0.2.1 1194\nremote-cert-tls server\nauth %s\n%s\n<ca>\n%s</ca>\n" % ("tcp" if tcp else "udp", self.auth, lines, self.authority)
        if self.wrap:
            t += "<%s>\n%s</%s>\n" % (self.wrap[0], v2_key(*self.wrap[1:3]) if len(self.wrap) == 4 else static_key(self.wrap[1]), self.wrap[0])
            if self.wrap[0] == "tls-auth" and self.wrap[2] is not None:
                t += "key-direction %d\n" % (1 - self.wrap[2])
        return t + more

    # --- control packets

    def pack(self, kind, key, payload=b"", number=None, acks=None, sid=None, peer=None, raw=None):
        """one control packet, with anything in it a test wants to be wrong"""
        k = self.keys.get(key) if isinstance(key, int) else key
        id = key if isinstance(key, int) else k.id
        if acks is None:
            acks, k.acks = k.acks[:8], k.acks[8:]
        rest = bytes([len(acks) & 255]) + b"".join(struct.pack(">I", a) for a in acks) + ((peer or self.peer_sid or bytes(8)) if acks else b"")
        if kind != ACK:
            rest += struct.pack(">I", (k.next_out if number is None else number) & 0xFFFFFFFF)
            if number is None:
                k.unanswered[k.next_out] = (kind, payload)
                k.next_out += 1
        return self.cover(bytes([kind << 3 | id]) + (sid or self.sid), rest + payload if raw is None else raw)

    def cover(self, head, rest, stamp=None, when=None):
        if not self.wrap:
            return head + rest
        self.stamp += 1
        s = struct.pack(">II", self.stamp if stamp is None else stamp, self.time if when is None else when)
        key = self.wrap[1]
        if self.wrap[0] == "tls-auth":
            at = {0: 64, 1: 192, None: 64}[self.wrap[2]]
            h = HASH[self.auth]
            return head + hmac.new(key[at:at + hashlib.new(h).digest_size], s + head + rest, h).digest() + s + rest
        # tls-crypt: a server sends with the first half
        tag = hmac.new(key[64:96], head + s + rest, "sha256").digest()
        return head + s + tag + ctr(key[:32], tag[:16], rest)

    def uncover(self, p):
        """head and plain rest of a packet from the client; raises when it is not right"""
        head, p = p[:9], p[9:]
        if head[0] >> 3 in (RESET_C3, CONTROL_WKC):
            w = self.wrap[2]
            assert p.endswith(w) and w[-2:] == struct.pack(">H", len(w)), "the wrapped key"
            p = p[:-len(w)]
        if not self.wrap:
            return head, p
        key = self.wrap[1]
        if self.wrap[0] == "tls-auth":
            at = {0: 192, 1: 64, None: 64}[self.wrap[2]]
            h = HASH[self.auth]
            n = hashlib.new(h).digest_size
            tag, s, rest = p[:n], p[n:n + 8], p[n + 8:]
            assert hmac.new(key[at:at + n], s + head + rest, h).digest() == tag, "tls-auth"
        else:
            s, tag, rest = p[:8], p[8:40], ctr(key[128:160], p[8:24], p[40:])
            assert hmac.new(key[192:224], head + s + rest, "sha256").digest() == tag, "tls-crypt"
        if s in self.stamps:
            assert self.lossy, "a stamp was used twice"
            return head, None
        self.stamps.add(s)
        return head, rest

    def take(self, p):
        """one packet from the client; what the server sends for it"""
        kind, id = p[0] >> 3, p[0] & 7
        if kind in (DATA1, DATA2):
            self.heard.append(self.open(p))
            return []
        head, rest = self.uncover(p)
        if rest is None:
            return []
        n = rest[0]
        assert n <= 4, "more than 4 acknowledgements: SoftEther drops that"
        acks = struct.unpack(">%dI" % n, rest[1:1 + 4 * n])
        at = 1 + 4 * n
        if n:
            assert rest[at:at + 8] == self.sid, "acknowledgements for another session"
            at += 8
        number = None
        if kind != ACK:
            number = struct.unpack(">I", rest[at:at + 4])[0]
            at += 4
        body = rest[at:]
        v2 = self.wrap is not None and self.wrap[0] == "tls-crypt-v2"
        assert v2 or kind != CONTROL_WKC
        if kind == (RESET_C3 if v2 else RESET_C):
            assert id == 0 and number == 0 and not body and n == 0
            if "reset" in self.quiet:
                return []
            # early negotiation: "send the wrapped key again"
            early = struct.pack(">HHH", 1, 2, 1) if v2 and self.wrap[3] else b""
            if self.peer_sid != head[1:9]:
                self.fresh()
                self.peer_sid = head[1:9]
                self.keys[0] = Key(self, 0)
                k = self.keys[0]
                k.acks, k.next_in = [0], 1
                return [self.pack(RESET_S, 0, early)]
            self.keys[0].acks.append(0)
            return [self.pack(RESET_S, 0, early, number=0)]
        if head[1:9] != self.peer_sid:
            self.strays += 1
            return []
        if kind == SOFT and id not in self.keys:
            assert number == 0 and not body
            self.keys[id] = Key(self, id)
            self.keys[id].acks, self.keys[id].next_in = [0], 1
            return [self.pack(SOFT, id)] + self.more(self.keys[id])
        k = self.keys.get(id)
        if k is None:
            return []
        for a in acks:
            k.unanswered.pop(a, None)
        if number is None:
            return []
        assert (kind == CONTROL_WKC) == (v2 and self.wrap[3] and id == 0 and number == 1), "the wrapped key belongs to packet 1 and to no other"
        k.acks.append(number)
        if number >= k.next_in:
            k.early[number] = body
        while k.next_in in k.early:
            self.feed(k, k.early.pop(k.next_in))
            k.next_in += 1
        return self.more(k)

    def feed(self, k, b):
        if b:
            k.i.write(b)

    def more(self, k):
        """lets TLS and the conversation go on"""
        if "tls" not in self.quiet:
            try:
                if not k.ready:
                    k.tls.do_handshake()
                    k.ready = True
                while True:
                    d = k.tls.read(65536)
                    if not d:
                        break
                    self.plain(k, d)
            except ssl.SSLWantReadError:
                pass
        return self.out(k)

    def out(self, k):
        """what TLS wants to send, and what is owed"""
        d, out = k.o.read(), []
        for i in range(0, len(d), self.piece):
            out.append(self.pack(CONTROL, k, d[i:i + self.piece]))
        if k.acks:
            out.append(self.pack(ACK, k))
        return out

    def plain(self, k, d):
        if k.keys is None:
            k.message += d
            m = k.message
            if len(m) < 119:
                return
            assert m[:5] == b"\0\0\0\0\2"
            at, texts = 117, []
            for _ in range(4):
                n = struct.unpack(">H", m[at:at + 2])[0]
                assert n == 0 or m[at + 1 + n] == 0
                texts.append(m[at + 2:at + 1 + n])
                at += 2 + n
            assert at == len(m), "the key message has something after its end"
            self.client = {"options": texts[0].decode(), "user": texts[1], "word": texts[2], "about": texts[3].decode()}
            self.logins.append((texts[1], texts[2]))
            self.derive(k, m[5:53], m[53:85], m[85:117])
            if "key" not in self.quiet:
                o = self.options if isinstance(self.options, bytes) else self.options.encode() + b"\0"
                k.tls.write(b"\0\0\0\0\2" + k.r + struct.pack(">H", len(o)) + o + b"\0\0\0\0")
            return
        k.text += d
        while b"\0" in k.text:
            t, k.text = k.text.split(b"\0", 1)
            self.words(k, t.decode())

    def words(self, k, t):
        self.heard.append(t)
        if t == "PUSH_REQUEST" and "push" not in self.quiet:
            for p in self.pushes(self.client) if callable(self.pushes) else self.pushes:
                k.tls.write(p if isinstance(p, bytes) else p.encode() + b"\0")

    def say(self, text, key=None):
        k = self.keys[self.newest() if key is None else key]
        k.tls.write(text if isinstance(text, bytes) else text.encode() + b"\0")
        return self.out(k)

    def newest(self):
        return list(self.keys)[-1]

    def soft_reset(self, id=None):
        id = id if id is not None else self.newest() % 7 + 1
        self.keys.pop(id, None)
        self.keys[id] = Key(self, id)
        return self.pack(SOFT, id)

    def again(self):
        """everything without an answer, once more"""
        return [self.pack(kind, k, body, number=n) for k in self.keys.values() for n, (kind, body) in sorted(k.unanswered.items())[:8]]

    # --- data

    def derive(self, k, secret, r1, r2):
        master = prf(secret, b"OpenVPN master secret", r1 + k.r[:32], 48)
        k.keys = prf(master, b"OpenVPN key expansion", r2 + k.r[32:] + self.peer_sid + self.sid, 256)

    def size(self):
        return 32 if "CHACHA" in self.cipher else int(self.cipher.split("-")[1]) // 8

    def frame(self, data):
        if self.comp == "lzo":
            return b"\xfa" + data
        if self.comp == "stub":
            return b"\xfb" + data[1:] + data[:1]
        if self.comp == "stub-v2" and data[:1] == b"\x50":
            return b"\x50\0" + data
        return data

    def unframe(self, d):
        if self.comp == "lzo":
            assert d[:1] == b"\xfa", d[:1]
            return d[1:]
        if self.comp == "stub":
            assert d[:1] == b"\xfb", d[:1]
            return d[-1:] + d[1:-1]
        if self.comp == "stub-v2" and d[:1] == b"\x50":
            assert d[1:2] == b"\0"
            return d[2:]
        return d

    def seal(self, data, key=None, number=None, framed=False, peer=None):
        k = self.keys[self.newest() if key is None else key]
        if number is None:
            k.sent += 1
            number = k.sent
        data = data if framed else self.frame(data)
        head = bytes([DATA1 << 3 | k.id]) if self.peer is None else struct.pack(">I", (DATA2 << 3 | k.id) << 24 | (self.peer if peer is None else peer))
        n = struct.pack(">I", number)
        key, mac = k.keys[128:192], k.keys[192:256]
        if "CBC" in self.cipher:
            iv = os.urandom(16)
            text = n + data
            text += bytes([16 - len(text) % 16]) * (16 - len(text) % 16)
            c = Cipher(algorithms.AES(key[:self.size()]), modes.CBC(iv)).encryptor()
            body = iv + c.update(text) + c.finalize()
            h = HASH[self.auth]
            return head + hmac.new(mac[:hashlib.new(h).digest_size], body, h).digest() + body
        box = (ChaCha20Poly1305 if "CHACHA" in self.cipher else AESGCM)(key[:self.size()])
        t = box.encrypt(n + mac[:8], data, (head if len(head) == 4 else b"") + n)
        return head + n + t[-16:] + t[:-16]

    def open(self, p, raw=False):
        """what is in a data packet of the client; raises when it is not genuine"""
        k = self.keys[p[0] & 7]
        assert (p[0] >> 3 == DATA2) == (self.peer is not None), "the wrong kind of data packet"
        h = 4 if p[0] >> 3 == DATA2 else 1
        if h == 4:
            assert int.from_bytes(p[1:4], "big") == self.peer, "peer id"
        key, mac = k.keys[:64], k.keys[64:128]
        if "CBC" in self.cipher:
            a = HASH[self.auth]
            n = hashlib.new(a).digest_size
            tag, body = p[h:h + n], p[h + n:]
            assert hmac.new(mac[:n], body, a).digest() == tag, "digest"
            c = Cipher(algorithms.AES(key[:self.size()]), modes.CBC(body[:16])).decryptor()
            t = c.update(body[16:]) + c.finalize()
            assert 1 <= t[-1] <= 16 and t.endswith(bytes([t[-1]]) * t[-1]), "padding"
            number, d = int.from_bytes(t[:4], "big"), t[4:-t[-1]]
        else:
            box = (ChaCha20Poly1305 if "CHACHA" in self.cipher else AESGCM)(key[:self.size()])
            d = box.decrypt(p[h:h + 4] + mac[:8], p[h + 20:] + p[h + 4:h + 20], (p[:4] if h == 4 else b"") + p[h:h + 4])
            number = int.from_bytes(p[h:h + 4], "big")
        assert number > 0 and number not in k.seen, "a number was used twice"
        k.seen.add(number)
        return d if raw else self.unframe(d)


class Pair:
    """the core and a fake server, with a clock that goes only when it is told to"""

    def __init__(self, server, lines="", user="", word="", tcp=False, exe=None, conf=None):
        self.s, self.tcp = server, tcp
        self.c = Core(exe)
        self.c.now = 1000
        made = self.c.conf(conf or server.file(lines, tcp), user, word)
        if not made.startswith("ok"):
            self.c.close()
            raise RuntimeError(made)
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        code = self.c.close()
        if code:
            raise RuntimeError("the test program ended with %s" % code)

    @property
    def st(self):
        return self.c.status

    def go(self, packets):
        """carries packets to the server and back until both are quiet"""
        q, n = collections.deque(packets), 0
        while q:
            p = q.popleft()
            self.sent.append(p)
            for r in self.s.take(p):
                q.extend(self.c.network(r))
            n += 1
            assert n < 2000, "they never stop"

    def give(self, packets):
        """packets of the server for the core, and what follows"""
        for p in [packets] if isinstance(packets, bytes) else packets:
            self.go(self.c.network(p))

    def start(self):
        self.go(self.c.start(self.tcp))
        return self

    def up(self):
        self.start()
        assert self.st.state == 2, "state %d: %s" % (self.st.state, self.st.says)
        return self

    def wait(self, ms, step=100):
        end = self.c.now + ms
        while self.c.now < end:
            self.c.now = min(end, self.c.now + step)
            self.go(self.c.tick())

    def rough(self, seed, lose=0.25, limit=120000):
        """starts over a line that loses, doubles and mixes up packets"""
        r, air, count = random.Random(seed), [], 0
        self.s.lossy = True

        def put(packets, there):
            nonlocal count
            for p in packets:
                for _ in range(r.choice((1, 1, 1, 1, 2))):
                    if r.random() >= lose:
                        count += 1
                        air.append((self.c.now + r.choice((10, 20, 30, 60, 150, 400)), count, there, p))

        put(self.c.start(self.tcp), True)
        while self.st.state == 1 and self.c.now < limit:
            self.c.now += 10
            due = sorted(x for x in air if x[0] <= self.c.now)
            air = [x for x in air if x[0] > self.c.now]
            for _, _, there, p in due:
                if there:
                    put(self.s.take(p), False)
                else:
                    put(self.c.network(p), True)
            if self.c.now % 100 == 0:
                put(self.c.tick(), True)
            if self.c.now % 700 == 0:
                put(self.s.again(), False)
        return self.st.state

    def data(self, d):
        """an inner packet to the server; what came out there"""
        self.s.heard.clear()
        self.go(self.c.send(d))
        return [x for x in self.s.heard if isinstance(x, bytes)]

    def back(self, d, **how):
        """an inner packet from the server; what came out here"""
        self.c.inner.clear()
        self.give(self.s.seal(d, **how))
        return list(self.c.inner)

    def both(self, size=100):
        """data goes both ways"""
        a, b = inner(size), inner(size, back=True)
        return self.data(a) == [a] and self.back(b) == [b]


def inner(size=100, back=False, fill=None):
    d = os.urandom(size - 28) if fill is None else fill * (size - 28)
    return udp4("10.8.0.1", IP, 7, 5000, d) if back else udp4(IP, "10.8.0.1", 5000, 7, d)
