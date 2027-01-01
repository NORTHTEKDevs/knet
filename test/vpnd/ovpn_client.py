# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""An OpenVPN client for tests of vpnd, grown from test/ovpn/ref_client.py: it shares no line with
the server or with knet. It takes the .ovpn text and does what it says: UDP and TCP, tls-auth,
tls-crypt, tls-crypt-v2, TLS 1.2 and 1.3, both ways to make the data keys, all data ciphers,
packets with and without the number of the client, stub compression, new keys from either side.
There is no adapter: IP packets are made and read by hand (ping, UDP, names).
"""
import base64
import hashlib
import hmac
import os
import queue
import re
import select
import socket
import ssl
import struct
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

SOFT_RESET, CONTROL, ACK, DATA_V1, RESET_CLIENT, RESET_SERVER, DATA_V2, RESET_CLIENT_V3, CONTROL_WKC = 3, 4, 5, 6, 7, 8, 9, 10, 11
PING = bytes.fromhex("2a187bf3641eb4cb07ed2d0a981fc748")
OCC_EXIT = bytes.fromhex("287f346bd4ef7a812d56b8d3afc5459c") + b"\x06"
u32 = struct.Struct(">I")


def p_hash(digest, secret, seed, count):
    out, a = b"", seed
    while len(out) < count:
        a = hmac.digest(secret, a, digest)
        out += hmac.digest(secret, a + seed, digest)
    return out[:count]


def prf(secret, seed, count):
    half = (len(secret) + 1) // 2
    return bytes(a ^ b for a, b in zip(p_hash("md5", secret[:half], seed, count), p_hash("sha1", secret[-half:], seed, count)))


def export(secrets, hello, suite, label, count):
    """The exporter of TLS (RFC 5705, RFC 8446 section 7.5), which Python has no function for: it
    works on what `keylog_filename` gives away."""
    digest = "sha384" if "384" in suite else "sha256"
    if "EXPORTER_SECRET" in secrets:

        def expand(secret, label, context, count):
            info = struct.pack(">HB", count, 6 + len(label)) + b"tls13 " + label + bytes([len(context)]) + context
            out = last = b""
            while len(out) < count:
                last = hmac.digest(secret, last + info + bytes([len(out) // len(empty) + 1]), digest)
                out += last
            return out[:count]

        empty = hashlib.new(digest).digest()
        own = expand(secrets["EXPORTER_SECRET"][1], label, empty, len(empty))
        return expand(own, b"exporter", empty, count)
    client, master = secrets["CLIENT_RANDOM"]
    return p_hash(digest, master, label + client + hello, count)


class Profile:
    """What an .ovpn file says; of several servers the first."""

    def __init__(self, text):
        self.blocks = dict(re.findall(r"<(\S+)>\s*(.*?)\s*</\1>", text.replace("\r\n", "\n"), re.S))
        self.options = {}
        for line in re.sub(r"<(\S+)>.*?</\1>", "", text, flags=re.S).splitlines():
            words = line.split()
            if words and words[0][0] not in "#;" and not (words[0] == "remote" and "remote" in self.options):
                self.options[words[0]] = words[1:]

    def get(self, name, default=None):
        words = self.options.get(name)
        return words[0] if words else default


class Wrap:
    """What protects control packets, from the client's side."""

    def __init__(self, kind, key, digest="sha1"):
        self.kind, self.key, self.digest = kind, key, digest
        self.number, self.time = 0, int(time.time())
        self.seen = set()

    def seal(self, head, rest):
        if self.kind == "plain":
            return head + rest
        self.number += 1
        number = struct.pack(">II", self.number, self.time)
        # key-direction 1: the second half is for sending.
        if self.kind == "tls-auth":
            size = hashlib.new(self.digest).digest_size
            return head + hmac.digest(self.key[192 : 192 + size], number + head + rest, self.digest) + number + rest
        tag = hmac.digest(self.key[192:224], head + number + rest, "sha256")
        return head + number + tag + self._ctr(self.key[128:160], tag, rest)

    def open(self, packet):
        """The rest of the packet, or None if it is not genuine or has come before."""
        head, rest = packet[:9], packet[9:]
        if self.kind == "plain":
            return rest
        if self.kind == "tls-auth":
            size = hashlib.new(self.digest).digest_size
            tag, number, rest = rest[:size], rest[size : size + 8], rest[size + 8 :]
            good = hmac.digest(self.key[64 : 64 + size], number + head + rest, self.digest) == tag
        else:
            number, tag = rest[:8], rest[8:40]
            rest = self._ctr(self.key[:32], tag, rest[40:])
            good = hmac.digest(self.key[64:96], head + number + rest, "sha256") == tag
        if not good or number in self.seen:
            return None
        self.seen.add(number)
        return rest

    @staticmethod
    def _ctr(key, tag, data):
        return Cipher(algorithms.AES(key), modes.CTR(tag[:16])).encryptor().update(data)


class DataKey:
    def __init__(self, cipher, digest, material):
        self.cipher, self.digest = cipher, digest
        size = {"128": 16, "192": 24}.get(cipher.split("-")[1], 32)
        self.halves = [(half[:size], half[64:128]) for half in (material[:128], material[128:])]
        self.number = 0

    def _aead(self, key):
        return (ChaCha20Poly1305 if self.cipher.startswith("CHACHA") else AESGCM)(key)

    def seal(self, head, data):
        self.number += 1
        number = u32.pack(self.number)
        key, more = self.halves[0]
        if self.cipher.endswith("CBC"):
            iv, plain = os.urandom(16), number + data
            fill = 16 - len(plain) % 16
            work = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            body = iv + work.update(plain + bytes([fill]) * fill) + work.finalize()
            return head + hmac.digest(more[: hashlib.new(self.digest).digest_size], body, self.digest) + body
        sealed = self._aead(key).encrypt(number + more[:8], data, (head if len(head) == 4 else b"") + number)
        return head + number + sealed[-16:] + sealed[:-16]

    def open(self, packet, head):
        """The number and the content; an error if the packet is not genuine."""
        key, more = self.halves[1]
        head, body = packet[:head], packet[head:]
        if self.cipher.endswith("CBC"):
            size = hashlib.new(self.digest).digest_size
            if hmac.digest(more[:size], body[size:], self.digest) != body[:size]:
                raise ValueError("wrong HMAC")
            work = Cipher(algorithms.AES(key), modes.CBC(body[size : size + 16])).decryptor()
            plain = work.update(body[size + 16 :]) + work.finalize()
            return u32.unpack(plain[:4])[0], plain[4 : -plain[-1]]
        number, tag, sealed = body[:4], body[4:20], body[20:]
        plain = self._aead(key).decrypt(number + more[:8], sealed + tag, (head if len(head) == 4 else b"") + number)
        return u32.unpack(number)[0], plain


class Key:
    """The control channel of one key: its own TLS and its own numbers."""

    def __init__(self, client, number, start):
        self.id = number
        self.next, self.expect = start, start
        self.sent, self.early, self.acks, self.recent = {}, {}, [], []
        self.into, self.out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = client.context.wrap_bio(self.into, self.out, server_side=False)
        self.secret = (os.urandom(48), os.urandom(32), os.urandom(32))
        self.state, self.hello, self.input = "tls", b"", b""


class Refused(Exception):
    """AUTH_FAILED, HALT or an end of the connection."""


class Ovpn:
    """A client. Changes to what it says of itself:

    tls      "1.2" or "1.3" only
    proto    the bits of IV_PROTO: v2 2, push at once 4, exporter 8, exit message 128,
             dynamic tls-crypt 512
    ciphers  IV_CIPHERS, or None for a client that does not negotiate
    early    tls-crypt-v2 without state on the server (2.6), or as 2.5 does it
    cert     False: no certificate is shown
    """

    MODERN = 2 | 4 | 8 | 128 | 512

    def __init__(self, text, user=None, tls=None, proto=2, ciphers="", early=True, cert=True, exit_notice=True):
        self.profile = profile = Profile(text)
        self.host, port, *over = profile.options["remote"]
        self.port, self.stream = int(port), (over or [profile.get("proto", "udp")])[0].startswith("tcp")
        self.digest = profile.get("auth", "SHA1").lower()
        self.cipher = profile.get("cipher") or profile.get("data-ciphers").split(":")[0]
        self.ciphers = profile.get("data-ciphers", self.cipher) if ciphers == "" else ciphers
        self.user, self.proto, self.early, self.exit_notice = user, proto, early, exit_notice
        self.comp = "lzo" if "comp-lzo" in profile.options else profile.get("compress", "stub") if "compress" in profile.options else "none"
        self.folder = tempfile.TemporaryDirectory(prefix="ovpn-client-", ignore_cleanup_errors=True)
        self.keylog = os.path.join(self.folder.name, "keys")
        self.context = self._context(tls, cert)
        self.sid, self.peer_sid = os.urandom(8), None
        self._wraps()
        self.data_keys, self.sends_with, self.seen = {}, None, {}
        self.peer = None
        self.up, self.ended = threading.Event(), None
        self.messages, self.options, self.pushed = [], {}, []
        self.packets = queue.Queue()
        self.pings, self.bad, self.got = 0, [], 0
        self.renewed = 0
        self.lock = threading.RLock()
        self.buffer = b""
        self.stopped = False
        # While this is set the client does not say what has arrived.
        self.mute = False
        self.sock = None

    def _context(self, tls, cert):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        # The client certificate of VPN Gate is signed with SHA-1.
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.load_verify_locations(cadata=self.profile.blocks["ca"])
        if tls:
            context.minimum_version = context.maximum_version = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}[tls]
        if cert and "cert" in self.profile.blocks:
            file = os.path.join(self.folder.name, "client.pem")
            with open(file, "w", encoding="ascii") as out:
                out.write(self.profile.blocks["cert"] + "\n" + self.profile.blocks["key"] + "\n")
            context.load_cert_chain(file)
            os.remove(file)
        context.keylog_filename = self.keylog
        return context

    def _wraps(self):
        blocks = self.profile.blocks
        self.later, self.wrapped = None, b""
        if "tls-auth" in blocks or "tls-crypt" in blocks:
            kind = "tls-auth" if "tls-auth" in blocks else "tls-crypt"
            self.static = bytes.fromhex("".join(line for line in blocks[kind].splitlines() if not line.startswith(("-", "#"))))
            self.wrap = Wrap(kind, self.static, self.digest)
        elif "tls-crypt-v2" in blocks:
            body = base64.b64decode("".join(line for line in blocks["tls-crypt-v2"].splitlines() if not line.startswith("-")))
            self.static, self.wrapped = body[:256], body[256:]
            self.wrap = Wrap("tls-crypt", self.static)
            if self.early:
                self.wrap.number = 0x0F000000 - 1
        else:
            self.static, self.wrap = None, Wrap("plain", None)

    # Packets outside.

    def _raw(self, packet):
        try:
            self.sock.sendall(struct.pack(">H", len(packet)) + packet if self.stream else packet)
        except OSError:
            pass

    def _next(self, wait):
        """One packet, or None when none has come in time."""
        ends = time.monotonic() + wait
        while True:
            if self.stream and len(self.buffer) >= 2:
                size = struct.unpack(">H", self.buffer[:2])[0]
                if len(self.buffer) >= 2 + size:
                    packet, self.buffer = self.buffer[2 : 2 + size], self.buffer[2 + size :]
                    return packet
            left = ends - time.monotonic()
            if left <= 0 or not select.select([self.sock], [], [], left)[0]:
                return None
            try:
                data = self.sock.recv(65536)
            except ConnectionResetError:
                # Over UDP: nobody is there now.
                if not self.stream:
                    continue
                data = b""
            if not self.stream:
                return data
            if not data:
                raise ConnectionError("the connection is closed")
            self.buffer += data

    def _control(self, key, op, payload=b"", number=None, more=b""):
        # As in 2.6 what was acknowledged of late is so again: the server keeps nothing of its
        # first answer, and would never know a client whose word that it came was lost.
        most = 4 if number is not None else 8
        owed, key.acks = key.acks[:most], key.acks[most:]
        key.recent = owed + [ack for ack in key.recent if ack not in owed][: 8 - len(owed)]
        acks = key.recent[:most]
        rest = bytes([len(acks)]) + b"".join(map(u32.pack, acks)) + (self.peer_sid if acks else b"")
        if number is not None:
            rest += u32.pack(number)
        wrap = self.later if key.id and self.later else self.wrap
        self._raw(wrap.seal(bytes([op << 3 | key.id]) + self.sid, rest + payload) + more)

    def _reliably(self, key, op, payload=b"", more=b""):
        key.sent[key.next] = [time.monotonic() + 1, op, payload, more]
        self._control(key, op, payload, key.next, more)
        key.next += 1

    # The control channel.

    def _flush(self, key):
        data = key.out.read()
        for at in range(0, len(data), 1100):
            op, more = CONTROL, b""
            # The second packet of an early client brings its wrapped key along.
            if self.wrapped and self.early and key.id == 0 and key.next == 1:
                op, more = CONTROL_WKC, self.wrapped
                self._reliably(key, op, data[at : at + 700], more)
                at += 700
                if data[at : at + 400]:
                    self._reliably(key, CONTROL, data[at : at + 400])
                continue
            self._reliably(key, op, data[at : at + 1100], more)
        if self.mute:
            key.acks.clear()
        while key.acks:
            self._control(key, ACK)

    def _secrets(self):
        with open(self.keylog, encoding="ascii") as log:
            lines = [line.split() for line in log if line.strip() and line[0] != "#"]
        return {name: (bytes.fromhex(who), bytes.fromhex(secret)) for name, who, secret in lines}

    def _work(self, key):
        """Lets TLS do what it can, and goes on when it is done."""
        if key.state == "tls":
            try:
                key.tls.do_handshake()
            except ssl.SSLWantReadError:
                return self._flush(key)
            except ssl.SSLError:
                # The alert is for the server.
                self._flush(key)
                raise
            self.tls, self.suite = key.tls.version(), key.tls.cipher()[0]
            self._look(key.tls.getpeercert(True))
            self._first_words(key)
            key.state = "keys"
        try:
            while data := key.tls.read(65536):
                key.input += data
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:
            self._flush(key)
            raise
        if key.state == "keys" and len(key.input) >= 71:
            size = struct.unpack(">H", key.input[69:71])[0]
            if len(key.input) >= 71 + size:
                self.server_options = key.input[71 : 71 + size].rstrip(b"\0").decode()
                self._keys(key, key.input[5:37], key.input[37:69])
                key.input = key.input[71 + size :].lstrip(b"\0")
                key.state = "done"
                if key.id == 0 and not self.proto & 4:
                    key.tls.write(b"PUSH_REQUEST\0")
        if key.state == "done":
            while b"\0" in key.input:
                message, key.input = key.input.split(b"\0", 1)
                self._message(message.decode(errors="replace"))
        self._flush(key)

    def _look(self, der):
        """remote-cert-tls and verify-x509-name."""
        cert = x509.load_der_x509_certificate(der)
        self.server_name = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if x509.ExtendedKeyUsageOID.SERVER_AUTH not in usage:
            raise ssl.SSLError("not a server's certificate")
        if self.server_name != self.profile.get("verify-x509-name", self.server_name):
            raise ssl.SSLError(f"the certificate is for {self.server_name}")

    def _first_words(self, key):
        def text(value):
            return struct.pack(">H", len(value) + 1) + value.encode() + b"\0"

        digest = self.digest.upper()
        options = f"V4,dev-type tun,link-mtu 1551,tun-mtu 1500,proto {'TCPv4_CLIENT' if self.stream else 'UDPv4'},cipher {self.cipher},auth {digest},keysize 128,key-method 2,tls-client"
        info = f"IV_VER=2.6.12\nIV_PLAT=test\nIV_TCPNL=1\nIV_MTU=1600\nIV_PROTO={self.proto}\n"
        if self.ciphers is not None:
            info += f"IV_NCP=2\nIV_CIPHERS={self.ciphers}\n"
        user = text(self.user[0]) + text(self.user[1]) if self.user else b"\0\0\0\0"
        key.tls.write(b"\0\0\0\0\2" + b"".join(key.secret) + text(options) + user + text(info))

    def _keys(self, key, random1, random2):
        """The parts that both derivations need; which one it is the server says later."""
        secrets, suite, hello = self._secrets(), self.suite, key.hello

        def make(ekm):
            if ekm:
                return export(secrets, hello, suite, b"EXPORTER-OpenVPN-datakeys", 256)
            pre_master, own1, own2 = key.secret
            master = prf(pre_master, b"OpenVPN master secret" + own1 + random1, 48)
            return prf(master, b"OpenVPN key expansion" + own2 + random2 + self.sid + self.peer_sid, 256)

        key.make = make
        if key.id == 0:
            self.dynamic = lambda: export(secrets, hello, suite, b"EXPORTER-OpenVPN-dynamic-tls-crypt", 256)
        else:
            self._install(key)

    def _install(self, key):
        self.data_keys[key.id] = DataKey(self.cipher, self.digest, key.make(self.ekm))
        self.seen[key.id] = set()
        for old in [number for number in self.data_keys if number not in (key.id, self.sends_with)]:
            del self.data_keys[old]
        self.sends_with = key.id
        if key.id:
            self.renewed += 1

    def _message(self, text):
        self.messages.append(text)
        word = text.split(",")[0]
        if word == "PUSH_REPLY":
            more = text.endswith("push-continuation 2")
            self.pushed += [option for option in text.split(",")[1:] if not option.startswith("push-continuation")]
            if more:
                return
            for option in self.pushed:
                name, _, value = option.partition(" ")
                self.options.setdefault(name, []).append(value)
            get = lambda name: self.options.get(name, [None])[-1]
            self.cipher = get("cipher") or self.cipher
            self.peer = int(get("peer-id")) if get("peer-id") else None
            flags = (get("protocol-flags") or "").split()
            self.ekm = get("key-derivation") == "tls-ekm" or "tls-ekm" in flags
            self.says_exit = "cc-exit" in flags
            if "dyn-tls-crypt" in flags:
                fresh = self.dynamic()
                self.later = Wrap("tls-crypt", bytes(a ^ b for a, b in zip(fresh, self.static)) if self.static else fresh)
            if "auth-token" in self.options:
                self.user = (self.user[0], get("auth-token"))
            self.ip = get("ifconfig").split()[0]
            self._install(self.key)
            self.up.set()
        elif word in ("AUTH_FAILED", "HALT", "RESTART"):
            raise Refused(text)

    def _take(self, packet):
        op, number = packet[0] >> 3, packet[0] & 7
        if op in (DATA_V1, DATA_V2):
            return self._data(packet, op, number)
        if number and self.later:
            rest = self.later.open(packet)
        else:
            rest = self.wrap.open(packet)
        if rest is None:
            return self.bad.append("control")
        if op == RESET_SERVER:
            if self.peer_sid not in (None, packet[1:9]):
                return self.bad.append("another server")
            self.peer_sid = packet[1:9]
        elif self.peer_sid != packet[1:9]:
            return self.bad.append("session id")
        count, rest = rest[0], rest[1:]
        acks = [u32.unpack(rest[at : at + 4])[0] for at in range(0, 4 * count, 4)]
        rest = rest[4 * count :]
        if count:
            if rest[:8] != self.sid:
                return self.bad.append("acknowledged to others")
            rest = rest[8:]
        if op == SOFT_RESET and number != self.key.id:
            if self.key.state != "done" or number != self.key.id % 7 + 1:
                return self.bad.append("new key out of turn")
            self.key = Key(self, number, 0)
            self._reliably(self.key, SOFT_RESET)
        key = self.key
        if number != key.id:
            return None
        for ack in acks:
            key.sent.pop(ack, None)
        if op != ACK:
            own, payload = u32.unpack(rest[:4])[0], rest[4:]
            if op == RESET_SERVER:
                # Not for TLS: what the server asks of the next packet.
                self.flags, payload = payload, b""
            key.acks.append(own)
            if own >= key.expect:
                key.early[own] = payload
            while key.expect in key.early:
                payload = key.early.pop(key.expect)
                key.expect += 1
                if payload:
                    # The random of a TLS 1.2 server, which the exporter needs.
                    if not key.hello and payload[:1] == b"\x16":
                        key.hello = payload[11:43]
                    key.into.write(payload)
        self._work(key)

    # The data channel.

    def _data(self, packet, op, number):
        key = self.data_keys.get(number)
        if key is None:
            return self.bad.append(f"no key {number}")
        try:
            own, plain = key.open(packet, 4 if op == DATA_V2 else 1)
        except Exception as error:
            return self.bad.append(f"data: {error!r}")
        if own in self.seen[number]:
            return self.bad.append("data twice")
        self.seen[number].add(own)
        self.version, self.received_with = {DATA_V1: 1, DATA_V2: 2}[op], number
        if self.comp == "lzo":
            if plain[0] != 0xFA:
                return self.bad.append("no lzo byte")
            plain = plain[1:]
        elif self.comp == "stub":
            if plain[0] != 0xFB:
                return self.bad.append("no stub byte")
            plain = plain[-1:] + plain[1:-1]
        elif self.comp == "stub-v2" and plain[:1] == b"\x50":
            plain = plain[2:]
        self.got += 1
        if plain == PING:
            self.pings += 1
        else:
            self.packets.put(plain)

    def seal(self, plain):
        """The outer packet for an inner one."""
        plain = {"lzo": lambda: b"\xfa" + plain, "stub": lambda: b"\xfb" + plain[1:] + plain[:1], "stub-v2": lambda: b"\x50\0" + plain if plain[:1] == b"\x50" else plain}.get(self.comp, lambda: plain)()
        head = u32.pack((DATA_V2 << 3 | self.sends_with) << 24 | self.peer) if self.peer is not None else bytes([DATA_V1 << 3 | self.sends_with])
        return self.data_keys[self.sends_with].seal(head, plain)

    def send(self, plain):
        with self.lock:
            self._raw(self.seal(plain))

    # Its life.

    def open(self, source=None):
        """A fresh socket; a second one is what the server sees when a client has moved."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if self.stream else socket.SOCK_DGRAM)
        if source:
            sock.bind(source)
        sock.settimeout(5)
        sock.connect((self.host, self.port))
        if self.stream:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)
        old, self.sock = self.sock, sock
        if old:
            old.close()

    def start(self, wait=10):
        """Connects and waits until the tunnel is up; raises what has gone wrong."""
        self.begin()
        self.wait_up(wait)
        return self

    def begin(self):
        self.open()
        self.began = time.monotonic()
        with self.lock:
            self.key = Key(self, 0, 0)
            if self.wrapped:
                self._reliably(self.key, RESET_CLIENT_V3, more=self.wrapped)
            else:
                self._reliably(self.key, RESET_CLIENT)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def wait_up(self, wait=10):
        ends = time.monotonic() + wait
        while not self.up.wait(0.02):
            if self.ended:
                raise self.ended
            if time.monotonic() > ends:
                raise TimeoutError("no answer at all" if self.peer_sid is None else f"stuck in {self.key.state}")
        self.took = time.monotonic() - self.began

    def _run(self):
        try:
            while not self.stopped:
                packet = self._next(0.05)
                with self.lock:
                    if self.stopped:
                        return
                    if packet:
                        self._take(packet)
                    now = time.monotonic()
                    for number, sent in list(self.key.sent.items()):
                        if now > sent[0]:
                            sent[0] = now + 1
                            self._control(self.key, sent[1], sent[2], number, sent[3])
        except (Refused, ssl.SSLError, ConnectionError, OSError) as error:
            self.ended = error
            self.ended_at = time.monotonic()

    def wait_ended(self, wait=5):
        """What has ended the session, or None."""
        self.thread.join(wait)
        return self.ended

    def renegotiate(self, wait=5):
        """Asks for new keys and waits until they are in use."""
        with self.lock:
            before = self.renewed
            self.key = Key(self, self.key.id % 7 + 1, 0)
            self._reliably(self.key, SOFT_RESET)
        return self.wait_renewed(before + 1, wait)

    def wait_renewed(self, count, wait=5):
        ends = time.monotonic() + wait
        while self.renewed < count and time.monotonic() < ends and not self.ended:
            time.sleep(0.01)
        return self.renewed >= count

    def close(self):
        """Says goodbye, as the server can take it, and ends."""
        if self.sock is None:
            return
        with self.lock:
            if self.exit_notice and self.up.is_set() and not self.ended:
                if self.says_exit:
                    self.key.tls.write(b"EXIT\0")
                    self._flush(self.key)
                elif not self.stream:
                    self.send(OCC_EXIT)
            self.stopped = True
        self.thread.join(2)
        self.sock.close()
        self.context = self.key = None
        self.folder.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    # IP by hand.

    def wait_packet(self, test, wait=3):
        """The first inner packet that passes, others are thrown away."""
        ends = time.monotonic() + wait
        while (left := ends - time.monotonic()) > 0:
            try:
                packet = self.packets.get(timeout=left)
            except queue.Empty:
                return None
            if test(packet):
                return packet
        return None

    def ping(self, ip, wait=2):
        number = os.urandom(4)
        body = b"\x08\0\0\0" + number + b"are you there"
        self.send(ip4(self.ip, ip, 1, body[:2] + struct.pack(">H", checksum(body)) + body[4:]))
        began = time.monotonic()
        packet = self.wait_packet(lambda p: p[9] == 1 and p[20] == 0 and p[24:28] == number, wait)
        return None if packet is None else (time.monotonic() - began) * 1000

    def udp(self, ip, port, data, source=None, wait=3):
        """Sends a datagram and gives back the answer, or an ICMP error as (kind, code)."""
        source = source or 20000 + int.from_bytes(os.urandom(2), "big") % 20000
        self.send(ip4(self.ip, ip, 17, struct.pack(">HHHH", source, port, 8 + len(data), 0) + data))
        return self.udp_answer(ip, port, source, wait)

    def udp_answer(self, ip, port, source, wait=3):
        ports = struct.pack(">HH", port, source)

        def mine(p):
            return p[9] == 17 and p[20:24] == ports and p[12:16] == socket.inet_aton(ip) or p[9] == 1 and p[20] == 3 and p[48:52] == ports[2:] + ports[:2]

        packet = self.wait_packet(mine, wait)
        if packet is None:
            return None
        return packet[28 : struct.unpack(">H", packet[2:4])[0]] if packet[9] == 17 else (packet[20], packet[21])

    def name(self, name, server=None, wait=3):
        from client import read_answer

        server = server or self.options["dhcp-option"][0].split()[1]
        query = os.urandom(2) + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0\0\1\0\1"
        answer = self.udp(server, 53, query, wait=wait)
        return read_answer(answer) if isinstance(answer, bytes) else answer


def checksum(data):
    data += b"\0" * (len(data) & 1)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ~total & 65535


def ip4(source, to, proto, body):
    head = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), int.from_bytes(os.urandom(2), "big"), 0x4000, 64, proto, 0, socket.inet_aton(source), socket.inet_aton(to))
    return head[:10] + struct.pack(">H", checksum(head)) + head[12:] + body
