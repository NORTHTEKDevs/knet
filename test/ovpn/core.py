# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The OpenVPN core of knet behind a loopback socket, and a client that carries
its packets to a real server. Used by the tests in this folder."""
import os, select, socket, struct, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__))
sys.path.append(os.path.join(here, ".."))
import beside
hidden = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CIPHERS = ["", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC"]


def ms():
    return int(time.monotonic() * 1000) + 1


class Status:
    def __init__(self, b):
        self.state, self.heard, self.mtu, self.key, self.cipher, n = struct.unpack("<6q", b[:48])
        self.v4, self.v6 = b[48:64], b[64:80]
        self.dns = [b[80 + i * 16:96 + i * 16] for i in range(min(n, 8))]
        self.says = b[208:].decode()

    def ip(self):
        return socket.inet_ntoa(self.v4[12:]) if self.v4[10:12] == b"\xff\xff" else ""


class Core:
    """One state, in a process of its own while it is open. Every call gives what
    the core wants sent, as a list; packets for the inner side collect in .inner"""

    spare = {}  # processes to use again

    def __new__(cls, exe=None):
        try:
            return cls.spare.get(exe, []).pop()
        except IndexError:
            return super().__new__(cls)

    def __init__(self, exe=None):
        self.inner, self.status, self.now, self.sec, self.said = [], None, None, None, None
        if hasattr(self, "p"):
            return
        self.exe = exe
        port = beside.free_port(kind=socket.SOCK_DGRAM)
        self.p = subprocess.Popen([exe or os.path.join(here, "ovpntest.exe"), "serve", str(port)], stdout=subprocess.PIPE, creationflags=hidden)
        if self.p.stdout.readline().strip() != b"ready":
            raise RuntimeError("the test program did not start")
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.s.connect(("127.0.0.1", port))
        self.s.settimeout(120)

    def call(self, cmd, data=b""):
        now = ms() if self.now is None else self.now
        sec = int(time.time()) if self.sec is None else self.sec
        self.s.send(cmd + struct.pack(">qq", now, sec) + data)
        out = []
        while True:
            m = self.s.recv(65536)  # a dead process: ConnectionResetError
            tag, body = m[:1], m[1:]
            if tag == b"n":
                out.append(body)
            elif tag == b"p":
                self.inner.append(body)
            elif tag == b"f":
                self.found = body
            elif tag == b"c":
                self.made = body.decode()
            elif tag in b"yz":
                self.said = tag == b"y"
            elif tag == b"!":
                raise RuntimeError("the core never stops sending")
            elif tag == b"e":
                self.status = Status(body)
                return out

    def conf(self, text, user="", word=""):
        u, w = user.encode(), word.encode()
        self.call(b"C", struct.pack(">H", len(u)) + u + struct.pack(">H", len(w)) + w + (text if isinstance(text, bytes) else text.encode()))
        return self.made

    def start(self, tcp=False):
        return self.call(b"S", b"\1" if tcp else b"\0")

    def network(self, p):
        return self.call(b"N", p)

    def send(self, p):
        return self.call(b"A", p)

    def tick(self):
        return self.call(b"K")

    def bye(self):
        return self.call(b"B")

    def memory(self):
        """private bytes of the process"""
        import ctypes
        from ctypes import wintypes
        c = (ctypes.c_size_t * 12)()
        k = ctypes.WinDLL("kernel32")
        k.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        c[0] = ctypes.sizeof(ctypes.c_size_t) * 10
        if not k.K32GetProcessMemoryInfo(int(self.p._handle), c, 80):
            raise OSError("no answer about memory")
        return c[9]

    def close(self):
        """frees the state; 0, or how the process ended"""
        try:
            self.call(b"C", bytes(4))
        except (OSError, RuntimeError):
            return self.end() or 1
        Core.spare.setdefault(self.exe, []).append(self)
        return 0

    def end(self):
        if self.p.poll() is None:
            try:
                self.s.send(b"Q" + bytes(16))
                self.p.wait(10)
            except (OSError, subprocess.TimeoutExpired):
                self.p.kill()
                self.p.wait(10)
        self.p.stdout.close()
        self.s.close()
        return self.p.returncode

    @classmethod
    def finish(cls):
        """ends all processes; how many did not end as they should"""
        bad = [c for l in cls.spare.values() for c in l if c.end()]
        for c in bad:
            print("FAIL %s ended with %#x" % (os.path.basename(c.exe), c.p.returncode & 0xffffffff))
        return len(bad)


class Link:
    """A core and its socket to one server."""

    def __init__(self, core, host, port, tcp, limit=10):
        self.c, self.tcp, self.buf = core, tcp, b""
        self.at = (host, port)
        self.sent = self.got = self.bytes = 0
        self.filter = None  # a function that may drop, double or hold packets
        self.connect(limit)

    def connect(self, limit=10):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if self.tcp else socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.s.settimeout(limit)
        self.s.connect(self.at)
        if self.tcp:
            self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def out(self, packets):
        for p in packets:
            self.sent += 1
            self.bytes += len(p)
            for q in (self.filter(p, True) if self.filter else [p]):
                self.s.sendall(struct.pack(">H", len(q)) + q if self.tcp else q)

    def start(self):
        self.out(self.c.start(self.tcp))

    def read(self, wait):
        """packets from the server, [] when none came in time, None when TCP ended"""
        try:
            if not select.select([self.s], [], [], wait)[0]:
                return []
            d = self.s.recv(262144)
        except ConnectionResetError:
            return None if self.tcp else []
        if not self.tcp:
            return [d]
        if not d:
            return None
        self.buf += d
        all_ = []
        while len(self.buf) >= 2:
            n = struct.unpack(">H", self.buf[:2])[0]
            if len(self.buf) < 2 + n:
                break
            all_.append(self.buf[2:2 + n])
            self.buf = self.buf[2 + n:]
        return all_

    def turn(self, wait=0.05):
        """one round: what came in, and what is due. False when TCP ended"""
        ps = self.read(wait)
        for p in ps or []:
            self.got += 1
            self.bytes += len(p)
            for q in (self.filter(p, False) if self.filter else [p]):
                self.out(self.c.network(q))
        self.out(self.c.tick())
        return ps is not None

    def until(self, test, limit):
        end = time.monotonic() + limit
        while time.monotonic() < end:
            if test():
                return True
            if not self.turn():
                return test()
        return test()

    def up(self, limit=20):
        return self.until(lambda: self.c.status.state != 1, limit) and self.c.status.state == 2

    def send(self, p):
        self.out(self.c.send(p))

    def bye(self):
        self.out(self.c.bye())
        self.s.close()


def checksum(b):
    if len(b) & 1:
        b += b"\0"
    s = sum(struct.unpack(">%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 65535) + (s >> 16)
    return ~s & 65535


def udp4(src, dst, sport, dport, data, ident=0):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    u = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
    c = checksum(a + b + struct.pack(">BBH", 0, 17, len(u)) + u) or 65535
    u = u[:6] + struct.pack(">H", c) + u[8:]
    h = struct.pack(">BBHHHBBH", 69, 0, 20 + len(u), ident, 0, 64, 17, 0) + a + b
    return h[:10] + struct.pack(">H", checksum(h)) + h[12:] + u


def udp4_read(p):
    """source, destination, ports and data of an IPv4 UDP packet, or None"""
    if len(p) < 28 or p[0] != 69 or p[9] != 17:
        return None
    return socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20]), *struct.unpack(">HH", p[20:24]), p[28:]


def question(name, ident):
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
    return struct.pack(">HHHHHH", ident, 256, 1, 0, 0, 0) + q + b"\0\1\0\1"
