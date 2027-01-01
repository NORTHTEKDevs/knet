# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Sites on loopback that play the internet: 127.77.x.y with any port. Over TCP a visitor says
one line: `GET n` gets n bytes, `PUT n` sends n bytes and gets their SHA-256, `WHO` gets the
visitor's own address as the site sees it, `RESET` gets a reset. Over UDP every datagram comes
back with that address before it."""
import hashlib
import socket
import struct
import threading


def _block():
    """The same bytes that vpnc sends: a block that looks random."""
    x = (77 * 0x9E3779B97F4A7C15 ^ 0xD1B54A32D192ED03) & (1 << 64) - 1
    out = []
    for _ in range(131072):
        x = (x + 0x9E3779B97F4A7C15) & (1 << 64) - 1
        z = x
        z = ((z ^ z >> 30) * 0xBF58476D1CE4E5B9) & (1 << 64) - 1
        z = ((z ^ z >> 27) * 0x94D049BB133111EB) & (1 << 64) - 1
        out.append(z ^ z >> 31)
    return struct.pack("<131072Q", *out)


BLOCK = _block()


def sha256(count):
    """The hash of the first `count` bytes that a site sends."""
    digest = hashlib.sha256()
    whole, rest = divmod(count, len(BLOCK))
    for _ in range(whole):
        digest.update(BLOCK)
    digest.update(BLOCK[:rest])
    return digest.hexdigest()


class TcpSite:
    def __init__(self, ip="127.77.1.5", port=0, backlog=512):
        self.visitors = []
        self.lock = threading.Lock()
        self.listener = socket.create_server((ip, port), backlog=backlog)
        self.ip, self.port = self.listener.getsockname()
        self.at = f"{self.ip}:{self.port}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, visitor = self.listener.accept()
            except OSError:
                return
            with self.lock:
                self.visitors.append(visitor[0])
            threading.Thread(target=self._serve, args=(conn, visitor), daemon=True).start()

    def _serve(self, conn, visitor):
        with conn:
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                line = b""
                while not line.endswith(b"\n") and len(line) < 100:
                    byte = conn.recv(1)
                    if not byte:
                        return
                    line += byte
                words = line.split()
                if words[0] == b"GET":
                    left = int(words[1])
                    while left:
                        part = BLOCK if left >= len(BLOCK) else memoryview(BLOCK)[:left]
                        conn.sendall(part)
                        left -= len(part)
                    conn.shutdown(socket.SHUT_WR)
                    conn.recv(1)
                elif words[0] == b"PUT":
                    left, digest = int(words[1]), hashlib.sha256()
                    while left:
                        data = conn.recv(min(left, 1 << 18))
                        if not data:
                            break
                        digest.update(data)
                        left -= len(data)
                    conn.sendall(digest.hexdigest().encode() + b"\n")
                    conn.shutdown(socket.SHUT_WR)
                    conn.recv(1)
                elif words[0] == b"WHO":
                    conn.sendall(f"{visitor[0]} {visitor[1]}\n".encode())
                elif words[0] == b"RESET":
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
            except OSError:
                pass

    def close(self):
        self.listener.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class UdpSite:
    def __init__(self, ip="127.77.1.5", port=0):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.socket.bind((ip, port))
        self.ip, self.port = self.socket.getsockname()
        self.at = f"{self.ip}:{self.port}"
        self.visitors = []
        self.arrived = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                data, visitor = self.socket.recvfrom(65536)
            except ConnectionResetError:
                continue
            except OSError:
                return
            self.visitors.append(visitor[0])
            self.arrived.append(data)
            try:
                self.socket.sendto(visitor[0].encode() + b"|" + data, visitor)
            except OSError:
                pass

    def close(self):
        self.socket.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def closed_port(ip="127.77.1.5"):
    """A port that nobody listens on."""
    with socket.create_server((ip, 0)) as probe:
        return probe.getsockname()[1]
