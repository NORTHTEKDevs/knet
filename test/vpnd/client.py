# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""vpnc from Python: what a program behind the VPN client would do."""
import json
import socket
import ssl
import struct
import tempfile
import time
from pathlib import Path

from vpnd import Helper, program


class Client(Helper):
    """Takes a .conf of WireGuard or an .ovpn, with a user and a password if need be."""

    def __init__(self, conf, *user):
        self.folder = tempfile.TemporaryDirectory(prefix="vpnc-")
        kind = "wg" if conf.startswith("[Interface]") else "ovpn"
        file = Path(self.folder.name) / kind
        file.write_text(conf, encoding="ascii")
        super().__init__([program("vpnc.exe"), kind, file, *user])

    def close(self):
        super().close()
        self.folder.cleanup()

    def _open(self, line, wait=60):
        sock = socket.create_connection(("127.0.0.1", self.ready["port"]), wait)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(line.encode() + b"\n")
        return sock

    @staticmethod
    def _said(sock):
        line = b""
        while not line.endswith(b"\n"):
            byte = sock.recv(1)
            if not byte:
                break
            line += byte
        return line.decode().strip()

    def _ask(self, line, wait=60):
        with self._open(line, wait) as sock:
            return self._said(sock)

    def tcp(self, ip, port, window=262144):
        """A connection through the tunnel, or the word for why there is none."""
        sock = self._open(f"T {ip} {port} {window}")
        word = self._said(sock)
        if word != "ok":
            sock.close()
            return word
        return sock

    def who(self, ip, port):
        """Whom a site sees when this client visits it."""
        sock = self.tcp(ip, port)
        if isinstance(sock, str):
            return sock
        with sock:
            sock.sendall(b"WHO\n")
            return self._said(sock).split(" ")[0]

    def udp(self, ip, port):
        return Udp(self._open(f"U {ip} {port}"))

    def ping(self, ip, limit=2000):
        """Milliseconds until the echo comes, or None."""
        word = self._ask(f"P {ip} {limit}")
        return None if word == "none" else float(word)

    def get(self, ip, port, count, window=262144, limit=30):
        return json.loads(self._ask(f"G {ip} {port} {count} {window} {limit}", limit + 10))

    def put(self, ip, port, count, window=262144, limit=30):
        return json.loads(self._ask(f"S {ip} {port} {count} {window} {limit}", limit + 10))

    def seen(self):
        return json.loads(self._ask("I"))

    def command(self, word):
        return json.loads(self._ask(f"X {word}"))

    def wait_up(self, wait=10):
        ends = time.monotonic() + wait
        while not self.seen()["up"]:
            if time.monotonic() > ends:
                raise TimeoutError("the tunnel does not come up")
            time.sleep(0.02)

    # Names.

    def name(self, name, kind=1, server="10.42.0.1", over="udp", wait=3, ca=None):
        """Asks the name server over UDP, TCP or TLS, there with the authority that has signed for
        it; the addresses, or the word for the refusal."""
        query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        query += b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0" + struct.pack(">HH", kind, 1)
        if over == "udp":
            with self.udp(server, 53) as udp:
                udp.send(query)
                answer = udp.receive(wait)
        else:
            sock = self.tcp(server, 853 if over == "tls" else 53)
            if over == "tls":
                sock = ssl.create_default_context(cadata=ca).wrap_socket(sock, server_hostname=server)
            with sock:
                sock.settimeout(wait)
                sock.sendall(struct.pack(">H", len(query)) + query)
                size = struct.unpack(">H", _exactly(sock, 2))[0]
                answer = _exactly(sock, size)
        return None if answer is None else read_answer(answer)


def read_answer(answer):
    """The addresses in a DNS answer, or NXDOMAIN and the like, or TC when it was cut short."""
    if answer[2] & 2:
        return "TC"
    code = answer[3] & 15
    if code:
        return {2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(code, str(code))
    at = 12
    while answer[at]:
        at += answer[at] + 1
    at += 5
    found = []
    for _ in range(struct.unpack(">H", answer[6:8])[0]):
        if answer[at] >= 0xC0:
            at += 2
        else:
            while answer[at]:
                at += answer[at] + 1
            at += 1
        kind, _, _, size = struct.unpack(">HHIH", answer[at : at + 10])
        at += 10
        if kind == 1:
            found.append(socket.inet_ntop(socket.AF_INET, answer[at : at + 4]))
        elif kind == 28:
            found.append(socket.inet_ntop(socket.AF_INET6, answer[at : at + 16]))
        at += size
    return found


def _exactly(sock, count):
    data = b""
    while len(data) < count:
        more = sock.recv(count - len(data))
        if not more:
            raise ConnectionError("ended early")
        data += more
    return data


class Udp:
    def __init__(self, sock):
        self.sock = sock

    def send(self, data):
        self.sock.sendall(struct.pack(">H", len(data)) + data)

    def receive(self, wait=3):
        self.sock.settimeout(wait)
        try:
            return _exactly(self.sock, struct.unpack(">H", _exactly(self.sock, 2))[0])
        except (TimeoutError, ConnectionError):
            return None

    def close(self):
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
