# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A small reference server written from the description in docs/architecture.md, for testing the
client side. 127.77.0.0/16 is public here; names come from a table first.

  python server.py <dir> <port> [sign-in seconds]
prints "ready" and then one line per request.
"""
import ipaddress, socket, ssl, struct, sys, os, threading, time

NAMES = {'site.test': ['127.77.0.10'], 'other.test': ['127.77.0.11'], 'www.site.test': ['127.77.0.10'],
         'ads.tracker.test': ['127.77.0.10'], 'six.test': ['::1'], 'private.test': ['192.168.1.1']}
folder, port = sys.argv[1], int(sys.argv[2])
signin = float(sys.argv[3]) if len(sys.argv) > 3 else 8.0
offline = len(sys.argv) > 4   # hostile input must not reach anything real
token = bytes.fromhex(open(os.path.join(folder, 'token')).read().strip())
PREFIX = ipaddress.ip_address('::ffff:127.77.0.0').packed

def log(*a):
    print(*a, flush=True)

def to16(ip):
    ip = ipaddress.ip_address(ip)
    return ip.packed if ip.version == 6 else bytes(10) + b'\xff\xff' + ip.packed

def from16(b):
    a = ipaddress.ip_address(b)
    return a.ipv4_mapped or a

def allowed(ip):
    ip = ipaddress.ip_address(ip)
    return (ip.version == 4 and str(ip).startswith('127.77.')) or (ip.is_global and not offline)

class Tls:
    """TLS on two memory buffers, so that one direction can end while the other
    goes on. ssl's own sockets cannot do that."""

    def __init__(self, sock, ctx):
        self.sock = sock
        self.inb, self.outb = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.ssl = ctx.wrap_bio(self.inb, self.outb, server_side=True)
        self.lock, self.writing = threading.Lock(), threading.Lock()
        end = time.monotonic() + signin
        while True:
            sock.settimeout(max(0.1, end - time.monotonic()))
            try:
                self.ssl.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                self._feed()
        self._flush()

    def _flush(self):
        with self.writing:
            with self.lock:
                data = self.outb.read()
            if data:
                self.sock.sendall(data)

    def _feed(self):
        data = self.sock.recv(65536)
        if not data:
            raise EOFError
        with self.lock:
            self.inb.write(data)

    def recv(self, n=32768):
        """b'' once the other side has said it is done."""
        while True:
            try:
                with self.lock:
                    return self.ssl.read(n)
            except ssl.SSLWantReadError:
                self._flush()
                self._feed()
            except ssl.SSLZeroReturnError:
                return b''

    def exactly(self, n):
        out = b''
        while len(out) < n:
            d = self.recv(n - len(out))
            if not d:
                raise EOFError
            out += d
        return out

    def send(self, data):
        view = memoryview(data)
        while view:
            with self.lock:
                n = self.ssl.write(view[:16384])
            view = view[n:]
            self._flush()

    def finish(self):
        with self.lock:
            try:
                self.ssl.unwrap()
            except ssl.SSLError:
                pass
        self._flush()
        self.sock.shutdown(socket.SHUT_WR)

def resolve(host, port_):
    if host in NAMES:
        return NAMES[host]
    try:
        return [str(ipaddress.ip_address(host.strip('[]')))]
    except ValueError:
        pass
    if offline:
        return []
    try:
        got = socket.getaddrinfo(host, port_, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return list(dict.fromkeys(g[4][0] for g in got))

def serve(sock, ctx):
    try:
        client(sock, ctx)
    except (OSError, EOFError, ssl.SSLError, UnicodeError):
        pass
    finally:
        sock.close()

def client(sock, ctx):
    started = time.monotonic()
    t = Tls(sock, ctx)
    sock.settimeout(signin)
    hello = t.exactly(33)
    if hello[0] != 2 or hello[1:] != token:
        log('refused')
        time.sleep(max(0, signin - (time.monotonic() - started)))
        return
    t.send(bytes([0, 1 | 2 | 4]) + PREFIX + bytes([112]) + to16('127.77.0.1'))
    log('signed-in')
    while True:
        sock.settimeout(600)
        head = t.exactly(19)
        kind, exit_, family, n = head[0], head[1:17], head[17], head[18]
        rest = t.exactly(n + 2)
        host, port_ = rest[:n].decode('ascii'), struct.unpack('>H', rest[n:])[0]
        src = None if exit_ == bytes(16) else from16(exit_)
        log('request', kind, src, family, host or '-', port_)

        def reply(status, addr=bytes(16)):
            t.send(bytes([status]) + addr)
        if kind == 3:
            reply(0)
            continue
        if kind == 2:
            udp(t, reply, src)
            return
        if kind != 1:
            reply(3)
            continue
        ips = resolve(host, port_)
        if not ips:
            reply(2)
            continue
        good = [i for i in ips if allowed(i)]
        if not good:
            reply(3)
            continue
        if family:
            good = [i for i in good if ipaddress.ip_address(i).version == family]
            if not good:
                reply(5 if family == 6 else 1)
                continue
        status, out = 1, None
        for ip in good[:4]:
            local = (str(src), 0) if src and src.version == ipaddress.ip_address(ip).version else None
            try:
                out = socket.create_connection((ip, port_), 4, source_address=local)
                break
            except socket.timeout:
                status = 4
            except OSError:
                status = 1
        if not out:
            reply(status)
            continue
        out.settimeout(None)
        sock.settimeout(None)
        reply(0, to16(out.getsockname()[0]))
        relay(t, out)
        return

def relay(t, out):
    def up():
        try:
            while True:
                d = t.recv()
                if not d:
                    break
                out.sendall(d)
            out.shutdown(socket.SHUT_WR)
        except (OSError, EOFError, ssl.SSLError):
            for s in (out, t.sock):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    th = threading.Thread(target=up, daemon=True)
    th.start()
    try:
        while True:
            d = out.recv(32768)
            if not d:
                break
            t.send(d)
        t.finish()
    except (OSError, ssl.SSLError):
        try:
            t.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    th.join(60)
    out.close()

def udp(t, reply, src):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((str(src) if src else '0.0.0.0', 0))
    sent = set()
    reply(0, to16(s.getsockname()[0]))

    def back():
        while True:
            try:
                data, peer = s.recvfrom(65536)
                if peer in sent:
                    t.send(struct.pack('>H', len(data)) + to16(peer[0]) + struct.pack('>H', peer[1]) + data)
            except ConnectionResetError:
                continue
            except (OSError, ssl.SSLError):
                return
    threading.Thread(target=back, daemon=True).start()
    try:
        t.sock.settimeout(120)
        while True:
            head = t.exactly(20)
            n = struct.unpack('>H', head[:2])[0]
            ip, p = from16(head[2:18]), struct.unpack('>H', head[18:20])[0]
            data = t.exactly(n)
            if allowed(ip):
                sent.add((str(ip), p))
                s.sendto(data, (str(ip), p))
    finally:
        s.close()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(os.path.join(folder, 'cert.pem'), os.path.join(folder, 'key.pem'))
listener = socket.socket()
listener.bind(('127.0.0.1', port))
listener.listen(512)
log('ready')
while True:
    c, _ = listener.accept()
    threading.Thread(target=serve, args=(c, ctx), daemon=True).start()
