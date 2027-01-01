# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""A tunnel client written from the description in docs/architecture.md alone, and helpers for the tests."""
import base64, ctypes, hashlib, ipaddress, os, pathlib, shutil, socket, ssl, struct, subprocess, sys, threading, time
from ctypes import wintypes

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / 'out'
NONE = bytes(16)
sys.path.append(str(HERE.parent))
import beside
from beside import SoakLock, time_waits as time_wait


def a16(text):
    ip = ipaddress.ip_address(text)
    return (bytes(10) + b'\xff\xff' + ip.packed) if ip.version == 4 else ip.packed


def atext(b):
    ip = ipaddress.ip_address(b)
    return str(ip.ipv4_mapped or ip)


def read_code(code):
    assert code.startswith('knet1.'), code
    raw = base64.urlsafe_b64decode(code[6:] + '=' * (-len(code[6:]) % 4))
    assert raw[0] == 1 and hashlib.sha256(raw[:-4]).digest()[:4] == raw[-4:]
    pin, token = raw[1:33], raw[33:65]
    port, n = struct.unpack('>HB', raw[65:68])
    assert len(raw) == 72 + n
    return pin, token, raw[68:68 + n].decode(), port


def free_port(ip='127.77.0.1'):
    return beside.free_port(ip)


CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
CTX.minimum_version = ssl.TLSVersion.TLSv1_3
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def exact(s, n):
    b = bytearray()
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise ConnectionError('ended after %d of %d' % (len(b), n))
        b += d
    return bytes(b)


def request(kind, exit=NONE, family=0, host='', port=0):
    h = host.encode() if isinstance(host, str) else host
    return bytes([kind]) + exit + bytes([family, len(h)]) + h + struct.pack('>H', port)


def tcp_to(addr, source=None, timeout=20):
    s = socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET)
    s.settimeout(timeout)
    if source:
        s.bind((source, 0))
    s.connect(addr)
    return s


class Server:
    """A server folder and, when started, its process."""

    def __init__(self, name, exe='loop.exe', ip='127.77.0.1', conf=(), prefix='::ffff:127.77.0.0/112', start=True):
        self.exe = str(OUT / exe)
        self.dir = OUT / 'srv' / name
        shutil.rmtree(self.dir, ignore_errors=True)
        self.ip, self.port = ip, free_port(ip)
        self.code = self.setup(ip, self.port, prefix)
        self.pin, self.token, host, port = read_code(self.code)
        assert (host, port) == (ip, self.port)
        with open(self.dir / 'server.conf', 'a') as f:
            f.write('# test settings\nlisten = %s\n' % ip + ''.join(c + '\n' for c in conf))
        self.p = None
        if start:
            self.start()

    def setup(self, host, port, prefix):
        args = [self.exe, 'setup', '--dir', str(self.dir), '--host', host, '--port', str(port)]
        if prefix:
            args += ['--prefix', prefix]
        r = subprocess.run(args, capture_output=True, text=True, timeout=30, creationflags=0x08000000)
        assert r.returncode == 0, r.stdout + r.stderr
        return r.stdout.split()[-1]

    def start(self, *extra):
        self.log = OUT / 'srv' / (self.dir.name + '.log')
        self.p = subprocess.Popen([self.exe, 'server', '--dir', str(self.dir), *extra],
                                  stdout=open(self.log, 'w'), stderr=subprocess.STDOUT, creationflags=0x08000000)
        end = time.time() + 10
        while time.time() < end:
            try:
                tcp_to((self.ip, self.port), timeout=1).close()
                return
            except OSError:
                assert self.p.poll() is None, self.log.read_text()
                time.sleep(0.05)
        raise AssertionError('the server did not start: ' + self.log.read_text())

    def stop(self):
        if self.p:
            self.p.kill()
            self.p.wait()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.stop()
        if self.p:
            text = self.log.read_text(errors='replace')
            assert 'panic' not in text and 'uncaught' not in text, text

    def alive(self):
        return self.p.poll() is None

    def tls(self, source=None, timeout=20, ip=None):
        """TLS 1.3 to the server, its certificate compared with the pairing code."""
        raw = tcp_to((ip or self.ip, self.port), source, timeout)
        s = CTX.wrap_socket(raw, server_hostname='knet')
        assert hashlib.sha256(s.getpeercert(True)).digest() == self.pin, 'wrong certificate'
        assert s.version() == 'TLSv1.3'
        return s

    def signin(self, source=None, timeout=20, ip=None):
        s = self.tls(source, timeout, ip)
        s.sendall(b'\x02' + self.token)
        w = exact(s, 35)
        assert w[0] == 0, w
        s.welcome = dict(flags=w[1], prefix=w[2:18], bits=w[18], public4=w[19:35])
        return s

    def ask(self, s, kind, exit=NONE, family=0, host='', port=0):
        s.sendall(request(kind, exit, family, host, port))
        r = exact(s, 17)
        return r[0], r[1:]

    def open(self, host, port, exit=NONE, family=0, kind=1, **kw):
        s = self.signin(**kw)
        status, local = self.ask(s, kind, exit, family, host, port)
        assert status == 0, 'status %d for %r' % (status, host)
        s.local = local
        return s


def frame(ip, port, payload):
    return struct.pack('>H', len(payload)) + a16(ip) + struct.pack('>H', port) + payload


def read_frame(s):
    h = exact(s, 20)
    n, port = struct.unpack('>H', h[:2])[0], struct.unpack('>H', h[18:])[0]
    return atext(h[2:18]), port, exact(s, n)


class Site:
    """A test site. The first line says what it does with the connection."""

    def __init__(self, ip='127.77.0.10', port=0):
        self.l = socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET)
        self.l.bind((ip, port))
        self.l.listen(1024)
        self.ip, self.port = self.l.getsockname()[:2]
        self.seen = []
        self.notes = []
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, peer = self.l.accept()
            except OSError:
                return
            self.seen.append(peer[0])
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        try:
            line = b''
            while not line.endswith(b'\n'):
                d = c.recv(1)
                if not d:
                    return
                line += d
            what, _, arg = line.decode().strip().partition(' ')
            if what == 'echo':
                while d := c.recv(65536):
                    c.sendall(d)
            elif what == 'who':
                c.sendall(c.getpeername()[0].encode())
            elif what == 'sum':  # read to the end, then answer
                h, n = hashlib.sha256(), 0
                buf = bytearray(65536)
                while k := c.recv_into(buf):
                    h.update(memoryview(buf)[:k])
                    n += k
                c.sendall(b'%d %s' % (n, h.hexdigest().encode()))
            elif what == 'take':  # count bytes, then say so
                left, buf = int(arg), bytearray(1 << 16)
                while left and (k := c.recv_into(buf)):
                    left -= k
                c.sendall(b'done')
            elif what == 'later':  # read nothing for a while, then like 'sum'
                time.sleep(float(arg))
                h, n = hashlib.sha256(), 0
                while d := c.recv(65536):
                    h.update(d)
                    n += len(d)
                c.sendall(b'%d %s' % (n, h.hexdigest().encode()))
            elif what == 'give':
                left, block = int(arg), bytes(range(256)) * 256
                while left:
                    k = min(left, len(block))
                    c.sendall(block[:k])
                    left -= k
            elif what == 'endfirst':  # end our direction, go on reading
                c.sendall(b'bye')
                c.shutdown(socket.SHUT_WR)
                total = 0
                while d := c.recv(65536):
                    total += len(d)
                    self.notes.append(total)
                self.notes.append('end')
            elif what == 'hold':
                while c.recv(65536):
                    pass
                self.notes.append(('ended', time.time()))
                time.sleep(float(arg or 0))
        except (OSError, ValueError) as e:
            self.notes.append(('error', time.time(), str(e)))
        finally:
            c.close()


def build(name, edits=(), main=None):
    """A copy of the loop build with something changed: edits are (module, old, new)."""
    d = OUT / name
    (d / 'src').mkdir(parents=True, exist_ok=True)
    (d / 'kryos.toml').write_text('[package]\nname = "knet"\nversion = "0.2.0"\n')
    for f in (OUT / 'loop' / 'src').glob('*.kry'):
        shutil.copy(f, d / 'src')
    if main:
        shutil.copy(main, d / 'src' / 'main.kry')
    for module, old, new in edits:
        p = d / 'src' / (module + '.kry')
        text = p.read_text(encoding='utf-8')
        assert text.count(old) == 1, (module, old)
        p.write_text(text.replace(old, new), encoding='utf-8', newline='')
    r = subprocess.run([os.environ.get('KRYOS') or str(HERE.parents[1] / 'kryos' / 'bin' / 'kryos.exe'), 'build', str(d), '-o', str(OUT / (name + '.exe'))],
                       capture_output=True, text=True, creationflags=0x08000000)
    assert r.returncode == 0, r.stdout + r.stderr
    return name + '.exe'


# --- the server process from outside ------------------------------------------

k32 = ctypes.windll.kernel32 if os.name == "nt" else None
psapi = ctypes.windll.psapi if os.name == "nt" else None


class PMC(ctypes.Structure):
    _fields_ = [('cb', wintypes.DWORD), ('faults', wintypes.DWORD)] + [
        (n, ctypes.c_size_t) for n in ('peak_ws', 'ws', 'a', 'b', 'c', 'd', 'pagefile', 'peak_pagefile', 'private')]


class TE(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in ('size', 'usage', 'tid', 'pid', 'base', 'delta', 'flags')]


def usage(pid):
    """(private KB, handles, threads)"""
    k32.OpenProcess.restype = wintypes.HANDLE
    h = wintypes.HANDLE(k32.OpenProcess(0x1000 | 0x10, False, pid))
    m = PMC(cb=ctypes.sizeof(PMC))
    psapi.GetProcessMemoryInfo(h, ctypes.byref(m), m.cb)
    n = wintypes.DWORD()
    k32.GetProcessHandleCount(h, ctypes.byref(n))
    k32.CloseHandle(h)
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snap = wintypes.HANDLE(k32.CreateToolhelp32Snapshot(4, 0))
    t, threads = TE(size=ctypes.sizeof(TE)), 0
    ok = k32.Thread32First(snap, ctypes.byref(t))
    while ok:
        threads += t.pid == pid
        ok = k32.Thread32Next(snap, ctypes.byref(t))
    k32.CloseHandle(snap)
    return m.private // 1024, n.value, threads
