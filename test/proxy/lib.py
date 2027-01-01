# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Shared by the tests: start the test program, the server and test sites."""
import hashlib, os, pathlib, queue, socket, ssl, struct, subprocess, sys, threading, time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.append(str(HERE.parent))
from beside import SoakLock, free_port, time_waits
WORK = HERE / 'work'
FAILS = []
NOWIN = subprocess.CREATE_NO_WINDOW

def check(ok, what):
    print(('ok   ' if ok else 'FAIL ') + what, flush=True)
    if not ok:
        FAILS.append(what)

def done():
    soak_unlock()
    print(f'failed: {len(FAILS)}', flush=True)
    stop_all()
    os._exit(1 if FAILS else 0)

PROCS = []

def stop_all():
    for p in PROCS:
        if p.poll() is None:
            p.kill()

def certs(name='server'):
    d = WORK / name
    d.mkdir(parents=True, exist_ok=True)
    if not (d / 'token').exists():
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                        '-keyout', str(d / 'key.pem'), '-out', str(d / 'cert.pem'), '-days', '2', '-subj', '/CN=knet'],
                       check=True, capture_output=True, env={**os.environ, 'MSYS2_ARG_CONV_EXCL': '*'}, creationflags=NOWIN)
        (d / 'token').write_text(os.urandom(32).hex())
    der = ssl.PEM_cert_to_DER_cert((d / 'cert.pem').read_text())
    return d, hashlib.sha256(der).hexdigest(), (d / 'token').read_text().strip()

class Child:
    def __init__(self, args):
        self.p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, creationflags=NOWIN)
        PROCS.append(self.p)
        self.lines = []
        self.q = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.lines.append(line.rstrip('\n'))
            self.q.put(line.rstrip('\n'))

    def wait_line(self, start, limit=10):
        end = time.time() + limit
        while time.time() < end:
            try:
                line = self.q.get(timeout=0.1)
            except queue.Empty:
                if self.p.poll() is not None:
                    break
                continue
            if line.startswith(start):
                return line
        raise RuntimeError(f'no line "{start}": {self.lines[-10:]}')

    def kill(self):
        self.p.kill()
        self.p.wait()

def real(port, name='real'):
    """The server from src/server.kry. Its prefix lies beside the test sites."""
    d = WORK / name
    subprocess.run([str(HERE / 'harness.exe'), 'setup', str(d), str(port), '::ffff:127.77.128.0/113'], check=True,
                   capture_output=True, creationflags=NOWIN)
    s = Child([str(HERE / 'harness.exe'), 'server', str(d), str(os.getpid())])
    end = time.time() + 10
    while time.time() < end:
        try:
            socket.create_connection(('127.0.0.1', port), 1).close()
            return s
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f'no real server: {s.lines}')

def reference(port, name='server', signin=8, offline=False):
    d, pin, token = certs(name)
    s = Child([sys.executable, '-I', str(HERE / 'server.py'), str(d), str(port), str(signin)] + (['offline'] if offline else []))
    s.wait_line('ready')
    return s

class Knet:
    def __init__(self):
        self.child = Child([str(HERE / 'harness.exe')])
        port = int(self.child.wait_line('control').split()[1])
        self.s = socket.create_connection(('127.0.0.1', port))
        self.s.settimeout(40)
        self.f = self.s.makefile('r', encoding='utf-8', errors='replace', newline='\n')
        self.pid = self.child.p.pid

    def cmd(self, *words):
        self.s.sendall((' '.join(str(w) for w in words) + '\n').encode())
        return self.read()

    def read(self):
        line = self.f.readline()
        if not line:
            raise RuntimeError(f'test program gone, exit {self.child.p.poll()}: {self.child.lines[-10:]}')
        return line.rstrip('\n')

    def table(self, *words):
        first = self.cmd(*words)
        out = []
        while first != '.':
            out.append(first.split('|'))
            first = self.read()
        return out

    def rows(self, recent=False):
        keys = 'id program host port via why address up down state says'.split()
        return [dict(zip(keys, r)) for r in self.table('recent' if recent else 'rows')]

    def open_count(self):
        return int(self.cmd('totals').split()[4])

    def alive(self):
        return self.child.p.poll() is None

    def setup(self, server_port, name='server', opened=True, lan=1):
        d, pin, token = certs(name)
        self.cmd('flowset', lan, 0, 0)
        self.cmd('pool', server_port, pin, token, '127.0.0.1')
        if opened:
            r = self.cmd('open', 10000)
            assert r == '0', f'pool_open {r}'
        self.port = int(self.cmd('proxy', 0))
        assert self.port > 0
        return self

class Site:
    """HTTP and raw TCP on a loopback address that plays the internet."""

    def __init__(self, ip='127.77.0.10', port=0):
        self.ip = ip
        self.peers = []
        self.heads = []
        self.s = socket.socket()
        self.s.bind((ip, port))
        self.s.listen(512)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, peer = self.s.accept()
            except OSError:
                return
            self.peers.append(peer[0])
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            c.settimeout(90)
            buf = b''
            while b'\n' not in buf:
                d = c.recv(65536)
                if not d:
                    return
                buf += d
            line = buf.split(b'\n')[0]
            if line.startswith(b'RAW'):
                # reads until the other side is done, then answers: half-close
                h, n = hashlib.sha256(), 0
                data = buf.split(b'\n', 1)[1]
                while True:
                    h.update(data)
                    n += len(data)
                    data = c.recv(65536)
                    if not data:
                        break
                c.sendall(f'{n} {h.hexdigest()}'.encode())
                c.shutdown(socket.SHUT_WR)
                return
            if line.startswith(b'HOLD'):
                c.sendall(b'held\n')
                while c.recv(65536):
                    pass
                return
            while b'\r\n\r\n' not in buf:
                buf += c.recv(65536)
            head, body = buf.split(b'\r\n\r\n', 1)
            self.heads.append(head)
            words = head.split(b'\r\n')[0].split()
            length = 0
            for h in head.split(b'\r\n')[1:]:
                k, _, v = h.partition(b':')
                if k.lower() == b'content-length':
                    length = int(v)
            while len(body) < length:
                d = c.recv(65536)
                if not d:
                    break
                body += d
            path = words[1].decode('latin-1')
            if path.startswith('/bytes/'):
                out = pattern(int(path[7:]))
            elif words[0] == b'POST':
                out = hashlib.sha256(body).hexdigest().encode()
            elif path.startswith('/page'):
                out = b'<!doctype html><title>test</title><p id=m>through knet ' + peer_text(c).encode() + b'</p>'
            else:
                out = peer_text(c).encode()
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n' % len(out) + out)
            c.shutdown(socket.SHUT_WR)
            while c.recv(65536):
                pass
        except OSError:
            pass
        finally:
            c.close()

def peer_text(c):
    return c.getpeername()[0]

def pattern(n):
    block = hashlib.sha256(b'knet').digest() * 2048
    return (block * (n // len(block) + 1))[:n]

def readn(c, n):
    out = bytearray()
    while len(out) < n:
        d = c.recv(n - len(out))
        if not d:
            break
        out += d
    return bytes(out)

def readall(c):
    out = []
    while True:
        d = c.recv(65536)
        if not d:
            return b''.join(out)
        out.append(d)

def socks(proxy, host, port, atyp=None, limit=30):
    """(reply code, socket)"""
    c = socket.create_connection(('127.0.0.1', proxy), limit)
    c.sendall(b'\x05\x01\x00')
    assert readn(c, 2) == b'\x05\x00'
    try:
        ip = socket.inet_pton(socket.AF_INET, host)
        addr = b'\x01' + ip
    except OSError:
        try:
            addr = b'\x04' + socket.inet_pton(socket.AF_INET6, host)
        except OSError:
            addr = b'\x03' + bytes([len(host)]) + host.encode()
    c.sendall(b'\x05\x01\x00' + addr + struct.pack('>H', port))
    r = readn(c, 10)
    return (r[1] if len(r) == 10 else -1), c

def connect(proxy, host, port, limit=30):
    """(status, socket, page) by HTTP CONNECT"""
    c = socket.create_connection(('127.0.0.1', proxy), limit)
    name = f'[{host}]' if ':' in host else host
    c.sendall(f'CONNECT {name}:{port} HTTP/1.1\r\nHost: {name}:{port}\r\n\r\n'.encode())
    buf = b''
    while b'\r\n\r\n' not in buf:
        d = c.recv(1)
        if not d:
            break
        buf += d
    status = int(buf.split()[1]) if buf else -1
    page = readall(c) if status != 200 else b''
    return status, c, page

def send(proxy, raw, limit=30):
    """All that comes back for these bytes."""
    c = socket.create_connection(('127.0.0.1', proxy), limit)
    c.sendall(raw)
    try:
        return readall(c)
    except OSError:
        return b''
    finally:
        c.close()

def get(proxy, url, method='GET', body=b'', headers=b''):
    host = url.split('/')[2]
    raw = f'{method} {url} HTTP/1.1\r\nHost: {host}\r\n'.encode() + headers
    if method == 'POST':
        raw += b'Content-Length: %d\r\n' % len(body)
    out = send(proxy, raw + b'\r\n' + body, 60)
    head, _, data = out.partition(b'\r\n\r\n')
    return (int(head.split()[1]) if head else -1), data

def http_on(c, path='/who', host='x'):
    c.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode())
    out = readall(c)
    return out.partition(b'\r\n\r\n')[2]

def settle(knet, limit=5):
    """The open count once it has had time to reach 0."""
    end = time.time() + limit
    while knet.open_count() and time.time() < end:
        time.sleep(0.05)
    return knet.open_count()

import ctypes
from ctypes import wintypes

def usage(pid):
    """(private bytes in MB, handles, threads)"""
    class PMC(ctypes.Structure):
        _fields_ = [('cb', wintypes.DWORD), ('faults', wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in
                    'peakws ws qpp qp qpnp qnp pf peakpf private'.split()]
    k, ps = ctypes.WinDLL('kernel32'), ctypes.WinDLL('psapi')
    k.OpenProcess.restype = wintypes.HANDLE
    h = k.OpenProcess(0x1000 | 0x10, False, pid)
    m = PMC()
    m.cb = ctypes.sizeof(m)
    ps.GetProcessMemoryInfo(wintypes.HANDLE(h), ctypes.byref(m), m.cb)
    n = wintypes.DWORD()
    k.GetProcessHandleCount(wintypes.HANDLE(h), ctypes.byref(n))
    k.CloseHandle(wintypes.HANDLE(h))
    return round(m.private / 1048576, 1), n.value

TURN = SoakLock()

def soak_lock():
    """One test with many connections at a time, on a quiet port table."""
    TURN.__enter__()

def soak_unlock():
    TURN.__exit__()

def hard_close(c):
    """Reset on close: leaves nothing in TIME_WAIT."""
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('HH', 1, 0))
    c.close()
