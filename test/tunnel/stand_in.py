# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Stands in for `knet tunnel` (KNET_TUNNEL="<python> <this file>"): same standard
input and output. The "file" of the server is a list of what to do, a line each:

    port            listen (inner link, by plain sockets of this process) and say so
    state/net/far/reach   said as it stands
    raw <hex>       written as it is        wait <seconds>
    note <file>     append what we were started with, as JSON
    deaf            standard input closing changes nothing
    exit <code>

After the last line it waits until standard input closes.
"""
import ctypes, hashlib, json, os, socket, struct, sys, threading, time

out = os.fdopen(1, 'wb', 0)
arg = dict(zip(sys.argv[1::2], sys.argv[2::2]))


def say(s):
    out.write(s.encode() + b'\n')


def need(f, n):
    b = b''
    while len(b) < n:
        k = f.recv(n - len(b)) if isinstance(f, socket.socket) else os.read(f, n - len(b))
        if not k:
            return None
        b += k
    return b


def addr16(a):
    return socket.inet_ntoa(a[12:]) if a[:12] == b'\0' * 10 + b'\xff\xff' else socket.inet_ntop(socket.AF_INET6, a)


def pack16(ip):
    return b'\0' * 10 + b'\xff\xff' + socket.inet_aton(ip)


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
        b.shutdown(1)
    except OSError:
        for s in (a, b):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('hh', 1, 0))
                s.close()
            except OSError:
                pass


def serve(c, secret, names):
    head = need(c, 53)
    if not head or head[:32] != secret:
        return c.close()
    kind, a, port = head[32], head[35:51], struct.unpack('>H', head[51:])[0]
    if kind == 3:
        c.sendall(b'\0' + pack16('10.9.0.2') + b'\0' * 16)
        return c.close()
    if a[:15] == b'\0' * 15 and a[15] and names:
        a = pack16(names[(a[15] - 1) % len(names)])
    if kind == 1:
        try:
            s = socket.create_connection((addr16(a), port), 5)
        except TimeoutError:
            c.sendall(b'\4')
            return c.close()
        except OSError:
            c.sendall(b'\1')
            return c.close()
        c.sendall(b'\0')
        s.settimeout(None)
        threading.Thread(target=pipe, args=(s, c), daemon=True).start()
        return pipe(c, s)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(('127.0.0.1', 0))
    c.sendall(b'\0')

    def back():
        try:
            while True:
                d, f = u.recvfrom(65536)
                c.sendall(struct.pack('>H', len(d)) + pack16(f[0]) + struct.pack('>H', f[1]) + d)
        except OSError:
            pass
    threading.Thread(target=back, daemon=True).start()
    while True:
        h = need(c, 20)
        if not h:
            break
        d = need(c, struct.unpack('>H', h[:2])[0]) if h[:2] != b'\0\0' else b''
        a = h[2:18]
        if a[:15] == b'\0' * 15 and a[15] and names:
            a = pack16(names[(a[15] - 1) % len(names)])
        try:
            u.sendto(d, (addr16(a), struct.unpack('>H', h[18:])[0]))
        except OSError:
            pass
    u.close()
    c.close()


def listen(secret, names):
    l = socket.socket()
    try:
        l.bind(('127.0.0.1', int(arg.get('--port', 0))))
    except OSError:
        l.bind(('127.0.0.1', 0))
    l.listen(200)
    say(f'port {l.getsockname()[1]}')

    def run():
        while True:
            c, _ = l.accept()
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=serve, args=(c, secret, names), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()


def main():
    began = time.time()
    head = need(0, 44)
    n, u, p = struct.unpack('>IHH', head[36:44])
    text, user, password = (need(0, k).decode() if k else '' for k in (n, u, p))
    deaf, notes = False, []

    def note(**more):
        for f in notes:
            with open(f, 'a') as h:
                h.write(json.dumps({'pid': os.getpid(), **more}) + '\n')

    def watch():
        while os.read(0, 100):
            pass
        if not deaf:
            note(ended=time.time())
            os._exit(0)
    threading.Thread(target=watch, daemon=True).start()
    names = [w for line in text.splitlines() if line.startswith('net ') for w in line.split()[3].split(',') if w != '-']
    for line in text.splitlines():
        w = line.split()
        if not w:
            continue
        if w[0] == 'port':
            listen(head[:32], names)
        elif w[0] in ('state', 'net', 'far', 'reach'):
            say(line)
        elif w[0] == 'raw':
            out.write(bytes.fromhex(w[1]))
        elif w[0] == 'wait':
            time.sleep(float(w[1]))
        elif w[0] == 'note':
            notes.append(w[1])
            note(began=began, kind=head[32], names=head[33], zero=head[34:36].hex(), secret=hashlib.sha256(head[:32]).hexdigest(),
                 text=len(text), user=user, password=password, arg=arg)
        elif w[0] == 'deaf':
            deaf = True
        elif w[0] == 'exit':
            note(ended=time.time())
            os._exit(int(w[1]))
    while True:
        time.sleep(10)


main()
