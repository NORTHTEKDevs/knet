# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# Local test sites on 127.77.0.10. Ends by itself after 120 s.
import socket, ssl, threading, random, time, os, sys
HOST = '127.77.0.10'
BODY = bytes((i * 7) % 251 for i in range(100000))
def head(extra, status=b'200 OK'): return b'HTTP/1.1 ' + status + b'\r\n' + extra + b'\r\n'
def chunked(b, sizes):
    out, i = b'', 0
    while i < len(b):
        n = sizes[i % len(sizes)] if i % len(sizes) < len(sizes) else 100
        n = min(n, len(b) - i)
        out += b'%x;ext=1\r\n' % n + b[i:i+n] + b'\r\n'; i += n
    return out + b'0\r\nX-Trailer: 1\r\n\r\n'
FIXED = {
  'good':    head(b'Content-Length: 100000\r\n') + BODY,
  'chunked': head(b'Transfer-Encoding: chunked\r\n') + chunked(BODY, [4096, 1, 999, 7]),
  'noleng':  head(b'') + BODY,
  'huge':    head(b'Content-Length: 999999999999\r\n') + BODY,
  'hugec':   head(b'Transfer-Encoding: chunked\r\n') + b'ffffffffffff\r\n' + BODY,
  'endless': head(b'') + BODY * 40,
  'short':   head(b'Content-Length: 100000\r\n') + BODY[:500],
  'nothttp': b'SSH-2.0-nothing\r\n\r\n',
  'longhdr': head(b'X: ' + b'a' * 100000 + b'\r\n'),
  'badsize': head(b'Transfer-Encoding: chunked\r\n') + b'zz\r\nhello\r\n0\r\n\r\n',
  'negative':head(b'Content-Length: -5\r\n') + b'hello',
  'cont':    b'HTTP/1.1 100 Continue\r\n\r\n' + head(b'Content-Length: 2\r\n') + b'ok',
}
def randoms(k):
    r = random.Random(k)
    base = r.choice([FIXED['cont'], FIXED['negative'], head(b'Content-Length: 40\r\n') + os.urandom(40),
        head(b'Transfer-Encoding: chunked\r\n') + chunked(os.urandom(300), [11, 1, 40]),
        head(b'Location: /x\r\n', b'302 Found'), b'', os.urandom(r.randrange(1, 3000))])
    b = bytearray(base)
    for _ in range(r.randrange(0, 8)):
        if not b: break
        i = r.randrange(len(b)); op = r.randrange(4)
        if op == 0: b[i] = r.randrange(256)
        elif op == 1: del b[i:i + r.randrange(1, 20)]
        elif op == 2: b[i:i] = os.urandom(r.randrange(1, 20))
        else: b[i:i] = r.choice([b'\r\n', b'\n', b'ffffffffffffffff\r\n', b'9999999999999999999', b'\0', b'Content-Length: 5\r\n', b'\xff\xfe'])
    return bytes(b)
def serve(name, port):
    s = socket.socket(); s.bind((HOST, port)); s.listen(64)
    count = [0]
    def one(c, k):
        try:
            c.settimeout(20); c.recv(1)
            if name == 'slow':
                for x in head(b'Content-Length: 50\r\n') + b'x' * 50: c.send(bytes([x])); time.sleep(0.2)
            elif name == 'silent': time.sleep(15)
            elif name == 'random': c.sendall(randoms(k + int(os.environ.get('SEED', '0'))))
            else: c.sendall(FIXED[name])
        except OSError: pass
        try: c.close()
        except OSError: pass
    while True:
        c, _ = s.accept(); count[0] += 1
        threading.Thread(target=one, args=(c, count[0]), daemon=True).start()
def tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain('cert.pem', 'key.pem')
    s = socket.socket(); s.bind((HOST, 443)); s.listen(8)
    while True:
        c, _ = s.accept()
        try:
            t = ctx.wrap_socket(c, server_side=True); t.recv(100); t.sendall(FIXED['cont']); t.close(); print('tls: client ACCEPTED the certificate', flush=True)
        except OSError as e: print('tls: handshake failed', type(e).__name__, flush=True)
names = list(FIXED) + ['slow', 'silent', 'random']
for i, n in enumerate(names): threading.Thread(target=serve, args=(n, 23000 + i), daemon=True).start()
threading.Thread(target=tls, daemon=True).start()
print({n: 23000 + i for i, n in enumerate(names)}, flush=True)
def sums():
    print('expect good/chunked/noleng: bytes 100000 sum', sum(b * (k + 1) for k, b in enumerate(BODY)) % 1000003, flush=True)
sums()
time.sleep(int(sys.argv[1]) if len(sys.argv) > 1 else 120)
