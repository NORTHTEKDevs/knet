# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Every way in, names and addresses, bodies, half-close, a slow reader."""
from lib import *

sp = free_port()
server = reference(sp)
k = Knet().setup(sp)
site = Site()
check(k.cmd('hello').startswith('7 112 ::ffff:127.77.0.0') or k.cmd('hello').startswith('7 112'), 'welcome: ' + k.cmd('hello'))
ip, port = site.ip, site.port

for host in (ip, 'site.test'):
    code, c = socks(k.port, host, port)
    check(code == 0 and http_on(c).startswith(b'127.'), f'SOCKS5 to {host}')
    c.close()
    status, c, _ = connect(k.port, host, port)
    check(status == 200 and http_on(c).startswith(b'127.'), f'CONNECT to {host}')
    c.close()
    status, data = get(k.port, f'http://{host}:{port}/who')
    check(status == 200 and data.startswith(b'127.'), f'plain GET to {host}')

# the request the site sees
site.heads.clear()
out = send(k.port, (f'GET http://site.test:{port}/a?b=1 HTTP/1.1\r\nHost: evil.example\r\nProxy-Authorization: Basic eDp5\r\n'
                    'Proxy-Connection: keep-alive\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\nKeep-Alive: 5\r\nUpgrade: x\r\n'
                    'TE: trailers\r\nAccept: */*\r\n\r\n').encode())
head = site.heads[-1].decode() if site.heads else ''
check(head.split('\r\n') == ['GET /a?b=1 HTTP/1.1', f'Host: site.test:{port}', 'Accept: */*', 'Connection: close'], 'rewritten head: ' + repr(head))
site.heads.clear()
send(k.port, f'GET http://site.test:{port}?q=1 HTTP/1.0\r\n\r\n'.encode())
check(site.heads and site.heads[-1].startswith(b'GET /?q=1 HTTP/1.0'), 'a path that starts with ?')

# a second request must not ride along to the first site
site.heads.clear()
send(k.port, f'GET http://site.test:{port}/one HTTP/1.1\r\nHost: a\r\n\r\nGET http://other.test/two HTTP/1.1\r\nHost: b\r\nProxy-Authorization: secret\r\n\r\n'.encode())
time.sleep(0.3)
check(len(site.heads) == 1 and b'two' not in site.heads[0], 'pipelined second request is not passed on')

for size in (0, 1, 100_000, 30_000_000):
    body = pattern(size)
    want = hashlib.sha256(body).hexdigest()
    status, data = get(k.port, f'http://site.test:{port}/x', 'POST', body)
    check(status == 200 and data.decode() == want, f'POST {size} bytes, hash')
    status, data = get(k.port, f'http://site.test:{port}/bytes/{size}')
    check(status == 200 and data == body, f'GET {size} bytes, hash')

# chunked request body passes as it is
site.heads.clear()
send(k.port, f'POST http://site.test:{port}/c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n'.encode(), 5)
check(site.heads and b'Transfer-Encoding: chunked' in site.heads[0], 'chunked request keeps its framing header')
for bad in ('Content-Length: 3\r\nTransfer-Encoding: chunked', 'Content-Length: 3\r\nContent-Length: 4', 'Content-Length: x',
            'Transfer-Encoding: gzip', 'A : b', 'A\r\n b: c', ' folded'):
    out = send(k.port, f'POST http://site.test:{port}/c HTTP/1.1\r\n{bad}\r\n\r\nabc'.encode(), 5)
    check(out.startswith(b'HTTP/1.1 400'), 'refused header ' + repr(bad))

# half-close, both ways in
body = pattern(3_000_000)
for way in ('socks', 'connect'):
    if way == 'socks':
        code, c = socks(k.port, 'site.test', port)
    else:
        _, c, _ = connect(k.port, 'site.test', port)
    c.sendall(b'RAW\n' + body)
    c.shutdown(socket.SHUT_WR)
    out = readall(c)
    check(out == f'{len(body)} {hashlib.sha256(body).hexdigest()}'.encode(), f'half-close through {way}: {out[:40]}')
    c.close()

# bytes sent in one piece with the request
c = socket.create_connection(('127.0.0.1', k.port), 20)
c.sendall(f'CONNECT site.test:{port} HTTP/1.1\r\n\r\nGET /who HTTP/1.1\r\nHost: x\r\n\r\n'.encode())
check(b'200 Connection established' in (got := readall(c)) and b'127.0.0.1' in got, 'data sent right behind CONNECT')
c.close()

# a slow reader loses nothing
status, c, _ = connect(k.port, 'site.test', port)
c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
c.sendall(b'GET /bytes/6000000 HTTP/1.1\r\nHost: x\r\n\r\n')
got = bytearray()
for _ in range(100):
    time.sleep(0.02)
    got += c.recv(4096)
got += readall(c)
check(bytes(got).partition(b'\r\n\r\n')[2] == pattern(6_000_000), 'slow reader gets every byte')
c.close()

# what a web page can make a browser send here
before, asked = len(site.peers), sum(1 for l in server.lines if l.startswith('request'))
for name, raw in (
        ('GET /', b'GET / HTTP/1.1\r\nHost: 127.0.0.1:1080\r\n\r\n'),
        ('DNS rebinding', f'GET /who HTTP/1.1\r\nHost: site.test:{port}\r\nOrigin: http://site.test\r\n\r\n'.encode()),
        ('a form posted here', f'POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.test\r\nContent-Type: text/plain\r\nContent-Length: 40\r\n\r\nCONNECT site.test:{port} HTTP/1.1\r\n\r\n'.encode()),
        ('a path naming an address', f'GET /http://site.test:{port}/who HTTP/1.1\r\n\r\n'.encode()),
        ('https to the port', bytes.fromhex('160301004001') + bytes(64)),
        ('https:// in full form', b'GET https://site.test/ HTTP/1.1\r\n\r\n'),
        ('a user in the address', f'GET http://a@site.test:{port}/ HTTP/1.1\r\n\r\n'.encode())):
    out = send(k.port, raw, 15)
    check(out == b'' or out.startswith(b'HTTP/1.1 400'), f'{name}: {out[:20]!r}')
check(len(site.peers) == before and sum(1 for l in server.lines if l.startswith('request')) == asked, 'none of them reached anything')

check(settle(k) == 0, f'open count back to 0: {k.open_count()}')
recent = k.rows(True)
r = recent[0]
check(r['program'].lower().startswith('python') and r['via'] == 'tunnel' and r['state'] == 'ended' and r['address'].startswith('127.'),
      f'row: {r}')
ups = [x for x in recent if int(x['down']) > 5_000_000]
check(bool(ups), 'bytes counted')
check(k.alive(), 'alive')
done()
