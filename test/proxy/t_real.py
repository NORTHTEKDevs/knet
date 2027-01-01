# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The same ways, refusals and failures against src/server.kry."""
from lib import *

sp = free_port()
server = real(sp)
k = Knet().setup(sp, name='real')
site, other = Site('127.77.0.10'), Site('127.77.0.11')
print(k.cmd('hello'), flush=True)
k.cmd('exit', 'site', 10, '::ffff:127.77.128.0', 113)

def who(host, s=site):
    status, data = get(k.port, f'http://{host}:{s.port}/who')
    return status, data.decode(errors='replace')

status, a = who('127.77.0.10')
check(status == 200 and a.startswith('127.77.'), f'plain GET: {status} {a}')
check(who('127.77.0.11', other)[1] != a, 'another site, another address')
for how in ('socks', 'connect'):
    if how == 'socks':
        code, c = socks(k.port, '127.77.0.10', site.port)
    else:
        _, c, _ = connect(k.port, '127.77.0.10', site.port)
    body = pattern(3_000_000)
    c.sendall(b'RAW\n' + body)
    c.shutdown(socket.SHUT_WR)
    check(readall(c) == f'{len(body)} {hashlib.sha256(body).hexdigest()}'.encode(), f'{how}: half-close and hash')
    c.close()
body = pattern(20_000_000)
status, data = get(k.port, f'http://127.77.0.10:{site.port}/h', 'POST', body)
check(status == 200 and data.decode() == hashlib.sha256(body).hexdigest(), 'POST 20 MB')
status, data = get(k.port, f'http://127.77.0.10:{site.port}/bytes/20000000')
check(status == 200 and data == body, 'GET 20 MB')

# refusals come back as they should and the connection is used again
for url, want in (('http://10.1.2.3:80/', (502, 403)), ('http://no-such-name.invalid/', (502,)), (f'http://127.77.0.10:1/', (502,))):
    k.cmd('flowset', 0 if '10.' in url else 1, 0, 0)
    status, data = get(k.port, url)
    check(status in want, f'{url} -> {status} {data[-120:]}')
k.cmd('flowset', 1, 0, 0)
status, c, page = connect(k.port, '100.64.1.1', 80)
check(status == 403 and b'does not allow' in page, f'an address the server refuses: {status} {page[-100:]}')

# datagrams
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(('127.77.0.10', 0))
def echo():
    while True:
        try:
            d, peer = u.recvfrom(65536)
            u.sendto(d, peer)
        except OSError:
            pass
threading.Thread(target=echo, daemon=True).start()
link = int(k.cmd('udplink'))
c = socket.create_connection(('127.0.0.1', link), 20)
ip = bytes(10) + b'\xff\xff' + socket.inet_aton('127.77.0.10')
c.sendall(ip + struct.pack('>H', u.getsockname()[1]))
check(readn(c, 1) == b'\0', 'UDP opens')
ok = 0
for size in (1, 1200, 20000):
    f = struct.pack('>H', size) + ip + struct.pack('>H', u.getsockname()[1]) + pattern(size)
    c.sendall(f)
    ok += readn(c, len(f)) == f
check(ok == 3, f'UDP frames come back {ok}/3')
c.close()

p = int(k.cmd('ping', 3000))
check(0 <= p < 500, f'ping {p}')
check(settle(k) == 0, 'count 0')

# restarted between ready connections
server.kill()
server = real(sp)
got = [who('127.77.0.10')[0] for _ in range(6)]
check(got == [200] * 6, f'restart: {got}')
server.kill()
before = len(site.peers)
t = time.time()
got = [who('127.77.0.10')[0] for _ in range(3)]
check(got == [503] * 3 and len(site.peers) == before, f'gone: {got} in {time.time() - t:.1f} s, nobody at the site')

# wrong token
server = real(sp)
d, pin, token = certs('real')
k.cmd('pool', sp, pin, '00' * 32, '127.0.0.1')
t = time.time()
r = k.cmd('open', 10000)
check(r == '-6', f'wrong token: {r} after {time.time() - t:.1f} s')
check(who('127.77.0.10')[0] == 503 and len(site.peers) == before, 'refused, nobody at the site')
check(k.alive(), 'alive')
done()
