# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The tunnel fails: nothing is sent around it, and the site proves it."""
from lib import *

class Middle:
    """Forwards to the server; can silently stop forwarding what exists, the
    way a dropped NAT entry after sleep does."""

    def __init__(self, to):
        self.to, self.dead, self.pairs = to, set(), []
        self.s = socket.socket()
        self.s.bind(('127.0.0.1', 0))
        self.s.listen(64)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            a, _ = self.s.accept()
            b = socket.create_connection(('127.0.0.1', self.to))
            n = len(self.pairs)
            self.pairs.append((a, b))
            for x, y in ((a, b), (b, a)):
                threading.Thread(target=self._copy, args=(x, y, n), daemon=True).start()

    def _copy(self, x, y, n):
        try:
            while True:
                d = x.recv(65536)
                if not d:
                    break
                if n not in self.dead:
                    y.sendall(d)
        except OSError:
            pass
        try:
            y.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def drop_all(self):
        self.dead |= set(range(len(self.pairs)))

def refused(k, site, what, quick=1.0):
    """All three ways in fail, and nobody reaches the site."""
    before = len(site.peers)
    t = time.time()
    code, c = socks(k.port, site.ip, site.port)
    c.close()
    status, c, page = connect(k.port, site.ip, site.port)
    c.close()
    plain, data = get(k.port, f'http://site.test:{site.port}/who')
    took = time.time() - t
    time.sleep(0.2)
    check(code == 3 and status == 503 and plain == 503, f'{what}: refused (socks {code}, connect {status}, plain {plain})')
    check(len(site.peers) == before, f'{what}: nobody connected to the site ({len(site.peers) - before})')
    check(took < quick, f'{what}: three answers in {took:.2f} s')
    check(b'tunnel is down' in data, f'{what}: the page says why')

site = Site()

# never there
sp = free_port()
d, pin, token = certs()
k = Knet().setup(sp, opened=False)
t = time.time()
r = k.cmd('open', 10000)
check(r == '-1', f'no server: pool_open {r} in {time.time() - t:.1f} s')
refused(k, site, 'no server')
check(k.cmd('ping', 3000) == '-1', 'no server: ping')

# comes up later: the background try finds it
server = reference(sp)
end = time.time() + 16
ok = False
while time.time() < end and not ok:
    code, c = socks(k.port, site.ip, site.port)
    ok = code == 0
    c.close()
    time.sleep(0.5)
check(ok, 'server comes up: works again without pool_open')
p = int(k.cmd('ping', 3000))
check(0 <= p < 500, f'ping {p} ms')

# killed in the middle of a download
status, c, _ = connect(k.port, site.ip, site.port)
c.sendall(b'HOLD\n')
check(readn(c, 5) == b'held\n', 'a connection is open')
server.kill()
t = time.time()
try:
    rest = readall(c)
except OSError:
    rest = b''
check(rest == b'' and time.time() - t < 5, f'server killed: the open connection ends in {time.time() - t:.1f} s')
c.close()
check(settle(k) == 0, 'its row ends')
refused(k, site, 'server killed', quick=12)
refused(k, site, 'server still gone')

# killed and back between ready connections: the program must not notice
server = reference(sp)
check(k.cmd('open', 10000) == '0', 'open again')
time.sleep(1.5)
server.kill()
server = reference(sp)
results = []
for i in range(8):
    t = time.time()
    status, data = get(k.port, f'http://site.test:{site.port}/who')
    results.append((status, round(time.time() - t, 2)))
check(all(s == 200 for s, _ in results), f'server restarted: every request works {results}')

# killed between ready connections and not back
time.sleep(1.5)
server.kill()
refused(k, site, 'server gone with ready connections', quick=12)

# ready connections that died without a word
server = reference(sp)
middle = Middle(sp)
k.cmd('proxystop')
k.setup(middle.port)
time.sleep(1.5)
check(len(middle.pairs) >= 4, f'four ready: {len(middle.pairs)}')
middle.drop_all()
t = time.time()
status, data = get(k.port, f'http://site.test:{site.port}/who')
check(status == 200, f'silently dead ready connection replaced: {status} after {time.time() - t:.1f} s')

# wrong token: refused once, not tried again, nothing sent
server.kill()
server = reference(sp)
k.cmd('flowset', 1, 0, 0)
k.cmd('pool', sp, pin, '00' * 32, '127.0.0.1')
t = time.time()
r = k.cmd('open', 10000)
check(r == '-6', f'wrong token: pool_open {r} in {time.time() - t:.1f} s')
refused(k, site, 'wrong token')
time.sleep(13)
check(server.lines.count('refused') == 1, f'wrong token offered once: {server.lines.count("refused")}')

# wrong certificate
k.cmd('pool', sp, '11' * 32, token, '127.0.0.1')
r = k.cmd('open', 10000)
check(r == '-4', f'wrong certificate: pool_open {r}')
refused(k, site, 'wrong certificate')

# stopped
k.cmd('pool', sp, pin, token, '127.0.0.1')
check(k.cmd('open', 10000) == '0', 'right again')
k.cmd('stoppool')
refused(k, site, 'pool stopped')
check(k.open_count() == 0, 'open count 0')
check(k.alive(), 'alive')
done()
