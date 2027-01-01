# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""The tunnel is lost and comes back (the pool is stopped and opened again) or
the server is changed. Connections that lived through a gap still carry data;
those of an old server all end."""
from lib import *

def echo_site(ip='127.77.0.10'):
    s = socket.socket()
    s.bind((ip, 0))
    s.listen(16)
    def one(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        c.close()
    def accept():
        while True:
            c, _ = s.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    return s.getsockname()[1]

def open_one(limit=20):
    code, c = socks(k.port, '127.77.0.10', port, limit=limit)
    return code, c

def carries(c, word=b'ping', limit=5):
    c.settimeout(limit)
    try:
        c.sendall(word)
        return readn(c, len(word)) == word
    except OSError:
        return False

def ends(c, limit=5):
    c.settimeout(limit)
    try:
        return c.recv(100) == b''
    except socket.timeout:
        return False
    except OSError:
        return True

port = echo_site()
sp, sp2 = free_port(), free_port()
a = reference(sp)
b = reference(sp2, name='other')
d, pin, token = certs()
d2, pin2, token2 = certs('other')
k = Knet().setup(sp)

# a gap: the pool is stopped, and opened again for the same server
code, c = open_one()
check(code == 0 and carries(c), 'a tunnel connection is open')
k.cmd('stoppool')
check(carries(c), 'pool stopped: the open one still carries data')
check(open_one()[0] == 3, 'and a new one is refused')
time.sleep(1.5)
k.cmd('pool', sp, pin, token, '127.0.0.1')
check(k.cmd('open', 10000) == '0', 'open again')
time.sleep(1.5)
check(carries(c, b'after the gap'), 'the same connection still carries data')

# another server: every tunnel connection of the old one ends
k.cmd('pool', sp2, pin2, token2, '127.0.0.1')
check(k.cmd('open', 10000) == '0', 'the other server')
check(ends(c), 'the connection of the old server ended')
code, c2 = open_one()
check(code == 0 and carries(c2) and any('request 1' in x for x in b.lines), 'a new one goes through the new server')
c.close()
c2.close()
check(settle(k) == 0, 'open count 0')

# a connection that is being opened while the server changes. The relay holds
# what goes to the old server, so the request is still on its way.
class Held:
    def __init__(self, to):
        self.wait = 0
        self.s = socket.socket()
        self.s.bind(('127.0.0.1', 0))
        self.s.listen(64)
        self.port = self.s.getsockname()[1]
        self.to = to
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            x, _ = self.s.accept()
            y = socket.create_connection(('127.0.0.1', self.to))
            for p, q, up in ((x, y, True), (y, x, False)):
                threading.Thread(target=self._copy, args=(p, q, up), daemon=True).start()

    def _copy(self, p, q, up):
        try:
            while True:
                d = p.recv(65536)
                if not d:
                    break
                if up and self.wait:
                    time.sleep(self.wait)
                q.sendall(d)
        except OSError:
            pass
        try:
            q.shutdown(socket.SHUT_WR)
        except OSError:
            pass

held = Held(sp)
k.cmd('pool', held.port, pin, token, '127.0.0.1')
check(k.cmd('open', 10000) == '0', 'the first server again, through the relay')
time.sleep(1.5)
held.wait = 3
out = []
def opening():
    out.append(open_one())
t = threading.Thread(target=opening)
t.start()
time.sleep(1)
# the order of a switch: end what there is, then the new server
k.cmd('endall')
k.cmd('pool', sp2, pin2, token2, '127.0.0.1')
check(k.cmd('open', 10000) == '0', 'switched while a connection was being opened')
t.join(20)
code, c = out[0]
check(code != 0 or not carries(c, limit=8), f'it did not stay on the old server (reply {code})')
c.close()

# the same without the ending: the change of server alone is enough
held.wait = 0
k.cmd('pool', held.port, pin, token, '127.0.0.1')
check(k.cmd('open', 10000) == '0', 'the first server again')
time.sleep(1.5)
held.wait = 3
out.clear()
t = threading.Thread(target=opening)
t.start()
time.sleep(1)
k.cmd('pool', sp2, pin2, token2, '127.0.0.1')
check(k.cmd('open', 10000) == '0', 'switched again')
t.join(20)
code, c = out[0]
check(code != 0 or not carries(c, limit=8), f'being opened: not left on the old server (reply {code})')
c.close()
held.wait = 0
check(settle(k, 10) == 0, 'open count 0')
check(k.alive(), 'alive')
done()
